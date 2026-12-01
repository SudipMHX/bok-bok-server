const express = require('express');
const crypto = require('crypto');
const mongoose = require('mongoose');
const User = require('../models/User');
const Room = require('../models/Room');
const {
  validateSignupPayload,
  validateSigninPayload,
  validateForgotPasswordPayload,
  validateResetPasswordPayload,
} = require('../utils/validators');
const {
  hashPasscode,
  verifyPasscode,
  hashSha256,
  safeEqualHex,
  signUserAuthToken,
} = require('../utils/cryptoTokens');
const { createMailer } = require('../utils/mailer');
const { requireAuth } = require('../middleware/auth');
const { logSecurityEvent } = require('../utils/securityLogger');

function serializePublicUser(user) {
  return {
    id: String(user._id),
    username: user.username,
    email: user.email,
    stats: user.stats || {
      roomsCreated: 0,
      messagesSent: 0,
      gamesPlayed: 0,
      gamesWon: 0,
      gamesDrawn: 0,
    },
    createdAt: user.createdAt,
  };
}

function createAuthRouter(limiters, options = {}) {
  const router = express.Router();
  const mailer = options.mailer || createMailer({ nodeEnv: options.nodeEnv || 'development' });

  // POST /api/auth/signup - Register a unique username + unique email
  router.post('/signup', limiters.authLimiter, async (req, res) => {
    try {
      const check = validateSignupPayload(req.body);
      if (!check.valid) {
        return res.status(400).json({ success: false, message: check.error, data: null });
      }

      const { username, email, password } = check.value;
      const usernameLower = username.toLowerCase();
      const emailLower = email.toLowerCase();

      const existingUser = await User.exists({ usernameLower }).maxTimeMS(5000);
      if (existingUser) {
        return res.status(409).json({
          success: false,
          message: 'Username is already taken. Please choose another.',
          data: null,
        });
      }

      const existingEmail = await User.exists({ emailLower }).maxTimeMS(5000);
      if (existingEmail) {
        return res.status(409).json({
          success: false,
          message: 'An account with that email already exists.',
          data: null,
        });
      }

      const { salt, hash } = hashPasscode(password);
      const user = await User.create({
        username,
        usernameLower,
        email,
        emailLower,
        passwordHash: hash,
        passwordSalt: salt,
      });

      const token = signUserAuthToken(user._id, user.username);
      return res.status(201).json({
        success: true,
        message: 'Account created successfully.',
        data: {
          token,
          user: serializePublicUser(user),
        },
      });
    } catch (err) {
      if (err?.code === 11000) {
        const msg = err?.keyPattern?.emailLower
          ? 'An account with that email already exists.'
          : 'Username is already taken. Please choose another.';
        return res.status(409).json({ success: false, message: msg, data: null });
      }
      logSecurityEvent({
        level: 'error',
        category: 'auth',
        event: 'SIGNUP_ERROR',
        ip: req.ip,
        detail: err.message,
      });
      return res.status(500).json({ success: false, message: 'Internal server error.', data: null });
    }
  });

  // POST /api/auth/signin - Sign in with unique username or email + password
  router.post('/signin', limiters.authLimiter, async (req, res) => {
    try {
      const check = validateSigninPayload(req.body);
      if (!check.valid) {
        return res.status(400).json({ success: false, message: check.error, data: null });
      }

      const { identifier, isEmail, password } = check.value;
      const filter = isEmail ? { emailLower: identifier } : { usernameLower: identifier };
      const user = await User.findOne(filter)
        .select('+passwordHash +passwordSalt')
        .maxTimeMS(5000)
        .lean();

      if (!user || !verifyPasscode(password, user.passwordSalt, user.passwordHash)) {
        logSecurityEvent({
          level: 'warn',
          category: 'auth',
          event: 'INVALID_SIGNIN',
          ip: req.ip,
        });
        return res.status(401).json({
          success: false,
          message: 'Invalid username/email or password.',
          data: null,
        });
      }

      const token = signUserAuthToken(user._id, user.username);
      return res.status(200).json({
        success: true,
        message: 'Signed in successfully.',
        data: {
          token,
          user: serializePublicUser(user),
        },
      });
    } catch (err) {
      logSecurityEvent({
        level: 'error',
        category: 'auth',
        event: 'SIGNIN_ERROR',
        ip: req.ip,
        detail: err.message,
      });
      return res.status(500).json({ success: false, message: 'Internal server error.', data: null });
    }
  });

  // POST /api/auth/forgot-password - Request a short-lived password reset code by email
  router.post('/forgot-password', limiters.authLimiter, async (req, res) => {
    try {
      const check = validateForgotPasswordPayload(req.body);
      if (!check.valid) {
        return res.status(400).json({ success: false, message: check.error, data: null });
      }

      if (!mailer.isConfigured()) {
        return res.status(503).json({
          success: false,
          message: 'Password reset email service is not configured on this server.',
          data: null,
        });
      }

      const { email } = check.value;
      const user = await User.findOne({ emailLower: email }).maxTimeMS(5000).lean();

      if (user) {
        const code = crypto.randomBytes(5).toString('hex').toUpperCase().slice(0, 8);
        const resetCodeHash = hashSha256(code);
        const resetCodeExpiresAt = new Date(Date.now() + 15 * 60 * 1000);

        await User.updateOne(
          { _id: user._id },
          {
            $set: {
              resetCodeHash,
              resetCodeExpiresAt,
              resetAttempts: 0,
            },
          }
        ).maxTimeMS(5000);

        await mailer.sendPasswordResetEmail({
          to: user.email,
          username: user.username,
          code,
        });
      }

      // Uniform response prevents email/account enumeration
      return res.status(200).json({
        success: true,
        message: 'If an account with that email exists, a password reset code has been sent.',
        data: null,
      });
    } catch (err) {
      logSecurityEvent({
        level: 'error',
        category: 'auth',
        event: 'FORGOT_PASSWORD_ERROR',
        ip: req.ip,
        detail: err.message,
      });
      return res.status(500).json({ success: false, message: 'Internal server error.', data: null });
    }
  });

  // POST /api/auth/reset-password - Verify reset code and set new password
  router.post('/reset-password', limiters.authLimiter, async (req, res) => {
    try {
      const check = validateResetPasswordPayload(req.body);
      if (!check.valid) {
        return res.status(400).json({ success: false, message: check.error, data: null });
      }

      const { email, code, newPassword } = check.value;
      const user = await User.findOne({ emailLower: email })
        .select('+resetCodeHash +resetCodeExpiresAt +resetAttempts')
        .maxTimeMS(5000)
        .lean();

      const now = new Date();
      if (
        !user ||
        !user.resetCodeHash ||
        !user.resetCodeExpiresAt ||
        new Date(user.resetCodeExpiresAt) <= now ||
        (user.resetAttempts || 0) >= 5
      ) {
        return res.status(400).json({
          success: false,
          message: 'Invalid or expired reset code.',
          data: null,
        });
      }

      const candidateHash = hashSha256(code);
      if (!safeEqualHex(candidateHash, user.resetCodeHash)) {
        await User.updateOne({ _id: user._id }, { $inc: { resetAttempts: 1 } }).maxTimeMS(5000);
        logSecurityEvent({
          level: 'warn',
          category: 'auth',
          event: 'INVALID_RESET_CODE',
          ip: req.ip,
        });
        return res.status(400).json({
          success: false,
          message: 'Invalid or expired reset code.',
          data: null,
        });
      }

      const { salt, hash } = hashPasscode(newPassword);
      await User.updateOne(
        { _id: user._id },
        {
          $set: {
            passwordHash: hash,
            passwordSalt: salt,
            resetCodeHash: null,
            resetCodeExpiresAt: null,
            resetAttempts: 0,
          },
        }
      ).maxTimeMS(5000);

      return res.status(200).json({
        success: true,
        message: 'Password reset successfully. You can now sign in.',
        data: null,
      });
    } catch (err) {
      logSecurityEvent({
        level: 'error',
        category: 'auth',
        event: 'RESET_PASSWORD_ERROR',
        ip: req.ip,
        detail: err.message,
      });
      return res.status(500).json({ success: false, message: 'Internal server error.', data: null });
    }
  });

  // GET /api/auth/dashboard - Everything for signed-in user dashboard
  router.get('/dashboard', requireAuth, async (req, res) => {
    try {
      const user = await User.findOne({ _id: req.authUser.userId }).maxTimeMS(5000).lean();
      if (!user) {
        return res.status(401).json({ success: false, message: 'Account not found.', data: null });
      }

      const now = new Date();
      const activeHostedRooms = await Room.find({
        ownerUserId: String(user._id),
        expiresAt: mongoose.trusted({ $gt: now }),
      })
        .select('roomName roomId isPrivate isE2EE template mood maxParticipants isLocked expiresAt createdAt -_id')
        .sort({ createdAt: -1 })
        .limit(25)
        .maxTimeMS(5000)
        .lean();

      const recentMatches = Array.isArray(user.recentMatches) ? user.recentMatches : [];
      const gameBreakdown = {};
      for (const m of recentMatches) {
        const gt = m.gameType || 'unknown';
        if (!gameBreakdown[gt]) gameBreakdown[gt] = { played: 0, wins: 0, losses: 0, draws: 0 };
        gameBreakdown[gt].played += 1;
        if (m.result === 'win') gameBreakdown[gt].wins += 1;
        else if (m.result === 'loss') gameBreakdown[gt].losses += 1;
        else gameBreakdown[gt].draws += 1;
      }

      return res.status(200).json({
        success: true,
        message: 'Dashboard fetched.',
        data: {
          user: serializePublicUser(user),
          activeHostedRooms,
          recentRooms: Array.isArray(user.recentRooms) ? user.recentRooms : [],
          recentMatches,
          gameBreakdown,
        },
      });
    } catch (err) {
      logSecurityEvent({
        level: 'error',
        category: 'auth',
        event: 'DASHBOARD_ERROR',
        ip: req.ip,
        detail: err.message,
      });
      return res.status(500).json({ success: false, message: 'Internal server error.', data: null });
    }
  });

  // POST /api/auth/clear-history - Clear saved recent rooms & matches
  router.post('/clear-history', requireAuth, async (req, res) => {
    try {
      await User.updateOne(
        { _id: req.authUser.userId },
        { $set: { recentRooms: [], recentMatches: [] } }
      ).maxTimeMS(5000);
      return res.status(200).json({
        success: true,
        message: 'Activity history cleared.',
        data: null,
      });
    } catch {
      return res.status(500).json({ success: false, message: 'Internal server error.', data: null });
    }
  });

  // DELETE /api/auth/account - Permanently delete user account
  router.delete('/account', requireAuth, async (req, res) => {
    try {
      await User.deleteMany({ _id: req.authUser.userId });
      return res.status(200).json({
        success: true,
        message: 'Account permanently deleted.',
        data: null,
      });
    } catch {
      return res.status(500).json({ success: false, message: 'Internal server error.', data: null });
    }
  });

  return router;
}

module.exports = createAuthRouter;
