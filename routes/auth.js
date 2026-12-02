const express = require('express');
const crypto = require('crypto');
const mongoose = require('mongoose');
const User = require('../models/User');
const Room = require('../models/Room');
const RefreshToken = require('../models/RefreshToken');
const {
  isPlainObject,
  validateUsername,
  validateSignupPayload,
  validateSigninPayload,
  validateForgotPasswordPayload,
  validateResetPasswordPayload,
} = require('../utils/validators');
const { ARCADE_GAMES } = require('../services/arcadeService');
const {
  hashPasscode,
  verifyPasscode,
  hashSha256,
  safeEqualHex,
  signUserAuthToken,
  signUserRefreshToken,
  verifyUserRefreshToken,
  signGuestJwtToken,
} = require('../utils/cryptoTokens');
const { createMailer } = require('../utils/mailer');
const { requireAuth } = require('../middleware/auth');
const { logSecurityEvent } = require('../utils/securityLogger');
const {
  recordArcadeMatch,
  recordDailyMetric,
  recordSystemEvent,
} = require('../services/analyticsService');

function serializePublicUser(user) {
  return {
    id: String(user._id),
    username: user.username,
    email: user.email,
    role: user.role === 'admin' ? 'admin' : 'user',
    isBanned: Boolean(user.isBanned),
    stats: {
      roomsCreated: user.stats?.roomsCreated || 0,
      messagesSent: user.stats?.messagesSent || 0,
      gamesPlayed: user.stats?.gamesPlayed || 0,
      gamesWon: user.stats?.gamesWon || 0,
      gamesLost: user.stats?.gamesLost || 0,
      gamesDrawn: user.stats?.gamesDrawn || 0,
    },
    lastLoginAt: user.lastLoginAt || null,
    lastActiveAt: user.lastActiveAt || null,
    createdAt: user.createdAt,
  };
}

function createAuthRouter(limiters, options = {}) {
  const router = express.Router();
  const mailer = options.mailer || createMailer({ nodeEnv: options.nodeEnv || 'development' });
  const adminEmailSet = new Set((options.adminEmails || []).map((e) => String(e).toLowerCase()));
  const adminUsernameSet = new Set((options.adminUsernames || []).map((u) => String(u).toLowerCase()));
  const seenBotNonces = new Set();

  function isRefreshStoreReady() {
    return mongoose.connection.readyState === 1 || RefreshToken.create !== mongoose.Model.create;
  }

  async function issueTokenPair(user, req) {
    const role = user.role === 'admin' ? 'admin' : 'user';
    const token = signUserAuthToken(user._id, user.username, role);
    const { refreshToken, tokenId, expiresAt } = signUserRefreshToken(user._id, user.username, role);

    if (isRefreshStoreReady()) {
      await RefreshToken.create({
        userId: user._id,
        tokenId,
        tokenHash: hashSha256(refreshToken),
        expiresAt,
        userAgent: typeof req.headers?.['user-agent'] === 'string'
          ? req.headers['user-agent'].slice(0, 160)
          : null,
        ip: req.ip || null,
      }).catch(() => {});
    }

    return { token, refreshToken };
  }

  async function revokeAllUserRefreshTokens(userId) {
    if (!userId || !isRefreshStoreReady()) return;
    await RefreshToken.updateMany(
      { userId, revokedAt: null },
      { $set: { revokedAt: new Date() } }
    ).catch(() => {});
  }

  // GET /api/auth/check-username?username=... - Realtime username availability check
  router.get('/check-username', limiters.usernameCheckLimiter, async (req, res, next) => {
    try {
      res.set('Cache-Control', 'no-store');
      const queryKeys = Object.keys(req.query || {});
      if (queryKeys.length !== 1 || queryKeys[0] !== 'username') {
        return res.status(400).json({
          success: false,
          message: 'Only the username query parameter is allowed.',
        });
      }

      if (typeof req.query.username !== 'string') {
        return res.status(400).json({
          success: false,
          message: 'Username must be a string.',
        });
      }

      const check = validateUsername(req.query.username);
      if (!check.valid) {
        return res.status(400).json({
          success: false,
          message: check.error,
        });
      }

      const exists = await User.exists({
        usernameLower: check.value.toLowerCase(),
      }).maxTimeMS(3000);

      return res.json({
        success: true,
        data: {
          available: !exists,
        },
      });
    } catch (error) {
      return next(error);
    }
  });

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
      const role =
        adminEmailSet.has(emailLower) || adminUsernameSet.has(usernameLower) ? 'admin' : 'user';
      const now = new Date();
      const user = await User.create({
        username,
        usernameLower,
        email,
        emailLower,
        passwordHash: hash,
        passwordSalt: salt,
        role,
        lastLoginAt: now,
        lastActiveAt: now,
      });

      recordDailyMetric({ usersSignedUp: 1 }).catch(() => {});
      recordSystemEvent({
        level: 'info',
        category: 'auth',
        event: 'USER_SIGNUP',
        actorUserId: String(user._id),
        actorName: user.username,
        ip: req.ip,
        detail: `New account registered (${role})`,
      }).catch(() => {});

      const { token, refreshToken } = await issueTokenPair(user, req);
      return res.status(201).json({
        success: true,
        message: 'Account created successfully.',
        data: {
          token,
          refreshToken,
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
        recordDailyMetric({ securityBlocks: 1 }).catch(() => {});
        recordSystemEvent({
          level: 'warn',
          category: 'auth',
          event: 'INVALID_SIGNIN',
          ip: req.ip,
          detail: `Failed sign-in attempt for ${identifier.slice(0, 40)}`,
        }).catch(() => {});
        return res.status(401).json({
          success: false,
          message: 'Invalid username/email or password.',
          data: null,
        });
      }

      if (user.isBanned) {
        return res.status(403).json({
          success: false,
          message: 'This account has been suspended by an administrator.',
          data: null,
        });
      }

      const shouldBeAdmin =
        user.role === 'admin' ||
        adminEmailSet.has(String(user.emailLower || '').toLowerCase()) ||
        adminUsernameSet.has(String(user.usernameLower || '').toLowerCase());
      const effectiveRole = shouldBeAdmin ? 'admin' : 'user';
      const now = new Date();
      User.updateOne(
        { _id: user._id },
        {
          $set: {
            lastLoginAt: now,
            lastActiveAt: now,
            ...(shouldBeAdmin && user.role !== 'admin' ? { role: 'admin' } : {}),
          },
        }
      ).then(null, () => {});

      recordDailyMetric({ usersSignedIn: 1 }).catch(() => {});
      recordSystemEvent({
        level: 'info',
        category: 'auth',
        event: 'USER_SIGNIN',
        actorUserId: String(user._id),
        actorName: user.username,
        ip: req.ip,
      }).catch(() => {});

      const { token, refreshToken } = await issueTokenPair(
        { ...user, role: effectiveRole },
        req
      );
      return res.status(200).json({
        success: true,
        message: 'Signed in successfully.',
        data: {
          token,
          refreshToken,
          user: serializePublicUser({ ...user, role: effectiveRole, lastLoginAt: now, lastActiveAt: now }),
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

      await revokeAllUserRefreshTokens(user._id);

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

  // POST /api/auth/refresh - Rotate refresh token and issue a fresh JWT access + refresh pair
  router.post('/refresh', limiters.authLimiter, async (req, res) => {
    try {
      const rawRefresh =
        typeof req.body?.refreshToken === 'string'
          ? req.body.refreshToken.trim()
          : typeof req.headers?.['x-refresh-token'] === 'string'
            ? req.headers['x-refresh-token'].trim()
            : '';

      if (!rawRefresh) {
        return res.status(401).json({
          success: false,
          message: 'Refresh token is required.',
          data: null,
        });
      }

      const parsed = verifyUserRefreshToken(rawRefresh);
      if (!parsed) {
        return res.status(401).json({
          success: false,
          message: 'Invalid or expired refresh token.',
          data: null,
        });
      }

      const tokenHash = hashSha256(rawRefresh);
      if (isRefreshStoreReady()) {
        const stored = await RefreshToken.findOne({ tokenId: parsed.tokenId })
          .maxTimeMS(5000)
          .lean();

        if (!stored || !safeEqualHex(stored.tokenHash, tokenHash)) {
          return res.status(401).json({
            success: false,
            message: 'Refresh session not recognized.',
            data: null,
          });
        }

        if (stored.revokedAt) {
          // Reuse of a rotated/revoked refresh token -> revoke all sessions for safety
          await revokeAllUserRefreshTokens(parsed.userId);
          recordSystemEvent({
            level: 'warn',
            category: 'security',
            event: 'REFRESH_TOKEN_REUSE_DETECTED',
            actorUserId: parsed.userId,
            actorName: parsed.username,
            ip: req.ip,
            detail: 'Revoked refresh token reused; all user sessions invalidated.',
          }).catch(() => {});
          return res.status(401).json({
            success: false,
            message: 'Refresh token has already been used or revoked.',
            data: null,
          });
        }

        if (new Date(stored.expiresAt) <= new Date()) {
          return res.status(401).json({
            success: false,
            message: 'Refresh token has expired.',
            data: null,
          });
        }
      }

      const user = await User.findOne({ _id: parsed.userId }).maxTimeMS(5000).lean();
      if (!user) {
        return res.status(401).json({
          success: false,
          message: 'Account not found.',
          data: null,
        });
      }
      if (user.isBanned) {
        await revokeAllUserRefreshTokens(user._id);
        return res.status(403).json({
          success: false,
          message: 'This account has been suspended.',
          data: null,
        });
      }

      const nextRole = user.role === 'admin' ? 'admin' : 'user';
      const nextAccess = signUserAuthToken(user._id, user.username, nextRole);
      const nextRefreshObj = signUserRefreshToken(user._id, user.username, nextRole);

      if (isRefreshStoreReady()) {
        await RefreshToken.updateOne(
          { tokenId: parsed.tokenId },
          {
            $set: {
              revokedAt: new Date(),
              replacedByTokenId: nextRefreshObj.tokenId,
            },
          }
        ).maxTimeMS(5000);

        await RefreshToken.create({
          userId: user._id,
          tokenId: nextRefreshObj.tokenId,
          tokenHash: hashSha256(nextRefreshObj.refreshToken),
          expiresAt: nextRefreshObj.expiresAt,
          userAgent: typeof req.headers?.['user-agent'] === 'string'
            ? req.headers['user-agent'].slice(0, 160)
            : null,
          ip: req.ip || null,
        }).catch(() => {});
      }

      User.updateOne(
        { _id: user._id },
        { $set: { lastActiveAt: new Date() } }
      ).then(null, () => {});

      return res.status(200).json({
        success: true,
        message: 'Session refreshed.',
        data: {
          token: nextAccess,
          refreshToken: nextRefreshObj.refreshToken,
          user: serializePublicUser(user),
        },
      });
    } catch (err) {
      logSecurityEvent({
        level: 'error',
        category: 'auth',
        event: 'REFRESH_ERROR',
        ip: req.ip,
        detail: err.message,
      });
      return res.status(500).json({ success: false, message: 'Internal server error.', data: null });
    }
  });

  // POST /api/auth/signout - Revoke refresh token
  router.post('/signout', async (req, res) => {
    try {
      const rawRefresh =
        typeof req.body?.refreshToken === 'string'
          ? req.body.refreshToken.trim()
          : typeof req.headers?.['x-refresh-token'] === 'string'
            ? req.headers['x-refresh-token'].trim()
            : '';

      if (rawRefresh && isRefreshStoreReady()) {
        const parsed = verifyUserRefreshToken(rawRefresh);
        if (parsed?.tokenId) {
          await RefreshToken.updateOne(
            { tokenId: parsed.tokenId, revokedAt: null },
            { $set: { revokedAt: new Date() } }
          ).maxTimeMS(5000);
        }
      }
      return res.status(200).json({ success: true, message: 'Signed out.', data: null });
    } catch {
      return res.status(200).json({ success: true, message: 'Signed out.', data: null });
    }
  });

  // POST /api/auth/guest - Issue a scoped guest JWT for anonymous visitors
  router.post('/guest', limiters.authLimiter, (req, res) => {
    const rawId = typeof req.body?.guestId === 'string' ? req.body.guestId.trim() : '';
    const guestId = /^[a-zA-Z0-9_-]{8,64}$/.test(rawId)
      ? rawId
      : `guest_${crypto.randomBytes(12).toString('base64url')}`;
    const guestToken = signGuestJwtToken(guestId);
    return res.status(200).json({
      success: true,
      message: 'Guest JWT issued.',
      data: {
        token: guestToken,
        guestId,
        role: 'guest',
      },
    });
  });

  // GET /api/auth/me - Fetch current authenticated user profile (including role)
  router.get('/me', requireAuth, async (req, res) => {
    try {
      const user = await User.findOne({ _id: req.authUser.userId }).maxTimeMS(5000).lean();
      if (!user) {
        return res.status(401).json({ success: false, message: 'Account not found.', data: null });
      }
      return res.status(200).json({
        success: true,
        message: 'Profile fetched.',
        data: { user: serializePublicUser(user) },
      });
    } catch {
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

  // POST /api/auth/arcade-bot-result - Record solo vs Bot arcade match result for signed-in user
  router.post('/arcade-bot-result', limiters.messagePostLimiter, requireAuth, async (req, res) => {
    try {
      if (!isPlainObject(req.body)) {
        return res.status(400).json({ success: false, message: 'Invalid match result payload.', data: null });
      }
      const { gameType, result, scoreLine, matchNonce } = req.body;
      if (typeof gameType !== 'string' || !ARCADE_GAMES.includes(gameType)) {
        return res.status(400).json({ success: false, message: 'Unsupported game type.', data: null });
      }
      if (typeof result !== 'string' || !['win', 'loss', 'draw'].includes(result)) {
        return res.status(400).json({ success: false, message: 'Invalid match result.', data: null });
      }
      const cleanScoreLine =
        typeof scoreLine === 'string' && /^\d{1,3}-\d{1,3}$/.test(scoreLine.trim())
          ? scoreLine.trim()
          : result === 'win'
            ? '1-0'
            : result === 'loss'
              ? '0-1'
              : '0-0';

      let nonceKey = null;
      if (matchNonce !== undefined) {
        if (typeof matchNonce !== 'string' || !/^[a-zA-Z0-9_-]{8,64}$/.test(matchNonce)) {
          return res.status(400).json({ success: false, message: 'Invalid match nonce.', data: null });
        }
        nonceKey = `${req.authUser.userId}:${matchNonce}`;
        if (seenBotNonces.has(nonceKey)) {
          const existing = await User.findOne({ _id: req.authUser.userId }).maxTimeMS(5000).lean();
          if (!existing) {
            return res.status(401).json({ success: false, message: 'Account not found.', data: null });
          }
          return res.status(200).json({
            success: true,
            message: 'Match already recorded.',
            data: { user: serializePublicUser(existing), deduped: true },
          });
        }
      }

      const isWin = result === 'win';
      const isDraw = result === 'draw';
      const isLoss = !isWin && !isDraw;
      const matchCode = `BOT-${gameType.slice(0, 3).toUpperCase()}`;
      const upd = await User.updateOne(
        { _id: req.authUser.userId },
        {
          $inc: {
            'stats.gamesPlayed': 1,
            ...(isWin ? { 'stats.gamesWon': 1 } : {}),
            ...(isLoss ? { 'stats.gamesLost': 1 } : {}),
            ...(isDraw ? { 'stats.gamesDrawn': 1 } : {}),
          },
          $set: { lastActiveAt: new Date() },
          $push: {
            recentMatches: {
              $each: [
                {
                  code: matchCode,
                  gameType,
                  opponentName: 'BokBot',
                  result,
                  scoreLine: cleanScoreLine,
                  playedAt: new Date(),
                },
              ],
              $position: 0,
              $slice: 20,
            },
          },
        }
      ).maxTimeMS(5000);

      if (!upd?.matchedCount) {
        return res.status(401).json({ success: false, message: 'Account not found.', data: null });
      }

      if (nonceKey) {
        seenBotNonces.add(nonceKey);
        if (seenBotNonces.size > 2000) {
          const oldest = seenBotNonces.values().next().value;
          if (oldest) seenBotNonces.delete(oldest);
        }
      }

      const updatedUser = await User.findOne({ _id: req.authUser.userId }).maxTimeMS(5000).lean();

      recordArcadeMatch({
        code: matchCode,
        gameType,
        mode: 'bot',
        isPrivate: true,
        players: [
          {
            name: updatedUser?.username || req.authUser.username || 'Player',
            userId: req.authUser.userId,
            isBot: false,
            seatIndex: 0,
          },
          {
            name: 'BokBot',
            isBot: true,
            seatIndex: 1,
          },
        ],
        winnerIndex: isDraw ? null : isWin ? 0 : 1,
        winnerName: isDraw ? null : isWin ? updatedUser?.username || req.authUser.username : 'BokBot',
        isDraw,
        scoreLine: cleanScoreLine,
      }).catch(() => {});

      return res.status(200).json({
        success: true,
        message: 'Arcade match recorded.',
        data: { user: updatedUser ? serializePublicUser(updatedUser) : null },
      });
    } catch (err) {
      logSecurityEvent({
        level: 'error',
        category: 'auth',
        event: 'ARCADE_BOT_RESULT_ERROR',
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
      await revokeAllUserRefreshTokens(req.authUser.userId);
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
