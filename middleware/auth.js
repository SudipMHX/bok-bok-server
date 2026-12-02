const mongoose = require('mongoose');
const User = require('../models/User');
const { verifyUserAuthToken, verifyAdminPanelToken } = require('../utils/cryptoTokens');

function extractBearerToken(req) {
  const header = req.headers?.authorization;
  if (typeof header !== 'string') return null;
  if (!header.startsWith('Bearer ')) return null;
  return header.slice(7).trim() || null;
}

function optionalAuth(req, _res, next) {
  const token = extractBearerToken(req);
  req.authUser = token ? verifyUserAuthToken(token) : null;
  next();
}

async function requireAuth(req, res, next) {
  const token = extractBearerToken(req);
  const parsed = token ? verifyUserAuthToken(token) : null;
  if (!parsed) {
    return res.status(401).json({
      success: false,
      message: 'Authentication required.',
      data: null,
    });
  }
  if (mongoose.connection.readyState === 1 || User.findOne !== mongoose.Model.findOne) {
    try {
      const dbUser = await User.findOne({ _id: parsed.userId })
        .select('_id username role isBanned')
        .maxTimeMS(3000)
        .lean();
      if (!dbUser) {
        return res.status(401).json({
          success: false,
          message: 'Account not found.',
          data: null,
        });
      }
      if (dbUser.isBanned) {
        return res.status(403).json({
          success: false,
          message: 'This account has been suspended.',
          data: null,
        });
      }
      parsed.role = dbUser.role === 'admin' ? 'admin' : 'user';
      parsed.username = dbUser.username;
    } catch {
      // fall through with parsed token if transient check unavailable
    }
  }
  req.authUser = parsed;
  return next();
}

async function requireAdmin(req, res, next) {
  const panelToken = req.headers?.['x-admin-panel-token'];
  if (typeof panelToken === 'string' && panelToken.trim()) {
    const adminParsed = verifyAdminPanelToken(panelToken.trim());
    if (adminParsed) {
      req.adminActor = { type: 'secret', username: adminParsed.label };
      return next();
    }
  }

  const token = extractBearerToken(req);
  const parsed = token ? verifyUserAuthToken(token) : null;
  if (!parsed) {
    return res.status(401).json({
      success: false,
      message: 'Admin authentication required.',
      data: null,
    });
  }

  if (mongoose.connection.readyState === 1 || User.findOne !== mongoose.Model.findOne) {
    try {
      const dbUser = await User.findOne({ _id: parsed.userId })
        .select('_id username role isBanned')
        .maxTimeMS(3000)
        .lean();
      if (!dbUser || dbUser.isBanned || dbUser.role !== 'admin') {
        return res.status(403).json({
          success: false,
          message: 'Admin privileges required.',
          data: null,
        });
      }
      req.authUser = {
        userId: String(dbUser._id),
        username: dbUser.username,
        role: 'admin',
      };
      req.adminActor = {
        type: 'user',
        userId: String(dbUser._id),
        username: dbUser.username,
      };
      return next();
    } catch {
      return res.status(500).json({
        success: false,
        message: 'Unable to verify admin privileges.',
        data: null,
      });
    }
  }

  if (parsed.role !== 'admin') {
    return res.status(403).json({
      success: false,
      message: 'Admin privileges required.',
      data: null,
    });
  }

  req.authUser = parsed;
  req.adminActor = { type: 'user', userId: parsed.userId, username: parsed.username };
  return next();
}

module.exports = {
  extractBearerToken,
  optionalAuth,
  requireAuth,
  requireAdmin,
};
