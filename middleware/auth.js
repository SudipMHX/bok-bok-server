const { verifyUserAuthToken } = require('../utils/cryptoTokens');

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

function requireAuth(req, res, next) {
  const token = extractBearerToken(req);
  const parsed = token ? verifyUserAuthToken(token) : null;
  if (!parsed) {
    return res.status(401).json({
      success: false,
      message: 'Authentication required.',
      data: null,
    });
  }
  req.authUser = parsed;
  return next();
}

module.exports = {
  extractBearerToken,
  optionalAuth,
  requireAuth,
};
