const rateLimit = require('express-rate-limit');
const { logSecurityEvent } = require('../utils/securityLogger');

function createLimiter({ windowMs, max, message, name }) {
  return rateLimit({
    windowMs,
    max,
    standardHeaders: true,
    legacyHeaders: false,
    handler: (req, res) => {
      logSecurityEvent({
        level: 'warn',
        category: 'rate_limit',
        event: 'RATE_LIMIT_HIT',
        ip: req.ip,
        detail: `${name} (${req.method} ${req.baseUrl}${req.path})`,
      });
      res.status(429).json({
        success: false,
        message,
        data: null,
      });
    },
  });
}

function createRateLimiters() {
  return {
    // Broad safety net across all /api routes
    globalApiLimiter: createLimiter({
      name: 'global_api',
      windowMs: 5 * 60 * 1000,
      max: 300,
      message: 'Too many requests from this IP. Please try again later.',
    }),
    // Room creation: max 5 rooms per IP per hour
    createRoomLimiter: createLimiter({
      name: 'create_room',
      windowMs: 60 * 60 * 1000,
      max: 5,
      message: 'Too many rooms created from this IP. Please try again after an hour.',
    }),
    // Public room list polling
    publicRoomsLimiter: createLimiter({
      name: 'public_rooms',
      windowMs: 60 * 1000,
      max: 60,
      message: 'Too many requests to public rooms. Please slow down.',
    }),
    // Room lookup / join check: prevents private room enumeration
    roomLookupLimiter: createLimiter({
      name: 'room_lookup',
      windowMs: 5 * 60 * 1000,
      max: 60,
      message: 'Too many room lookup attempts. Please wait a few minutes.',
    }),
    // Message history pagination
    messageReadLimiter: createLimiter({
      name: 'message_read',
      windowMs: 60 * 1000,
      max: 120,
      message: 'Too many message history requests. Please slow down.',
    }),
    // REST message submission
    messagePostLimiter: createLimiter({
      name: 'message_post',
      windowMs: 60 * 1000,
      max: 30,
      message: 'You are sending messages too fast. Please slow down.',
    }),
    // Auth endpoints (signup / signin)
    authLimiter: createLimiter({
      name: 'auth',
      windowMs: 15 * 60 * 1000,
      max: 25,
      message: 'Too many authentication attempts. Please wait a few minutes.',
    }),
    // Realtime username availability checks (tightly bounded to deter enumeration/scraping)
    usernameCheckLimiter: createLimiter({
      name: 'username_check',
      windowMs: 5 * 60 * 1000,
      max: 30,
      message: 'Too many username checks. Please wait a few minutes.',
    }),
  };
}

module.exports = { createRateLimiters };
