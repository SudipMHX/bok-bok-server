/**
 * Parses and validates environment variables at server startup.
 * Never logs or exposes raw secrets or connection URIs.
 */

function parseAllowedOrigins(rawOrigin) {
  if (!rawOrigin || typeof rawOrigin !== 'string') {
    return [];
  }

  return rawOrigin
    .split(',')
    .map((origin) => origin.trim())
    .filter(Boolean);
}

function isValidHttpOrigin(origin) {
  try {
    const url = new URL(origin);
    return (url.protocol === 'http:' || url.protocol === 'https:') && url.origin === origin;
  } catch {
    return false;
  }
}

function parseTrustProxy(rawValue, nodeEnv) {
  if (rawValue === undefined || rawValue === '') {
    return nodeEnv === 'production' ? 1 : false;
  }
  if (rawValue === 'true') return true;
  if (rawValue === 'false') return false;
  const num = Number(rawValue);
  if (Number.isInteger(num) && num >= 0 && num <= 10) {
    return num;
  }
  throw new Error('TRUST_PROXY must be "true", "false", or an integer between 0 and 10.');
}

function validateEnv(env = process.env) {
  const nodeEnv = env.NODE_ENV || 'development';
  const port = env.PORT ? Number(env.PORT) : 4000;

  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('PORT must be a valid integer between 1 and 65535.');
  }

  const mongoUri = env.MONGODB_URI;
  if (!mongoUri || typeof mongoUri !== 'string' || !/^mongodb(\+srv)?:\/\/.+/.test(mongoUri.trim())) {
    throw new Error('MONGODB_URI is missing or not a valid MongoDB connection string.');
  }

  const allowedOrigins = parseAllowedOrigins(env.CORS_ORIGIN);
  if (allowedOrigins.length === 0) {
    throw new Error('CORS_ORIGIN is required and must contain at least one explicit origin.');
  }

  for (const origin of allowedOrigins) {
    if (origin === '*') {
      throw new Error('CORS_ORIGIN wildcard "*" is disallowed; specify explicit origin(s).');
    }
    if (!isValidHttpOrigin(origin)) {
      throw new Error(`CORS_ORIGIN contains an invalid origin: ${origin}`);
    }
  }

  const trustProxy = parseTrustProxy(env.TRUST_PROXY, nodeEnv);

  const adminEmails = typeof env.ADMIN_EMAILS === 'string'
    ? env.ADMIN_EMAILS.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean)
    : [];
  const adminUsernames = typeof env.ADMIN_USERNAMES === 'string'
    ? env.ADMIN_USERNAMES.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean)
    : [];
  const adminSecret = typeof env.ADMIN_SECRET === 'string' ? env.ADMIN_SECRET.trim() : '';

  return {
    nodeEnv,
    port,
    mongoUri: mongoUri.trim(),
    allowedOrigins,
    trustProxy,
    adminEmails,
    adminUsernames,
    adminSecret,
  };
}

module.exports = {
  parseAllowedOrigins,
  isValidHttpOrigin,
  parseTrustProxy,
  validateEnv,
};
