const crypto = require('crypto');
const jwt = require('jsonwebtoken');

// Per-process fallback ephemeral keys when env secrets are not explicitly provided
const TICKET_SECRET = process.env.ROOM_TICKET_SECRET || crypto.randomBytes(32).toString('hex');
const JWT_ACCESS_SECRET =
  process.env.JWT_ACCESS_SECRET || process.env.AUTH_TOKEN_SECRET || TICKET_SECRET;
const JWT_REFRESH_SECRET =
  process.env.JWT_REFRESH_SECRET ||
  process.env.AUTH_TOKEN_SECRET ||
  crypto.createHash('sha256').update(`${TICKET_SECRET}:refresh`).digest('hex');

const ACCESS_TOKEN_TTL = process.env.JWT_ACCESS_TTL || '15m';
const REFRESH_TOKEN_TTL = process.env.JWT_REFRESH_TTL || '7d';
const REFRESH_TOKEN_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const ADMIN_TTL = '12h';

function generateRandomToken(byteLength = 24) {
  return crypto.randomBytes(byteLength).toString('base64url');
}

function hashSha256(raw) {
  return crypto.createHash('sha256').update(String(raw)).digest('hex');
}

function safeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length || a.length === 0) {
    return false;
  }
  try {
    return crypto.timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
  } catch {
    return false;
  }
}

function hashPasscode(passcode) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(passcode), salt, 32).toString('hex');
  return { salt, hash };
}

function verifyPasscode(passcode, salt, expectedHash) {
  if (typeof passcode !== 'string' || !salt || !expectedHash) return false;
  try {
    const derived = crypto.scryptSync(passcode, salt, 32).toString('hex');
    return safeEqualHex(derived, expectedHash);
  } catch {
    return false;
  }
}

function signRoomAccessTicket(roomId, expiresAt) {
  const expMs = new Date(expiresAt).getTime();
  const payload = `${roomId}.${expMs}`;
  const sig = crypto.createHmac('sha256', TICKET_SECRET).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifyRoomAccessTicket(ticket, expectedRoomId) {
  if (typeof ticket !== 'string') return false;
  const parts = ticket.split('.');
  if (parts.length !== 3) return false;
  const [roomId, expRaw, sig] = parts;
  if (roomId !== expectedRoomId) return false;
  const expMs = Number(expRaw);
  if (!Number.isFinite(expMs) || expMs <= Date.now()) return false;
  const expectedSig = crypto
    .createHmac('sha256', TICKET_SECRET)
    .update(`${roomId}.${expRaw}`)
    .digest('base64url');
  return safeEqualHex(sig, expectedSig);
}

function signUserAuthToken(userId, username, role = 'user') {
  return jwt.sign(
    {
      sub: String(userId),
      u: String(username),
      role: role === 'admin' ? 'admin' : 'user',
      typ: 'access',
    },
    JWT_ACCESS_SECRET,
    { algorithm: 'HS256', expiresIn: ACCESS_TOKEN_TTL }
  );
}

function verifyUserAuthToken(token) {
  if (typeof token !== 'string' || !token.trim()) return null;
  try {
    const decoded = jwt.verify(token, JWT_ACCESS_SECRET, { algorithms: ['HS256'] });
    if (
      !decoded ||
      typeof decoded !== 'object' ||
      decoded.typ !== 'access' ||
      typeof decoded.sub !== 'string' ||
      typeof decoded.u !== 'string'
    ) {
      return null;
    }
    return {
      userId: decoded.sub,
      username: decoded.u,
      role: decoded.role === 'admin' ? 'admin' : 'user',
    };
  } catch {
    return null;
  }
}

function signUserRefreshToken(userId, username, role = 'user', tokenId = crypto.randomUUID()) {
  const refreshToken = jwt.sign(
    {
      sub: String(userId),
      u: String(username),
      role: role === 'admin' ? 'admin' : 'user',
      jti: String(tokenId),
      typ: 'refresh',
    },
    JWT_REFRESH_SECRET,
    { algorithm: 'HS256', expiresIn: REFRESH_TOKEN_TTL }
  );
  return {
    refreshToken,
    tokenId: String(tokenId),
    expiresAt: new Date(Date.now() + REFRESH_TOKEN_TTL_MS),
  };
}

function verifyUserRefreshToken(token) {
  if (typeof token !== 'string' || !token.trim()) return null;
  try {
    const decoded = jwt.verify(token, JWT_REFRESH_SECRET, { algorithms: ['HS256'] });
    if (
      !decoded ||
      typeof decoded !== 'object' ||
      decoded.typ !== 'refresh' ||
      typeof decoded.sub !== 'string' ||
      typeof decoded.jti !== 'string'
    ) {
      return null;
    }
    return {
      userId: decoded.sub,
      username: typeof decoded.u === 'string' ? decoded.u : '',
      role: decoded.role === 'admin' ? 'admin' : 'user',
      tokenId: decoded.jti,
      exp: decoded.exp,
    };
  } catch {
    return null;
  }
}

function signAdminPanelToken(label = 'AdminKey') {
  return jwt.sign(
    {
      adm: true,
      lbl: String(label).slice(0, 32),
      typ: 'admin_panel',
    },
    JWT_ACCESS_SECRET,
    { algorithm: 'HS256', expiresIn: ADMIN_TTL }
  );
}

function verifyAdminPanelToken(token) {
  if (typeof token !== 'string' || !token.trim()) return null;
  try {
    const decoded = jwt.verify(token, JWT_ACCESS_SECRET, { algorithms: ['HS256'] });
    if (!decoded || typeof decoded !== 'object' || decoded.typ !== 'admin_panel' || decoded.adm !== true) {
      return null;
    }
    return { label: decoded.lbl || 'AdminKey' };
  } catch {
    return null;
  }
}

function signGuestJwtToken(guestId) {
  return jwt.sign(
    {
      sub: String(guestId),
      role: 'guest',
      typ: 'guest',
    },
    JWT_ACCESS_SECRET,
    { algorithm: 'HS256', expiresIn: '24h' }
  );
}

function verifyGuestJwtToken(token) {
  if (typeof token !== 'string' || !token.trim()) return null;
  try {
    const decoded = jwt.verify(token, JWT_ACCESS_SECRET, { algorithms: ['HS256'] });
    if (!decoded || typeof decoded !== 'object' || decoded.typ !== 'guest' || typeof decoded.sub !== 'string') {
      return null;
    }
    return { guestId: decoded.sub, role: 'guest' };
  } catch {
    return null;
  }
}

module.exports = {
  generateRandomToken,
  hashSha256,
  safeEqualHex,
  hashPasscode,
  verifyPasscode,
  signRoomAccessTicket,
  verifyRoomAccessTicket,
  signUserAuthToken,
  verifyUserAuthToken,
  signUserRefreshToken,
  verifyUserRefreshToken,
  signGuestJwtToken,
  verifyGuestJwtToken,
  signAdminPanelToken,
  verifyAdminPanelToken,
};
