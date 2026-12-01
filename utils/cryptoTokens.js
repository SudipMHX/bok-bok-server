const crypto = require('crypto');

// Per-process ephemeral HMAC key for short-lived room access tickets & user auth tokens
const TICKET_SECRET = process.env.ROOM_TICKET_SECRET || crypto.randomBytes(32).toString('hex');
const AUTH_SECRET = process.env.AUTH_TOKEN_SECRET || TICKET_SECRET;
const AUTH_TTL_MS = 7 * 24 * 60 * 60 * 1000;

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

function signUserAuthToken(userId, username) {
  const payloadObj = {
    uid: String(userId),
    u: String(username),
    exp: Date.now() + AUTH_TTL_MS,
  };
  const payloadB64 = Buffer.from(JSON.stringify(payloadObj), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', AUTH_SECRET).update(payloadB64).digest('base64url');
  return `${payloadB64}.${sig}`;
}

function verifyUserAuthToken(token) {
  if (typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payloadB64, sig] = parts;
  if (!payloadB64 || !sig) return null;
  const expectedSig = crypto
    .createHmac('sha256', AUTH_SECRET)
    .update(payloadB64)
    .digest('base64url');
  if (!safeEqualHex(sig, expectedSig)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    if (!parsed || typeof parsed.uid !== 'string' || typeof parsed.u !== 'string') return null;
    if (!Number.isFinite(parsed.exp) || parsed.exp <= Date.now()) return null;
    return { userId: parsed.uid, username: parsed.u };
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
};
