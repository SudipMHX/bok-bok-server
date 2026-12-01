/**
 * Structured security & operational logger.
 * Never logs message contents, credentials, tokens, or full raw payloads.
 */

function sanitizeLogField(value, maxLen = 120) {
  if (value === undefined || value === null) return undefined;
  return String(value)
    .replace(/[\x00-\x1F\x7F]/g, '')
    .slice(0, maxLen);
}

function logSecurityEvent({
  level = 'warn',
  category = 'security',
  event,
  ip,
  roomId,
  socketId,
  detail,
}) {
  if (process.env.SUPPRESS_SECURITY_LOGS === 'true') return;

  const entry = {
    timestamp: new Date().toISOString(),
    level,
    category,
    event: sanitizeLogField(event, 64),
    ...(ip ? { ip: sanitizeLogField(ip, 64) } : {}),
    ...(roomId ? { roomId: sanitizeLogField(roomId, 36) } : {}),
    ...(socketId ? { socketId: sanitizeLogField(socketId, 48) } : {}),
    ...(detail ? { detail: sanitizeLogField(detail, 180) } : {}),
  };

  const serialized = JSON.stringify(entry);
  if (level === 'error') {
    console.error(serialized);
  } else if (level === 'warn') {
    console.warn(serialized);
  } else {
    console.log(serialized);
  }
}

module.exports = { logSecurityEvent };
