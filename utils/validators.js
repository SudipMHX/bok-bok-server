/**
 * Centralized strict input validation & sanitization helpers.
 * Protects against NoSQL operator injection, prototype pollution keys,
 * oversized strings, control characters, and malformed pagination.
 */

const ROOM_ID_REGEX = /^[a-zA-Z0-9_-]{6,32}$/;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function isPlainObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) {
    return false;
  }
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_KEYS.has(key) || key.startsWith('$')) {
      return false;
    }
  }
  return true;
}

function stripControlChars(str, { allowNewlines = false } = {}) {
  if (allowNewlines) {
    // Strip ASCII control characters except \n (0x0A) and \t (0x09)
    return str.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '');
  }
  return str.replace(/[\x00-\x1F\x7F]/g, '');
}

function validateRoomId(roomId) {
  if (typeof roomId !== 'string' || !ROOM_ID_REGEX.test(roomId)) {
    return { valid: false, error: 'Invalid roomId format.' };
  }
  return { valid: true, value: roomId };
}

function validateSenderName(senderName) {
  if (typeof senderName !== 'string') {
    return { valid: false, error: 'senderName is required.' };
  }
  const cleaned = stripControlChars(senderName, { allowNewlines: false }).trim();
  if (!cleaned) {
    return { valid: false, error: 'senderName is required.' };
  }
  if (cleaned.length > 30) {
    return { valid: false, error: 'senderName must be 30 characters or less.' };
  }
  return { valid: true, value: cleaned };
}

function validateMessageText(text) {
  if (typeof text !== 'string') {
    return { valid: false, error: 'text is required.' };
  }
  const cleaned = stripControlChars(text, { allowNewlines: true }).trim();
  if (!cleaned) {
    return { valid: false, error: 'text is required.' };
  }
  if (cleaned.length > 500) {
    return { valid: false, error: 'Message text must be 500 characters or less.' };
  }
  return { valid: true, value: cleaned };
}

function validateCreateRoomPayload(body) {
  if (!isPlainObject(body)) {
    return { valid: false, error: 'Invalid request body.' };
  }

  if (typeof body.roomName !== 'string') {
    return { valid: false, error: 'roomName is required.' };
  }
  const roomName = stripControlChars(body.roomName, { allowNewlines: false }).trim();
  if (!roomName) {
    return { valid: false, error: 'roomName is required.' };
  }
  if (roomName.length > 60) {
    return { valid: false, error: 'roomName must be 60 characters or less.' };
  }

  const rawHours = body.expireHours;
  if (
    rawHours === undefined ||
    rawHours === null ||
    typeof rawHours === 'object' ||
    typeof rawHours === 'boolean' ||
    (typeof rawHours === 'string' && rawHours.trim() === '')
  ) {
    return { valid: false, error: 'expireHours must be a number between 1 and 24.' };
  }

  const hours = Number(rawHours);
  if (!Number.isFinite(hours) || hours < 1 || hours > 24) {
    return { valid: false, error: 'expireHours must be a number between 1 and 24.' };
  }

  if (body.isPrivate !== undefined && typeof body.isPrivate !== 'boolean') {
    return { valid: false, error: 'isPrivate must be a boolean.' };
  }

  return {
    valid: true,
    value: {
      roomName,
      expireHours: hours,
      isPrivate: Boolean(body.isPrivate),
    },
  };
}

function validateMessagePayload(body) {
  if (!isPlainObject(body)) {
    return { valid: false, error: 'Invalid request body.' };
  }

  const senderCheck = validateSenderName(body.senderName);
  if (!senderCheck.valid) return senderCheck;

  const textCheck = validateMessageText(body.text);
  if (!textCheck.valid) return textCheck;

  return {
    valid: true,
    value: {
      senderName: senderCheck.value,
      text: textCheck.value,
    },
  };
}

function validateJoinPayload(payload) {
  if (!isPlainObject(payload)) {
    return { valid: false, error: 'Invalid join payload.' };
  }
  const roomCheck = validateRoomId(payload.roomId);
  if (!roomCheck.valid) return roomCheck;

  const senderCheck = validateSenderName(payload.senderName);
  if (!senderCheck.valid) return senderCheck;

  return {
    valid: true,
    value: {
      roomId: roomCheck.value,
      senderName: senderCheck.value,
    },
  };
}

function validatePaginationQuery(query) {
  if (!query || typeof query !== 'object') {
    return { valid: false, error: 'Invalid query parameters.' };
  }

  for (const key of Object.keys(query)) {
    if (key !== 'page' && key !== 'limit') {
      return { valid: false, error: 'Unsupported query parameter.' };
    }
  }

  let page = 1;
  let limit = 50;

  if (query.page !== undefined) {
    if (typeof query.page !== 'string' || !/^\d+$/.test(query.page)) {
      return { valid: false, error: 'page must be a positive integer.' };
    }
    page = Number(query.page);
    if (!Number.isSafeInteger(page) || page < 1 || page > 1000) {
      return { valid: false, error: 'page must be between 1 and 1000.' };
    }
  }

  if (query.limit !== undefined) {
    if (typeof query.limit !== 'string' || !/^\d+$/.test(query.limit)) {
      return { valid: false, error: 'limit must be a positive integer.' };
    }
    limit = Number(query.limit);
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) {
      return { valid: false, error: 'limit must be between 1 and 100.' };
    }
  }

  return { valid: true, value: { page, limit } };
}

module.exports = {
  ROOM_ID_REGEX,
  isPlainObject,
  stripControlChars,
  validateRoomId,
  validateSenderName,
  validateMessageText,
  validateCreateRoomPayload,
  validateMessagePayload,
  validateJoinPayload,
  validatePaginationQuery,
};
