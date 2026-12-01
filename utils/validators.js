/**
 * Centralized strict input validation & sanitization helpers.
 * Protects against NoSQL operator injection, prototype pollution keys,
 * oversized strings, control characters, and malformed pagination.
 */

const {
  ALLOWED_GHOST_SECONDS,
  ALLOWED_REACTIONS,
  ALLOWED_MOODS,
  ROOM_TEMPLATES,
  CHALLENGE_KINDS,
  ICEBREAKER_CATEGORIES,
} = require('./constants');

const ROOM_ID_REGEX = /^[a-zA-Z0-9_-]{6,32}$/;
const PARTICIPANT_ID_REGEX = /^[a-zA-Z0-9_-]{8,64}$/;
const CLIENT_MSG_ID_REGEX = /^[a-zA-Z0-9_-]{4,64}$/;
const MESSAGE_ID_REGEX = /^[a-zA-Z0-9_-]{4,64}$/;
const ARCADE_CODE_REGEX = /^[A-Z0-9]{4,10}$/;
const ARCADE_GAME_TYPES = new Set(['tictactoe', 'connect4', 'rps', 'wordduel']);
const USERNAME_REGEX = /^[a-zA-Z0-9_]{3,24}$/;
const EMAIL_REGEX = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$/;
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

function validateParticipantId(participantId) {
  if (typeof participantId !== 'string' || !PARTICIPANT_ID_REGEX.test(participantId)) {
    return { valid: false, error: 'Invalid participantId format.' };
  }
  return { valid: true, value: participantId };
}

function validateClientMsgId(clientMsgId) {
  if (typeof clientMsgId !== 'string' || !CLIENT_MSG_ID_REGEX.test(clientMsgId)) {
    return { valid: false, error: 'Invalid clientMsgId format.' };
  }
  return { valid: true, value: clientMsgId };
}

function validateMessageId(messageId) {
  if (typeof messageId !== 'string' || !MESSAGE_ID_REGEX.test(messageId)) {
    return { valid: false, error: 'Invalid messageId format.' };
  }
  return { valid: true, value: messageId };
}

function validateGhostSeconds(ghostSeconds) {
  if (ghostSeconds === undefined || ghostSeconds === null) {
    return { valid: true, value: null };
  }
  if (typeof ghostSeconds !== 'number' || !ALLOWED_GHOST_SECONDS.has(ghostSeconds)) {
    return { valid: false, error: 'Invalid ghostSeconds value.' };
  }
  return { valid: true, value: ghostSeconds };
}

function validateReactionPayload(payload) {
  if (!isPlainObject(payload)) {
    return { valid: false, error: 'Invalid reaction payload.' };
  }
  const roomCheck = validateRoomId(payload.roomId);
  if (!roomCheck.valid) return roomCheck;

  const msgCheck = validateMessageId(payload.messageId);
  if (!msgCheck.valid) return msgCheck;

  if (typeof payload.emoji !== 'string' || !ALLOWED_REACTIONS.has(payload.emoji)) {
    return { valid: false, error: 'Unsupported reaction emoji.' };
  }

  return {
    valid: true,
    value: {
      roomId: roomCheck.value,
      messageId: msgCheck.value,
      emoji: payload.emoji,
    },
  };
}

function validateWhisperPayload(payload) {
  if (!isPlainObject(payload)) {
    return { valid: false, error: 'Invalid whisper payload.' };
  }
  const roomCheck = validateRoomId(payload.roomId);
  if (!roomCheck.valid) return roomCheck;

  const targetCheck = validateParticipantId(payload.targetParticipantId);
  if (!targetCheck.valid) return { valid: false, error: 'Invalid whisper recipient.' };

  const textCheck = validateMessageText(payload.text);
  if (!textCheck.valid) return textCheck;

  let replySnippet = null;
  if (payload.replySnippet !== undefined && payload.replySnippet !== null) {
    if (typeof payload.replySnippet !== 'string') {
      return { valid: false, error: 'Invalid replySnippet.' };
    }
    const cleanSnippet = stripControlChars(payload.replySnippet, { allowNewlines: false })
      .trim()
      .slice(0, 100);
    if (cleanSnippet) replySnippet = cleanSnippet;
  }

  return {
    valid: true,
    value: {
      roomId: roomCheck.value,
      targetParticipantId: targetCheck.value,
      text: textCheck.value,
      replySnippet,
    },
  };
}

function validateMoodPayload(payload) {
  if (!isPlainObject(payload)) {
    return { valid: false, error: 'Invalid mood payload.' };
  }
  const roomCheck = validateRoomId(payload.roomId);
  if (!roomCheck.valid) return roomCheck;

  if (typeof payload.mood !== 'string' || !ALLOWED_MOODS.includes(payload.mood)) {
    return { valid: false, error: 'Invalid room mood.' };
  }

  return {
    valid: true,
    value: { roomId: roomCheck.value, mood: payload.mood },
  };
}

function validateIcebreakerPayload(payload) {
  if (!isPlainObject(payload)) {
    return { valid: false, error: 'Invalid icebreaker payload.' };
  }
  const roomCheck = validateRoomId(payload.roomId);
  if (!roomCheck.valid) return roomCheck;

  let category = null;
  if (payload.category !== undefined && payload.category !== null) {
    if (typeof payload.category !== 'string' || !ICEBREAKER_CATEGORIES.includes(payload.category)) {
      return { valid: false, error: 'Invalid icebreaker category.' };
    }
    category = payload.category;
  }

  return {
    valid: true,
    value: { roomId: roomCheck.value, category },
  };
}

function validateBattlePayload(payload) {
  if (!isPlainObject(payload)) {
    return { valid: false, error: 'Invalid battle payload.' };
  }
  const roomCheck = validateRoomId(payload.roomId);
  if (!roomCheck.valid) return roomCheck;

  if (typeof payload.question !== 'string') {
    return { valid: false, error: 'Battle question is required.' };
  }
  const question = stripControlChars(payload.question, { allowNewlines: false }).trim();
  if (question.length < 3 || question.length > 140) {
    return { valid: false, error: 'Question must be between 3 and 140 characters.' };
  }

  if (!Array.isArray(payload.options) || payload.options.length < 2 || payload.options.length > 4) {
    return { valid: false, error: 'Provide between 2 and 4 options.' };
  }

  const options = [];
  for (const rawOpt of payload.options) {
    if (typeof rawOpt !== 'string') {
      return { valid: false, error: 'Invalid option text.' };
    }
    const clean = stripControlChars(rawOpt, { allowNewlines: false }).trim();
    if (!clean || clean.length > 60) {
      return { valid: false, error: 'Each option must be 1–60 characters.' };
    }
    options.push(clean);
  }

  const durationSeconds = payload.durationSeconds === 30 ? 30 : 60;
  return {
    valid: true,
    value: {
      roomId: roomCheck.value,
      question,
      options,
      durationSeconds,
    },
  };
}

function validateVotePayload(payload) {
  if (!isPlainObject(payload)) {
    return { valid: false, error: 'Invalid vote payload.' };
  }
  const roomCheck = validateRoomId(payload.roomId);
  if (!roomCheck.valid) return roomCheck;

  const msgCheck = validateMessageId(payload.messageId);
  if (!msgCheck.valid) return msgCheck;

  if (typeof payload.optionId !== 'string' || !/^opt_[0-3]$/.test(payload.optionId)) {
    return { valid: false, error: 'Invalid optionId.' };
  }

  return {
    valid: true,
    value: {
      roomId: roomCheck.value,
      messageId: msgCheck.value,
      optionId: payload.optionId,
    },
  };
}

function validateChallengePayload(payload) {
  if (!isPlainObject(payload)) {
    return { valid: false, error: 'Invalid challenge payload.' };
  }
  const roomCheck = validateRoomId(payload.roomId);
  if (!roomCheck.valid) return roomCheck;

  let kind = null;
  if (payload.kind !== undefined && payload.kind !== null) {
    if (typeof payload.kind !== 'string' || !CHALLENGE_KINDS.includes(payload.kind)) {
      return { valid: false, error: 'Invalid challenge type.' };
    }
    kind = payload.kind;
  }

  return {
    valid: true,
    value: { roomId: roomCheck.value, kind },
  };
}

function validateUpvotePayload(payload) {
  if (!isPlainObject(payload)) {
    return { valid: false, error: 'Invalid upvote payload.' };
  }
  const roomCheck = validateRoomId(payload.roomId);
  if (!roomCheck.valid) return roomCheck;

  const msgCheck = validateMessageId(payload.messageId);
  if (!msgCheck.valid) return msgCheck;

  return {
    valid: true,
    value: { roomId: roomCheck.value, messageId: msgCheck.value },
  };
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

function validateMessageText(text, { isE2EE = false } = {}) {
  if (typeof text !== 'string') {
    return { valid: false, error: 'text is required.' };
  }
  const cleaned = stripControlChars(text, { allowNewlines: !isE2EE }).trim();
  if (!cleaned) {
    return { valid: false, error: 'text is required.' };
  }
  const maxLen = isE2EE ? 1200 : 500;
  if (cleaned.length > maxLen) {
    return { valid: false, error: `Message text must be ${maxLen} characters or less.` };
  }
  return { valid: true, value: cleaned };
}

function validateE2eeIv(iv) {
  if (iv === undefined || iv === null) {
    return { valid: true, value: null };
  }
  if (typeof iv !== 'string' || !/^[a-zA-Z0-9_-]{12,64}$/.test(iv)) {
    return { valid: false, error: 'Invalid encryption IV.' };
  }
  return { valid: true, value: iv };
}

function validateReportPayload(payload) {
  if (!isPlainObject(payload)) {
    return { valid: false, error: 'Invalid report payload.' };
  }
  const roomCheck = validateRoomId(payload.roomId);
  if (!roomCheck.valid) return roomCheck;
  const msgCheck = validateMessageId(payload.messageId);
  if (!msgCheck.valid) return msgCheck;
  return { valid: true, value: { roomId: roomCheck.value, messageId: msgCheck.value } };
}

function validateArcadeCode(code) {
  if (typeof code !== 'string') {
    return { valid: false, error: 'Invalid table code.' };
  }
  const clean = code.trim().toUpperCase();
  if (!ARCADE_CODE_REGEX.test(clean)) {
    return { valid: false, error: 'Table code must be 4–10 alphanumeric characters.' };
  }
  return { valid: true, value: clean };
}

function validateArcadeCreatePayload(payload) {
  if (!isPlainObject(payload)) {
    return { valid: false, error: 'Invalid arcade payload.' };
  }
  if (typeof payload.gameType !== 'string' || !ARCADE_GAME_TYPES.has(payload.gameType)) {
    return { valid: false, error: 'Unsupported game type.' };
  }
  const nameCheck = validateSenderName(payload.playerName);
  if (!nameCheck.valid) return { valid: false, error: 'Player nickname is required (max 30 chars).' };
  if (payload.isPrivate !== undefined && typeof payload.isPrivate !== 'boolean') {
    return { valid: false, error: 'isPrivate must be a boolean.' };
  }
  let playerId = null;
  if (payload.playerId !== undefined && payload.playerId !== null) {
    const pidCheck = validateParticipantId(payload.playerId);
    if (!pidCheck.valid) return pidCheck;
    playerId = pidCheck.value;
  }
  return {
    valid: true,
    value: {
      gameType: payload.gameType,
      playerName: nameCheck.value,
      isPrivate: Boolean(payload.isPrivate),
      playerId,
    },
  };
}

function validateArcadeJoinPayload(payload) {
  if (!isPlainObject(payload)) {
    return { valid: false, error: 'Invalid arcade join payload.' };
  }
  const codeCheck = validateArcadeCode(payload.code);
  if (!codeCheck.valid) return codeCheck;
  const nameCheck = validateSenderName(payload.playerName);
  if (!nameCheck.valid) return { valid: false, error: 'Player nickname is required (max 30 chars).' };
  let playerId = null;
  if (payload.playerId !== undefined && payload.playerId !== null) {
    const pidCheck = validateParticipantId(payload.playerId);
    if (!pidCheck.valid) return pidCheck;
    playerId = pidCheck.value;
  }
  return {
    valid: true,
    value: { code: codeCheck.value, playerName: nameCheck.value, playerId },
  };
}

function validateArcadeMovePayload(payload) {
  if (!isPlainObject(payload)) {
    return { valid: false, error: 'Invalid move payload.' };
  }
  const codeCheck = validateArcadeCode(payload.code);
  if (!codeCheck.valid) return codeCheck;
  if (!isPlainObject(payload.move)) {
    return { valid: false, error: 'Invalid move object.' };
  }
  return {
    valid: true,
    value: { code: codeCheck.value, move: payload.move },
  };
}

function validateUsername(username) {
  if (typeof username !== 'string') {
    return { valid: false, error: 'Username is required.' };
  }
  const clean = username.trim();
  if (!USERNAME_REGEX.test(clean)) {
    return {
      valid: false,
      error: 'Username must be 3–24 characters using letters, numbers, or underscores.',
    };
  }
  return { valid: true, value: clean };
}

function validateEmail(email) {
  if (typeof email !== 'string') {
    return { valid: false, error: 'Email is required.' };
  }
  const clean = stripControlChars(email, { allowNewlines: false }).trim();
  if (!clean || clean.length > 120 || !EMAIL_REGEX.test(clean)) {
    return { valid: false, error: 'Please provide a valid email address.' };
  }
  return { valid: true, value: clean.toLowerCase() };
}

function validateSignupPayload(body) {
  if (!isPlainObject(body)) {
    return { valid: false, error: 'Invalid request body.' };
  }
  const userCheck = validateUsername(body.username);
  if (!userCheck.valid) return userCheck;

  const emailCheck = validateEmail(body.email);
  if (!emailCheck.valid) return emailCheck;

  if (typeof body.password !== 'string' || body.password.length < 8 || body.password.length > 72) {
    return { valid: false, error: 'Password must be between 8 and 72 characters.' };
  }
  return {
    valid: true,
    value: {
      username: userCheck.value,
      email: emailCheck.value,
      password: body.password,
    },
  };
}

function validateSigninPayload(body) {
  if (!isPlainObject(body)) {
    return { valid: false, error: 'Invalid request body.' };
  }
  const rawIdentifier = body.identifier ?? body.username ?? body.email;
  if (typeof rawIdentifier !== 'string') {
    return { valid: false, error: 'Username or email is required.' };
  }
  const identifier = stripControlChars(rawIdentifier, { allowNewlines: false }).trim();
  if (!identifier || identifier.length > 120) {
    return { valid: false, error: 'Username or email is required.' };
  }
  if (typeof body.password !== 'string' || body.password.length < 8 || body.password.length > 72) {
    return { valid: false, error: 'Password must be between 8 and 72 characters.' };
  }
  return {
    valid: true,
    value: {
      identifier: identifier.toLowerCase(),
      isEmail: identifier.includes('@'),
      password: body.password,
    },
  };
}

function validateForgotPasswordPayload(body) {
  if (!isPlainObject(body)) {
    return { valid: false, error: 'Invalid request body.' };
  }
  const emailCheck = validateEmail(body.email);
  if (!emailCheck.valid) return emailCheck;
  return { valid: true, value: { email: emailCheck.value } };
}

function validateResetPasswordPayload(body) {
  if (!isPlainObject(body)) {
    return { valid: false, error: 'Invalid request body.' };
  }
  const emailCheck = validateEmail(body.email);
  if (!emailCheck.valid) return emailCheck;

  if (typeof body.code !== 'string') {
    return { valid: false, error: 'Reset code is required.' };
  }
  const code = stripControlChars(body.code, { allowNewlines: false }).trim().toUpperCase();
  if (!/^[A-Z0-9]{6,16}$/.test(code)) {
    return { valid: false, error: 'Invalid reset code format.' };
  }

  if (typeof body.newPassword !== 'string' || body.newPassword.length < 8 || body.newPassword.length > 72) {
    return { valid: false, error: 'New password must be between 8 and 72 characters.' };
  }

  return {
    valid: true,
    value: {
      email: emailCheck.value,
      code,
      newPassword: body.newPassword,
    },
  };
}

function validateAuthPayload(body) {
  return validateSignupPayload(body);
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

  if (body.isE2EE !== undefined && typeof body.isE2EE !== 'boolean') {
    return { valid: false, error: 'isE2EE must be a boolean.' };
  }

  let template = 'standard';
  if (body.template !== undefined) {
    if (typeof body.template !== 'string' || !ROOM_TEMPLATES.includes(body.template)) {
      return { valid: false, error: 'Invalid room template.' };
    }
    template = body.template;
  }

  let maxParticipants = 50;
  if (body.maxParticipants !== undefined && body.maxParticipants !== null) {
    if (typeof body.maxParticipants !== 'number' && typeof body.maxParticipants !== 'string') {
      return { valid: false, error: 'maxParticipants must be a number between 2 and 100.' };
    }
    const parsedCap = Number(body.maxParticipants);
    if (!Number.isInteger(parsedCap) || parsedCap < 2 || parsedCap > 100) {
      return { valid: false, error: 'maxParticipants must be an integer between 2 and 100.' };
    }
    maxParticipants = parsedCap;
  }

  let passcode = null;
  if (body.passcode !== undefined && body.passcode !== null && body.passcode !== '') {
    if (typeof body.passcode !== 'string') {
      return { valid: false, error: 'passcode must be a string.' };
    }
    const cleanPass = stripControlChars(body.passcode, { allowNewlines: false }).trim();
    if (cleanPass.length < 4 || cleanPass.length > 40) {
      return { valid: false, error: 'Passcode must be between 4 and 40 characters.' };
    }
    passcode = cleanPass;
  }

  return {
    valid: true,
    value: {
      roomName,
      expireHours: hours,
      isPrivate: Boolean(body.isPrivate),
      isE2EE: Boolean(body.isE2EE) && Boolean(body.isPrivate),
      template,
      maxParticipants,
      passcode,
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

  let participantId = null;
  if (payload.participantId !== undefined) {
    const pidCheck = validateParticipantId(payload.participantId);
    if (!pidCheck.valid) return pidCheck;
    participantId = pidCheck.value;
  }

  const accessTicket =
    typeof payload.accessTicket === 'string' && payload.accessTicket.length <= 200
      ? payload.accessTicket
      : null;
  const passcode =
    typeof payload.passcode === 'string' && payload.passcode.length <= 64
      ? payload.passcode
      : null;
  const inviteToken =
    typeof payload.inviteToken === 'string' && /^[a-zA-Z0-9_-]{8,128}$/.test(payload.inviteToken)
      ? payload.inviteToken
      : null;

  return {
    valid: true,
    value: {
      roomId: roomCheck.value,
      senderName: senderCheck.value,
      participantId,
      accessTicket,
      passcode,
      inviteToken,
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
  PARTICIPANT_ID_REGEX,
  CLIENT_MSG_ID_REGEX,
  MESSAGE_ID_REGEX,
  isPlainObject,
  stripControlChars,
  validateRoomId,
  validateParticipantId,
  validateClientMsgId,
  validateMessageId,
  validateGhostSeconds,
  validateReactionPayload,
  validateWhisperPayload,
  validateMoodPayload,
  validateIcebreakerPayload,
  validateBattlePayload,
  validateVotePayload,
  validateChallengePayload,
  validateUpvotePayload,
  validateE2eeIv,
  validateReportPayload,
  validateArcadeCode,
  validateArcadeCreatePayload,
  validateArcadeJoinPayload,
  validateArcadeMovePayload,
  validateUsername,
  validateEmail,
  validateAuthPayload,
  validateSignupPayload,
  validateSigninPayload,
  validateForgotPasswordPayload,
  validateResetPasswordPayload,
  validateSenderName,
  validateMessageText,
  validateCreateRoomPayload,
  validateMessagePayload,
  validateJoinPayload,
  validatePaginationQuery,
};
