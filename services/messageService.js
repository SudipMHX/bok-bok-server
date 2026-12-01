const mongoose = require('mongoose');
const leoProfanity = require('leo-profanity');
const Room = require('../models/Room');
const Message = require('../models/Message');
const { inspectSuspiciousLinks } = require('../utils/linkSafety');

function cleanProfanity(text) {
  try {
    return leoProfanity.clean(text);
  } catch {
    return text;
  }
}

function serializeReactions(reactions = []) {
  if (!Array.isArray(reactions)) return [];
  return reactions
    .filter((r) => r && r.emoji && Array.isArray(r.reactors) && r.reactors.length > 0)
    .map((r) => ({
      emoji: r.emoji,
      count: r.reactors.length,
      reactors: r.reactors,
    }));
}

function serializeMeta(type, meta) {
  if (!meta) return null;
  if (type === 'poll') {
    return {
      question: meta.question,
      options: (meta.options || []).map((o) => ({
        id: o.id,
        label: o.label,
        votes: o.votes || 0,
      })),
      totalVotes: Array.isArray(meta.voterIds) ? meta.voterIds.length : meta.totalVotes || 0,
      closesAt: meta.closesAt || null,
    };
  }
  if (type === 'qa' || Array.isArray(meta.upvoters)) {
    const upvoters = Array.isArray(meta.upvoters) ? meta.upvoters : [];
    return {
      upvotes: upvoters.length,
      upvoters,
      answered: Boolean(meta.answered),
    };
  }
  return meta;
}

function serializeMessage(doc) {
  if (!doc) return null;
  const type = doc.type || 'chat';
  return {
    _id: doc._id,
    roomId: doc.roomId,
    senderName: doc.senderName,
    participantId: doc.participantId || null,
    text: doc.text,
    iv: doc.iv || null,
    type,
    burnAt: doc.burnAt || null,
    reactions: serializeReactions(doc.reactions),
    meta: serializeMeta(type, doc.meta),
    createdAt: doc.createdAt,
  };
}

/**
 * Verifies the room exists and has not expired, checks links/profanity (for plaintext), and saves.
 */
async function createRoomMessage({
  roomId,
  senderName,
  participantId = null,
  text,
  iv = null,
  ghostSeconds = null,
  type = 'chat',
  meta = null,
}) {
  const room = await Room.findOne({
    roomId,
    expiresAt: mongoose.trusted({ $gt: new Date() }),
  })
    .select('roomId isE2EE -_id')
    .maxTimeMS(5000)
    .lean();

  if (!room) {
    return {
      ok: false,
      status: 404,
      message: 'Room not found or has expired.',
    };
  }

  let finalText = text;
  let finalMeta = meta;

  if (room.isE2EE && type === 'chat') {
    if (!iv) {
      return {
        ok: false,
        status: 400,
        message: 'Encryption IV is required for E2EE rooms.',
      };
    }
  } else if (type === 'chat') {
    const linkCheck = inspectSuspiciousLinks(text);
    if (linkCheck.blocked) {
      return {
        ok: false,
        status: 400,
        message: linkCheck.reason,
      };
    }
    if (linkCheck.flagged) {
      finalMeta = { ...(finalMeta || {}), linkWarning: true };
    }
    finalText = cleanProfanity(text);
  }

  const burnAt = ghostSeconds ? new Date(Date.now() + ghostSeconds * 1000) : null;

  const savedMessage = await Message.create({
    roomId,
    senderName,
    participantId,
    text: finalText,
    iv: room.isE2EE ? iv : null,
    type,
    burnAt,
    reactions: [],
    meta: finalMeta,
  });

  return {
    ok: true,
    data: serializeMessage(savedMessage),
  };
}

/**
 * Toggles an emoji reaction on an active message for a given participantId.
 */
async function toggleMessageReaction({ roomId, messageId, participantId, emoji }) {
  if (mongoose.connection?.readyState === 1 && !mongoose.isValidObjectId(messageId)) {
    return { ok: false, status: 400, message: 'Invalid messageId format.' };
  }

  const now = new Date();
  const roomExists = await Room.exists({
    roomId,
    expiresAt: mongoose.trusted({ $gt: now }),
  }).maxTimeMS(5000);

  if (!roomExists) {
    return { ok: false, status: 404, message: 'Room not found or has expired.' };
  }

  const msg = await Message.findOne({ _id: messageId, roomId }).maxTimeMS(5000).lean();
  if (!msg || (msg.burnAt && new Date(msg.burnAt) <= now)) {
    return { ok: false, status: 404, message: 'Message not found or already burned.' };
  }

  const current = Array.isArray(msg.reactions)
    ? msg.reactions.map((r) => ({ emoji: r.emoji, reactors: [...(r.reactors || [])] }))
    : [];

  let entry = current.find((r) => r.emoji === emoji);
  if (!entry) {
    if (current.length >= 6) {
      return { ok: false, status: 400, message: 'Reaction limit reached for this message.' };
    }
    entry = { emoji, reactors: [participantId] };
    current.push(entry);
  } else if (entry.reactors.includes(participantId)) {
    entry.reactors = entry.reactors.filter((p) => p !== participantId);
  } else {
    entry.reactors.push(participantId);
  }

  const nextReactions = current.filter((r) => r.reactors.length > 0);
  await Message.updateOne(
    { _id: messageId, roomId },
    { $set: { reactions: nextReactions } }
  ).maxTimeMS(5000);

  return {
    ok: true,
    data: {
      messageId: String(msg._id),
      reactions: serializeReactions(nextReactions),
    },
  };
}

/**
 * Finds and deletes expired Ghost Messages, notifying active rooms via Socket.IO.
 */
async function purgeExpiredGhostMessages(io) {
  const now = new Date();
  const expired = await Message.find({
    burnAt: mongoose.trusted({ $ne: null, $lte: now }),
  })
    .select('_id roomId')
    .limit(500)
    .maxTimeMS(5000)
    .lean();

  if (!expired || expired.length === 0) return 0;

  const ids = expired.map((m) => m._id);
  await Message.deleteMany({ _id: mongoose.trusted({ $in: ids }) });

  if (io) {
    const byRoom = new Map();
    for (const m of expired) {
      if (!byRoom.has(m.roomId)) byRoom.set(m.roomId, []);
      byRoom.get(m.roomId).push(String(m._id));
    }
    for (const [roomId, messageIds] of byRoom.entries()) {
      io.to(roomId).emit('message_expired', { messageIds });
    }
  }

  return expired.length;
}

/**
 * Records a single anonymous vote per participantId on an active Decision Battle poll.
 */
async function castBattleVote({ roomId, messageId, participantId, optionId }) {
  if (mongoose.connection?.readyState === 1 && !mongoose.isValidObjectId(messageId)) {
    return { ok: false, status: 400, message: 'Invalid messageId format.' };
  }

  const now = new Date();
  const roomExists = await Room.exists({
    roomId,
    expiresAt: mongoose.trusted({ $gt: now }),
  }).maxTimeMS(5000);
  if (!roomExists) {
    return { ok: false, status: 404, message: 'Room not found or has expired.' };
  }

  const msg = await Message.findOne({ _id: messageId, roomId }).maxTimeMS(5000).lean();
  if (!msg || msg.type !== 'poll' || !msg.meta) {
    return { ok: false, status: 404, message: 'Decision battle not found.' };
  }
  if (msg.meta.closesAt && new Date(msg.meta.closesAt) <= now) {
    return { ok: false, status: 400, message: 'Voting for this battle has ended.' };
  }

  const voterIds = Array.isArray(msg.meta.voterIds) ? [...msg.meta.voterIds] : [];
  if (voterIds.includes(participantId)) {
    return { ok: false, status: 409, message: 'You have already voted in this battle.' };
  }

  const options = (msg.meta.options || []).map((o) => ({ ...o }));
  const targetOpt = options.find((o) => o.id === optionId);
  if (!targetOpt) {
    return { ok: false, status: 400, message: 'Option not found.' };
  }
  targetOpt.votes = (targetOpt.votes || 0) + 1;
  voterIds.push(participantId);

  const nextMeta = {
    ...msg.meta,
    options,
    voterIds,
  };

  await Message.updateOne(
    { _id: messageId, roomId },
    { $set: { meta: nextMeta } }
  ).maxTimeMS(5000);

  return {
    ok: true,
    data: {
      messageId: String(msg._id),
      meta: serializeMeta('poll', nextMeta),
    },
  };
}

/**
 * Toggles an upvote on a message/question in Q&A Stage rooms.
 */
async function toggleQuestionUpvote({ roomId, messageId, participantId }) {
  if (mongoose.connection?.readyState === 1 && !mongoose.isValidObjectId(messageId)) {
    return { ok: false, status: 400, message: 'Invalid messageId format.' };
  }

  const now = new Date();
  const roomExists = await Room.exists({
    roomId,
    expiresAt: mongoose.trusted({ $gt: now }),
  }).maxTimeMS(5000);
  if (!roomExists) {
    return { ok: false, status: 404, message: 'Room not found or has expired.' };
  }

  const msg = await Message.findOne({ _id: messageId, roomId }).maxTimeMS(5000).lean();
  if (!msg || (msg.type !== 'chat' && msg.type !== 'qa')) {
    return { ok: false, status: 404, message: 'Question not found.' };
  }

  const currentUpvoters = Array.isArray(msg.meta?.upvoters) ? [...msg.meta.upvoters] : [];
  const nextUpvoters = currentUpvoters.includes(participantId)
    ? currentUpvoters.filter((p) => p !== participantId)
    : [...currentUpvoters, participantId];

  const nextMeta = {
    ...(msg.meta || {}),
    upvoters: nextUpvoters,
    upvotes: nextUpvoters.length,
  };

  await Message.updateOne(
    { _id: messageId, roomId },
    { $set: { meta: nextMeta } }
  ).maxTimeMS(5000);

  return {
    ok: true,
    data: {
      messageId: String(msg._id),
      meta: serializeMeta('qa', nextMeta),
    },
  };
}

/**
 * Records an anonymous abuse report on a message and hides it once threshold is met.
 */
async function reportRoomMessage({ roomId, messageId, participantId, activeRoomCount = 2 }) {
  if (mongoose.connection?.readyState === 1 && !mongoose.isValidObjectId(messageId)) {
    return { ok: false, status: 400, message: 'Invalid messageId format.' };
  }

  const now = new Date();
  const roomExists = await Room.exists({
    roomId,
    expiresAt: mongoose.trusted({ $gt: now }),
  }).maxTimeMS(5000);
  if (!roomExists) {
    return { ok: false, status: 404, message: 'Room not found or has expired.' };
  }

  const msg = await Message.findOne({ _id: messageId, roomId })
    .select('roomId participantId isHidden +reportedBy')
    .maxTimeMS(5000)
    .lean();

  if (!msg || msg.isHidden) {
    return { ok: false, status: 404, message: 'Message not found.' };
  }
  if (msg.participantId && msg.participantId === participantId) {
    return { ok: false, status: 400, message: 'Cannot report your own message.' };
  }

  const reportedBy = Array.isArray(msg.reportedBy) ? [...msg.reportedBy] : [];
  if (reportedBy.includes(participantId)) {
    return { ok: false, status: 409, message: 'You have already reported this message.' };
  }

  reportedBy.push(participantId);
  const threshold = Math.max(2, Math.min(3, Math.ceil(activeRoomCount * 0.5)));
  const isHidden = reportedBy.length >= threshold;

  await Message.updateOne(
    { _id: messageId, roomId },
    { $set: { reportedBy, isHidden } }
  ).maxTimeMS(5000);

  return {
    ok: true,
    data: {
      messageId: String(msg._id),
      hidden: isHidden,
      reportCount: reportedBy.length,
    },
  };
}

module.exports = {
  cleanProfanity,
  serializeReactions,
  serializeMeta,
  serializeMessage,
  createRoomMessage,
  toggleMessageReaction,
  purgeExpiredGhostMessages,
  castBattleVote,
  toggleQuestionUpvote,
  reportRoomMessage,
};
