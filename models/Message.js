const mongoose = require('mongoose');

const messageSchema = new mongoose.Schema({
  roomId: {
    type: String,
    required: true,
    maxlength: 32,
  },
  senderName: {
    type: String,
    required: true,
    trim: true,
    maxlength: 30,
  },
  participantId: {
    type: String,
    default: null,
    maxlength: 64,
  },
  text: {
    type: String,
    required: true,
    trim: true,
    maxlength: 1200,
  },
  iv: {
    type: String,
    default: null,
    maxlength: 64,
  },
  isHidden: {
    type: Boolean,
    default: false,
  },
  reportedBy: {
    type: [String],
    default: [],
    select: false,
  },
  type: {
    type: String,
    enum: ['chat', 'icebreaker', 'poll', 'challenge', 'qa'],
    default: 'chat',
  },
  burnAt: {
    type: Date,
    default: null,
  },
  reactions: {
    type: [
      {
        _id: false,
        emoji: { type: String, maxlength: 16 },
        reactors: [{ type: String, maxlength: 64 }],
      },
    ],
    default: [],
  },
  meta: {
    type: mongoose.Schema.Types.Mixed,
    default: null,
  },
  createdAt: {
    type: Date,
    default: Date.now,
  },
});

// Covers paginated fetch: filter by roomId, sort by createdAt — no in-memory sort needed
messageSchema.index({ roomId: 1, createdAt: -1 });

// Covers distinct('senderName', { roomId }) calls for totalJoined count
messageSchema.index({ roomId: 1, senderName: 1 });

// MongoDB TTL auto-purge for self-destructing Ghost Messages
messageSchema.index(
  { burnAt: 1 },
  { expireAfterSeconds: 0, partialFilterExpression: { burnAt: { $type: 'date' } } }
);

module.exports = mongoose.model('Message', messageSchema);
