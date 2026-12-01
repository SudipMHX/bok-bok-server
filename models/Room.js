const mongoose = require('mongoose');
const { ALLOWED_MOODS, ROOM_TEMPLATES } = require('../utils/constants');

const roomSchema = new mongoose.Schema({
  roomName: {
    type: String,
    required: true,
    trim: true,
    maxlength: 60,
  },
  roomId: {
    type: String,
    required: true,
    unique: true,
    maxlength: 32,
  },
  isPrivate: {
    type: Boolean,
    default: false,
  },
  mood: {
    type: String,
    enum: ALLOWED_MOODS,
    default: 'Chill',
  },
  template: {
    type: String,
    enum: ROOM_TEMPLATES,
    default: 'standard',
  },
  maxParticipants: {
    type: Number,
    min: 2,
    max: 100,
    default: 50,
  },
  isLocked: {
    type: Boolean,
    default: false,
  },
  isE2EE: {
    type: Boolean,
    default: false,
  },
  ownerUserId: {
    type: String,
    default: null,
    index: true,
  },
  adminTokenHash: {
    type: String,
    default: null,
    select: false,
  },
  passcodeHash: {
    type: String,
    default: null,
    select: false,
  },
  passcodeSalt: {
    type: String,
    default: null,
    select: false,
  },
  oneTimeInvites: {
    type: [
      {
        _id: false,
        tokenHash: { type: String, maxlength: 128 },
        createdAt: { type: Date, default: Date.now },
      },
    ],
    default: [],
    select: false,
  },
  createdAt: {
    type: Date,
    default: Date.now,
  },
  expiresAt: {
    type: Date,
    required: true,
    index: true, // used by cleanup job
  },
});

// Compound index: covers GET /api/rooms/public (filter by isPrivate + expiresAt, sort by createdAt)
roomSchema.index({ isPrivate: 1, expiresAt: 1, createdAt: -1 });

module.exports = mongoose.model('Room', roomSchema);
