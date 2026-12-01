const mongoose = require('mongoose');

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
