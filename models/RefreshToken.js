const mongoose = require('mongoose');

const refreshTokenSchema = new mongoose.Schema({
  userId: {
    type: mongoose.Schema.Types.ObjectId,
    ref: 'User',
    required: true,
    index: true,
  },
  tokenId: {
    type: String,
    required: true,
    unique: true,
    maxlength: 64,
  },
  tokenHash: {
    type: String,
    required: true,
    unique: true,
    maxlength: 128,
  },
  expiresAt: {
    type: Date,
    required: true,
  },
  revokedAt: {
    type: Date,
    default: null,
  },
  replacedByTokenId: {
    type: String,
    default: null,
    maxlength: 64,
  },
  userAgent: {
    type: String,
    default: null,
    maxlength: 160,
  },
  ip: {
    type: String,
    default: null,
    maxlength: 64,
  },
  createdAt: {
    type: Date,
    default: Date.now,
  },
});

refreshTokenSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

module.exports = mongoose.model('RefreshToken', refreshTokenSchema);
