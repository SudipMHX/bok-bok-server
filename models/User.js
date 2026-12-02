const mongoose = require('mongoose');

const userSchema = new mongoose.Schema({
  username: {
    type: String,
    required: true,
    trim: true,
    minlength: 3,
    maxlength: 24,
  },
  usernameLower: {
    type: String,
    required: true,
    unique: true,
    lowercase: true,
    trim: true,
    maxlength: 24,
  },
  email: {
    type: String,
    required: true,
    trim: true,
    maxlength: 120,
  },
  emailLower: {
    type: String,
    required: true,
    unique: true,
    lowercase: true,
    trim: true,
    maxlength: 120,
  },
  passwordHash: {
    type: String,
    required: true,
    select: false,
  },
  passwordSalt: {
    type: String,
    required: true,
    select: false,
  },
  resetCodeHash: {
    type: String,
    default: null,
    select: false,
  },
  resetCodeExpiresAt: {
    type: Date,
    default: null,
    select: false,
  },
  resetAttempts: {
    type: Number,
    default: 0,
    select: false,
  },
  role: {
    type: String,
    enum: ['user', 'admin'],
    default: 'user',
  },
  isBanned: {
    type: Boolean,
    default: false,
  },
  lastLoginAt: {
    type: Date,
    default: null,
  },
  lastActiveAt: {
    type: Date,
    default: null,
  },
  stats: {
    roomsCreated: { type: Number, default: 0 },
    messagesSent: { type: Number, default: 0 },
    gamesPlayed: { type: Number, default: 0 },
    gamesWon: { type: Number, default: 0 },
    gamesLost: { type: Number, default: 0 },
    gamesDrawn: { type: Number, default: 0 },
  },
  recentRooms: {
    type: [
      {
        _id: false,
        roomId: { type: String, maxlength: 32 },
        roomName: { type: String, maxlength: 60 },
        template: { type: String, default: 'standard' },
        role: { type: String, enum: ['host', 'guest'], default: 'guest' },
        joinedAt: { type: Date, default: Date.now },
      },
    ],
    default: [],
  },
  recentMatches: {
    type: [
      {
        _id: false,
        code: { type: String, maxlength: 16 },
        gameType: { type: String, maxlength: 24 },
        opponentName: { type: String, maxlength: 30 },
        result: { type: String, enum: ['win', 'loss', 'draw'] },
        scoreLine: { type: String, maxlength: 24 },
        playedAt: { type: Date, default: Date.now },
      },
    ],
    default: [],
  },
  createdAt: {
    type: Date,
    default: Date.now,
  },
});

module.exports = mongoose.model('User', userSchema);
