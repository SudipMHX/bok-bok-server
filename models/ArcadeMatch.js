const mongoose = require('mongoose');

const arcadeMatchSchema = new mongoose.Schema({
  code: {
    type: String,
    required: true,
    maxlength: 24,
  },
  gameType: {
    type: String,
    enum: ['tictactoe', 'connect4', 'rps', 'wordduel'],
    required: true,
  },
  mode: {
    type: String,
    enum: ['multiplayer', 'bot'],
    default: 'multiplayer',
  },
  isPrivate: {
    type: Boolean,
    default: false,
  },
  players: {
    type: [
      {
        _id: false,
        name: { type: String, maxlength: 30 },
        playerId: { type: String, default: null, maxlength: 64 },
        userId: { type: String, default: null, maxlength: 64 },
        isBot: { type: Boolean, default: false },
        seatIndex: { type: Number, default: 0 },
      },
    ],
    default: [],
  },
  winnerIndex: {
    type: Number,
    default: null,
  },
  winnerName: {
    type: String,
    default: null,
    maxlength: 30,
  },
  isDraw: {
    type: Boolean,
    default: false,
  },
  scoreLine: {
    type: String,
    default: '0-0',
    maxlength: 24,
  },
  durationMs: {
    type: Number,
    default: null,
  },
  playedAt: {
    type: Date,
    default: Date.now,
    index: true,
  },
});

arcadeMatchSchema.index({ gameType: 1, playedAt: -1 });
arcadeMatchSchema.index({ mode: 1, playedAt: -1 });

module.exports = mongoose.model('ArcadeMatch', arcadeMatchSchema);
