const mongoose = require('mongoose');

const dailyMetricSchema = new mongoose.Schema({
  date: {
    type: String, // YYYY-MM-DD (UTC)
    required: true,
    unique: true,
    maxlength: 10,
  },
  usersSignedUp: { type: Number, default: 0 },
  usersSignedIn: { type: Number, default: 0 },
  roomsCreated: { type: Number, default: 0 },
  publicRoomsCreated: { type: Number, default: 0 },
  privateRoomsCreated: { type: Number, default: 0 },
  e2eeRoomsCreated: { type: Number, default: 0 },
  messagesSent: { type: Number, default: 0 },
  whispersSent: { type: Number, default: 0 },
  icebreakersDrawn: { type: Number, default: 0 },
  battlesCreated: { type: Number, default: 0 },
  challengesDrawn: { type: Number, default: 0 },
  reportsSubmitted: { type: Number, default: 0 },
  arcadeMatchesPlayed: { type: Number, default: 0 },
  multiplayerMatchesPlayed: { type: Number, default: 0 },
  botMatchesPlayed: { type: Number, default: 0 },
  securityBlocks: { type: Number, default: 0 },
  updatedAt: { type: Date, default: Date.now },
});

dailyMetricSchema.index({ date: -1 });

module.exports = mongoose.model('DailyMetric', dailyMetricSchema);
