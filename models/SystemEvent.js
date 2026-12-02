const mongoose = require('mongoose');

const systemEventSchema = new mongoose.Schema({
  level: {
    type: String,
    enum: ['info', 'warn', 'error'],
    default: 'info',
  },
  category: {
    type: String,
    required: true,
    maxlength: 40,
    index: true,
  },
  event: {
    type: String,
    required: true,
    maxlength: 64,
    index: true,
  },
  actorUserId: {
    type: String,
    default: null,
    maxlength: 64,
  },
  actorName: {
    type: String,
    default: null,
    maxlength: 40,
  },
  roomId: {
    type: String,
    default: null,
    maxlength: 36,
  },
  ip: {
    type: String,
    default: null,
    maxlength: 64,
  },
  detail: {
    type: String,
    default: null,
    maxlength: 240,
  },
  meta: {
    type: mongoose.Schema.Types.Mixed,
    default: null,
  },
  createdAt: {
    type: Date,
    default: Date.now,
    index: true,
  },
});

systemEventSchema.index({ createdAt: -1 });
systemEventSchema.index({ category: 1, createdAt: -1 });

module.exports = mongoose.model('SystemEvent', systemEventSchema);
