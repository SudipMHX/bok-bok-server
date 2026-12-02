const mongoose = require('mongoose');
const ArcadeMatch = require('../models/ArcadeMatch');
const SystemEvent = require('../models/SystemEvent');
const DailyMetric = require('../models/DailyMetric');

function isCreateReady(Model) {
  return mongoose.connection.readyState === 1 || Model.create !== mongoose.Model.create;
}

function isUpdateReady(Model) {
  return mongoose.connection.readyState === 1 || Model.updateOne !== mongoose.Model.updateOne;
}

function getUtcDateKey(date = new Date()) {
  return date.toISOString().slice(0, 10);
}

/**
 * Increments persistent daily platform counters (survives ephemeral room/message purge).
 */
async function recordDailyMetric(increments = {}, date = new Date()) {
  if (!increments || typeof increments !== 'object') return;
  if (!isUpdateReady(DailyMetric)) return;

  const incPayload = {};
  for (const [k, v] of Object.entries(increments)) {
    if (typeof v === 'number' && v !== 0) {
      incPayload[k] = v;
    }
  }
  if (Object.keys(incPayload).length === 0) return;

  try {
    const dateKey = getUtcDateKey(date);
    await DailyMetric.updateOne(
      { date: dateKey },
      {
        $inc: incPayload,
        $set: { updatedAt: new Date() },
      },
      { upsert: true }
    ).maxTimeMS(4000);
  } catch {
    // non-fatal analytics failure
  }
}

/**
 * Persists a structured platform/security/audit event in MongoDB.
 */
async function recordSystemEvent({
  level = 'info',
  category = 'system',
  event,
  actorUserId = null,
  actorName = null,
  roomId = null,
  ip = null,
  detail = null,
  meta = null,
}) {
  if (!event || !isCreateReady(SystemEvent)) return null;
  try {
    return await SystemEvent.create({
      level,
      category: String(category).slice(0, 40),
      event: String(event).slice(0, 64),
      actorUserId: actorUserId ? String(actorUserId).slice(0, 64) : null,
      actorName: actorName ? String(actorName).slice(0, 40) : null,
      roomId: roomId ? String(roomId).slice(0, 36) : null,
      ip: ip ? String(ip).slice(0, 64) : null,
      detail: detail ? String(detail).slice(0, 240) : null,
      meta: meta || null,
    });
  } catch {
    return null;
  }
}

/**
 * Persists a completed arcade match (multiplayer or vs-bot, guest or signed-in).
 */
async function recordArcadeMatch({
  code,
  gameType,
  mode = 'multiplayer',
  isPrivate = false,
  players = [],
  winnerIndex = null,
  winnerName = null,
  isDraw = false,
  scoreLine = '0-0',
  durationMs = null,
  playedAt = new Date(),
}) {
  if (!code || !gameType) return null;
  recordDailyMetric({
    arcadeMatchesPlayed: 1,
    ...(mode === 'bot' ? { botMatchesPlayed: 1 } : { multiplayerMatchesPlayed: 1 }),
  }).catch(() => {});

  if (!isCreateReady(ArcadeMatch)) return null;
  try {
    return await ArcadeMatch.create({
      code: String(code).slice(0, 24),
      gameType,
      mode,
      isPrivate: Boolean(isPrivate),
      players: players.map((p, idx) => ({
        name: String(p?.name || `Player ${idx + 1}`).slice(0, 30),
        playerId: p?.playerId ? String(p.playerId).slice(0, 64) : null,
        userId: p?.userId ? String(p.userId).slice(0, 64) : null,
        isBot: Boolean(p?.isBot),
        seatIndex: Number.isInteger(p?.seatIndex) ? p.seatIndex : idx,
      })),
      winnerIndex: winnerIndex === 0 || winnerIndex === 1 ? winnerIndex : null,
      winnerName: winnerName ? String(winnerName).slice(0, 30) : null,
      isDraw: Boolean(isDraw),
      scoreLine: String(scoreLine || '0-0').slice(0, 24),
      durationMs: Number.isFinite(durationMs) && durationMs >= 0 ? Math.round(durationMs) : null,
      playedAt,
    });
  } catch {
    return null;
  }
}

module.exports = {
  getUtcDateKey,
  recordDailyMetric,
  recordSystemEvent,
  recordArcadeMatch,
};
