const User = require('../models/User');
const ArcadeMatch = require('../models/ArcadeMatch');
const DailyMetric = require('../models/DailyMetric');
const SystemEvent = require('../models/SystemEvent');
const { hashPasscode } = require('./cryptoTokens');
const { getUtcDateKey } = require('../services/analyticsService');

const SEED_ADMIN = {
  username: process.env.SEED_ADMIN_USERNAME || 'SudipMHX',
  email: process.env.SEED_ADMIN_EMAIL || 'sudipmhx@gmail.com',
  password: process.env.SEED_ADMIN_PASSWORD || 'SudipMHX',
};

/**
 * Ensures all existing users have a role and upserts the seed admin user (SudipMHX).
 * Optionally seeds 14-day DailyMetric, ArcadeMatch, and SystemEvent data when empty.
 */
async function ensureSeedAdmin({ seedAnalytics = false } = {}) {
  // 1. Backfill role on any legacy user documents missing `role`
  await User.updateMany(
    { $or: [{ role: { $exists: false } }, { role: null }] },
    { $set: { role: 'user' } }
  );

  // 2. Upsert seed admin account
  const usernameLower = SEED_ADMIN.username.trim().toLowerCase();
  const emailLower = SEED_ADMIN.email.trim().toLowerCase();
  const existing = await User.findOne({
    $or: [{ usernameLower }, { emailLower }],
  }).lean();

  const { salt, hash } = hashPasscode(SEED_ADMIN.password);
  const now = new Date();

  let adminUser;
  if (existing) {
    await User.updateOne(
      { _id: existing._id },
      {
        $set: {
          username: SEED_ADMIN.username,
          usernameLower,
          email: SEED_ADMIN.email,
          emailLower,
          passwordHash: hash,
          passwordSalt: salt,
          role: 'admin',
          isBanned: false,
          lastActiveAt: existing.lastActiveAt || now,
        },
      }
    );
    adminUser = await User.findOne({ _id: existing._id }).lean();
  } else {
    adminUser = await User.create({
      username: SEED_ADMIN.username,
      usernameLower,
      email: SEED_ADMIN.email,
      emailLower,
      passwordHash: hash,
      passwordSalt: salt,
      role: 'admin',
      isBanned: false,
      lastLoginAt: now,
      lastActiveAt: now,
    });
  }

  let seededCounts = { dailyMetrics: 0, arcadeMatches: 0, systemEvents: 0 };

  if (seedAnalytics) {
    // Seed 14-day DailyMetric history if empty
    const existingMetricsCount = await DailyMetric.countDocuments({});
    if (existingMetricsCount === 0) {
      const daysToSeed = [];
      for (let i = 13; i >= 0; i -= 1) {
        const d = new Date(Date.now() - i * 86_400_000);
        const wave = (14 - i) % 5;
        const rooms = 2 + wave;
        const msgs = 18 + (14 - i) * 4 + wave * 3;
        const mp = 2 + (i % 3);
        const bot = 3 + ((14 - i) % 4);
        daysToSeed.push({
          date: getUtcDateKey(d),
          usersSignedUp: i === 13 || i === 5 || i === 1 ? 1 : 0,
          usersSignedIn: 1 + (i % 3),
          roomsCreated: rooms,
          publicRoomsCreated: Math.max(1, rooms - 1),
          privateRoomsCreated: 1,
          e2eeRoomsCreated: i % 4 === 0 ? 1 : 0,
          messagesSent: msgs,
          whispersSent: 2 + (i % 4),
          icebreakersDrawn: 1 + (i % 3),
          battlesCreated: i % 2 === 0 ? 1 : 0,
          challengesDrawn: i % 3 === 0 ? 2 : 1,
          reportsSubmitted: i % 6 === 0 ? 1 : 0,
          arcadeMatchesPlayed: mp + bot,
          multiplayerMatchesPlayed: mp,
          botMatchesPlayed: bot,
          securityBlocks: i % 5 === 0 ? 1 : 0,
          updatedAt: now,
        });
      }
      await DailyMetric.insertMany(daysToSeed);
      seededCounts.dailyMetrics = daysToSeed.length;
    }

    // Seed sample ArcadeMatch history if empty
    const existingMatchesCount = await ArcadeMatch.countDocuments({});
    if (existingMatchesCount === 0) {
      const sampleMatches = [
        {
          code: 'BOT-TIC',
          gameType: 'tictactoe',
          mode: 'bot',
          isPrivate: true,
          players: [
            { name: SEED_ADMIN.username, userId: String(adminUser._id), isBot: false, seatIndex: 0 },
            { name: 'BokBot', isBot: true, seatIndex: 1 },
          ],
          winnerIndex: 0,
          winnerName: SEED_ADMIN.username,
          isDraw: false,
          scoreLine: '1-0',
          durationMs: 38_000,
          playedAt: new Date(now.getTime() - 6 * 3600_000),
        },
        {
          code: 'K9M4P2',
          gameType: 'connect4',
          mode: 'multiplayer',
          isPrivate: false,
          players: [
            { name: SEED_ADMIN.username, userId: String(adminUser._id), isBot: false, seatIndex: 0 },
            { name: 'Neon Otter 42', isBot: false, seatIndex: 1 },
          ],
          winnerIndex: 0,
          winnerName: SEED_ADMIN.username,
          isDraw: false,
          scoreLine: '1-0',
          durationMs: 92_000,
          playedAt: new Date(now.getTime() - 4 * 3600_000),
        },
        {
          code: 'R7X2Q8',
          gameType: 'rps',
          mode: 'multiplayer',
          isPrivate: false,
          players: [
            { name: 'Cosmic Fox 18', isBot: false, seatIndex: 0 },
            { name: 'Velvet Lynx 77', isBot: false, seatIndex: 1 },
          ],
          winnerIndex: 1,
          winnerName: 'Velvet Lynx 77',
          isDraw: false,
          scoreLine: '1-3',
          durationMs: 54_000,
          playedAt: new Date(now.getTime() - 2 * 3600_000),
        },
        {
          code: 'BOT-WOR',
          gameType: 'wordduel',
          mode: 'bot',
          isPrivate: true,
          players: [
            { name: SEED_ADMIN.username, userId: String(adminUser._id), isBot: false, seatIndex: 0 },
            { name: 'BokBot', isBot: true, seatIndex: 1 },
          ],
          winnerIndex: null,
          winnerName: null,
          isDraw: true,
          scoreLine: '0-0',
          durationMs: 115_000,
          playedAt: new Date(now.getTime() - 45 * 60_000),
        },
      ];
      await ArcadeMatch.insertMany(sampleMatches);
      seededCounts.arcadeMatches = sampleMatches.length;
    }

    // Seed initial SystemEvent logs if empty
    const existingEventsCount = await SystemEvent.countDocuments({});
    if (existingEventsCount === 0) {
      const sampleEvents = [
        {
          level: 'info',
          category: 'admin',
          event: 'ADMIN_SEEDED',
          actorUserId: String(adminUser._id),
          actorName: SEED_ADMIN.username,
          detail: `Seeded admin account @${SEED_ADMIN.username} (${SEED_ADMIN.email})`,
          createdAt: new Date(now.getTime() - 30 * 60_000),
        },
        {
          level: 'info',
          category: 'auth',
          event: 'JWT_REFRESH_ENABLED',
          actorUserId: String(adminUser._id),
          actorName: SEED_ADMIN.username,
          detail: 'JWT access + rotating refresh tokens initialized',
          createdAt: new Date(now.getTime() - 15 * 60_000),
        },
      ];
      await SystemEvent.insertMany(sampleEvents);
      seededCounts.systemEvents = sampleEvents.length;
    }
  }

  return { adminUser, seededCounts };
}

module.exports = { SEED_ADMIN, ensureSeedAdmin };
