const express = require('express');
const mongoose = require('mongoose');
const User = require('../models/User');
const Room = require('../models/Room');
const Message = require('../models/Message');
const ArcadeMatch = require('../models/ArcadeMatch');
const SystemEvent = require('../models/SystemEvent');
const DailyMetric = require('../models/DailyMetric');
const RefreshToken = require('../models/RefreshToken');
const { requireAuth, requireAdmin } = require('../middleware/auth');
const { cleanupExpiredRooms, runGhostPurge } = require('../utils/cleanup');
const {
  hashSha256,
  safeEqualHex,
  signAdminPanelToken,
  signUserAuthToken,
  signUserRefreshToken,
} = require('../utils/cryptoTokens');
const { isPlainObject, validateArcadeCode, validateRoomId } = require('../utils/validators');
const { recordSystemEvent, getUtcDateKey } = require('../services/analyticsService');
const { ARCADE_GAMES } = require('../services/arcadeService');

function parsePositiveInt(raw, fallback, min, max) {
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min || n > max) return fallback;
  return n;
}

function escapeRegex(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function createAdminRouter(limiters, options = {}) {
  const router = express.Router();
  const arcade = options.arcade;
  const adminSecret = typeof options.adminSecret === 'string' ? options.adminSecret : '';
  const broadcastArcadeLobby = options.broadcastArcadeLobby || (() => {});

  function verifySecret(candidate) {
    if (!adminSecret || typeof candidate !== 'string' || !candidate.trim()) return false;
    return safeEqualHex(hashSha256(candidate.trim()), hashSha256(adminSecret));
  }

  // POST /api/admin/login - Authenticate with ADMIN_SECRET
  router.post('/login', limiters.authLimiter, async (req, res) => {
    if (!isPlainObject(req.body)) {
      return res.status(400).json({ success: false, message: 'Invalid request body.', data: null });
    }
    if (!adminSecret) {
      return res.status(503).json({
        success: false,
        message: 'Admin secret key login is not configured on this server. Sign in with an admin account instead.',
        data: null,
      });
    }
    if (!verifySecret(req.body.secret)) {
      recordSystemEvent({
        level: 'warn',
        category: 'security',
        event: 'ADMIN_SECRET_LOGIN_FAILED',
        ip: req.ip,
      }).catch(() => {});
      return res.status(401).json({ success: false, message: 'Invalid admin secret key.', data: null });
    }

    const panelToken = signAdminPanelToken('AdminKey');
    recordSystemEvent({
      level: 'info',
      category: 'admin',
      event: 'ADMIN_SECRET_LOGIN',
      actorName: 'AdminKey',
      ip: req.ip,
    }).catch(() => {});

    return res.status(200).json({
      success: true,
      message: 'Admin panel access granted.',
      data: { panelToken },
    });
  });

  // POST /api/admin/elevate - Elevate signed-in user to admin using ADMIN_SECRET
  router.post('/elevate', limiters.authLimiter, requireAuth, async (req, res) => {
    if (!isPlainObject(req.body)) {
      return res.status(400).json({ success: false, message: 'Invalid request body.', data: null });
    }
    if (!adminSecret) {
      return res.status(503).json({
        success: false,
        message: 'Admin secret key is not configured on this server.',
        data: null,
      });
    }
    if (!verifySecret(req.body.secret)) {
      recordSystemEvent({
        level: 'warn',
        category: 'security',
        event: 'ADMIN_ELEVATE_FAILED',
        actorUserId: req.authUser.userId,
        actorName: req.authUser.username,
        ip: req.ip,
      }).catch(() => {});
      return res.status(403).json({ success: false, message: 'Invalid admin secret key.', data: null });
    }

    await User.updateOne(
      { _id: req.authUser.userId },
      { $set: { role: 'admin', lastActiveAt: new Date() } }
    ).maxTimeMS(5000);

    const updated = await User.findOne({ _id: req.authUser.userId }).maxTimeMS(5000).lean();
    const token = signUserAuthToken(req.authUser.userId, updated?.username || req.authUser.username, 'admin');
    const { refreshToken, tokenId, expiresAt } = signUserRefreshToken(
      req.authUser.userId,
      updated?.username || req.authUser.username,
      'admin'
    );
    if (mongoose.connection.readyState === 1 || RefreshToken.create !== mongoose.Model.create) {
      await RefreshToken.create({
        userId: req.authUser.userId,
        tokenId,
        tokenHash: hashSha256(refreshToken),
        expiresAt,
        ip: req.ip || null,
      }).catch(() => {});
    }

    recordSystemEvent({
      level: 'info',
      category: 'admin',
      event: 'ADMIN_ROLE_CLAIMED',
      actorUserId: req.authUser.userId,
      actorName: updated?.username || req.authUser.username,
      ip: req.ip,
    }).catch(() => {});

    return res.status(200).json({
      success: true,
      message: 'Account elevated to Admin.',
      data: {
        token,
        refreshToken,
        user: updated
          ? {
              id: String(updated._id),
              username: updated.username,
              email: updated.email,
              role: 'admin',
              isBanned: Boolean(updated.isBanned),
              stats: updated.stats,
              createdAt: updated.createdAt,
            }
          : null,
      },
    });
  });

  // All routes below require Admin privileges
  router.use(requireAdmin);

  // GET /api/admin/me
  router.get('/me', (req, res) => {
    res.status(200).json({
      success: true,
      message: 'Admin verified.',
      data: { actor: req.adminActor },
    });
  });

  // GET /api/admin/overview?days=14
  router.get('/overview', async (req, res) => {
    try {
      const days = parsePositiveInt(req.query.days, 14, 7, 90);
      const io = req.app.get('io');
      const now = new Date();
      const dayStart = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
      const last24h = new Date(now.getTime() - 24 * 60 * 60 * 1000);
      const last7d = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);

      const dateKeys = [];
      for (let i = days - 1; i >= 0; i -= 1) {
        const d = new Date(dayStart.getTime() - i * 86_400_000);
        dateKeys.push(getUtcDateKey(d));
      }

      const [
        totalUsers,
        adminUsers,
        bannedUsers,
        newUsersToday,
        activeUsers24h,
        activeUsers7d,
        activeRooms,
        expiredRoomsCount,
        storedMessagesCount,
        hiddenMessagesCount,
        ghostMessagesCount,
        msgTypeAgg,
        reportedAgg,
        totalArcadeMatches,
        multiplayerMatches,
        botMatches,
        gameAgg,
        dailyDocs,
        allDailyDocs,
        topPlayers,
        recentEvents,
        totalSystemEvents,
        securityEventsCount,
        recentMatchDates,
        recentMsgDates,
      ] = await Promise.all([
        User.countDocuments({}).maxTimeMS(5000),
        User.countDocuments({ role: 'admin' }).maxTimeMS(5000),
        User.countDocuments({ isBanned: true }).maxTimeMS(5000),
        User.countDocuments({ createdAt: mongoose.trusted({ $gte: dayStart }) }).maxTimeMS(5000),
        User.countDocuments({ lastActiveAt: mongoose.trusted({ $gte: last24h }) }).maxTimeMS(5000),
        User.countDocuments({ lastActiveAt: mongoose.trusted({ $gte: last7d }) }).maxTimeMS(5000),
        Room.find({ expiresAt: mongoose.trusted({ $gt: now }) })
          .select('roomId template isPrivate isE2EE isLocked passcodeHash')
          .maxTimeMS(5000)
          .lean(),
        Room.countDocuments({ expiresAt: mongoose.trusted({ $lte: now }) }).maxTimeMS(5000),
        Message.countDocuments({}).maxTimeMS(5000),
        Message.countDocuments({ isHidden: true }).maxTimeMS(5000),
        Message.countDocuments({ burnAt: mongoose.trusted({ $ne: null }) }).maxTimeMS(5000),
        Message.aggregate([
          { $group: { _id: '$type', count: { $sum: 1 } } },
        ]).option({ maxTimeMS: 5000 }),
        Message.countDocuments({ 'reportedBy.0': mongoose.trusted({ $exists: true }) }).maxTimeMS(5000),
        ArcadeMatch.countDocuments({}).maxTimeMS(5000),
        ArcadeMatch.countDocuments({ mode: 'multiplayer' }).maxTimeMS(5000),
        ArcadeMatch.countDocuments({ mode: 'bot' }).maxTimeMS(5000),
        ArcadeMatch.aggregate([
          {
            $group: {
              _id: '$gameType',
              total: { $sum: 1 },
              multiplayer: {
                $sum: { $cond: [{ $eq: ['$mode', 'multiplayer'] }, 1, 0] },
              },
              bot: {
                $sum: { $cond: [{ $eq: ['$mode', 'bot'] }, 1, 0] },
              },
              draws: {
                $sum: { $cond: ['$isDraw', 1, 0] },
              },
            },
          },
        ]).option({ maxTimeMS: 5000 }),
        DailyMetric.find({ date: mongoose.trusted({ $in: dateKeys }) })
          .maxTimeMS(5000)
          .lean(),
        DailyMetric.find({}).maxTimeMS(5000).lean(),
        User.find({})
          .select('username role isBanned stats lastActiveAt createdAt')
          .sort({ 'stats.gamesWon': -1, 'stats.gamesPlayed': -1, 'stats.messagesSent': -1 })
          .limit(10)
          .maxTimeMS(5000)
          .lean(),
        SystemEvent.find({}).sort({ createdAt: -1 }).limit(12).maxTimeMS(5000).lean(),
        SystemEvent.countDocuments({}).maxTimeMS(5000),
        SystemEvent.countDocuments({ level: mongoose.trusted({ $in: ['warn', 'error'] }) }).maxTimeMS(5000),
        ArcadeMatch.find({ playedAt: mongoose.trusted({ $gte: last7d }) })
          .select('playedAt -_id')
          .limit(2000)
          .maxTimeMS(5000)
          .lean(),
        Message.find({ createdAt: mongoose.trusted({ $gte: last7d }) })
          .select('createdAt -_id')
          .limit(3000)
          .maxTimeMS(5000)
          .lean(),
      ]);

      // Live Socket.IO & Arcade state
      const liveTables = arcade ? arcade.listAllTables() : [];
      const liveArcadeBreakdown = {
        total: liveTables.length,
        waiting: liveTables.filter((t) => t.status === 'waiting').length,
        playing: liveTables.filter((t) => t.status === 'playing').length,
        finished: liveTables.filter((t) => t.status === 'finished').length,
      };

      let liveRoomParticipants = 0;
      const roomTemplateBreakdown = { standard: 0, confession: 0, qa: 0, game: 0 };
      const roomSecurityBreakdown = {
        publicOpen: 0,
        privateStandard: 0,
        passcodeProtected: 0,
        e2ee: 0,
        locked: 0,
      };

      for (const r of activeRooms) {
        const tpl = r.template || 'standard';
        roomTemplateBreakdown[tpl] = (roomTemplateBreakdown[tpl] || 0) + 1;
        if (!r.isPrivate) roomSecurityBreakdown.publicOpen += 1;
        else roomSecurityBreakdown.privateStandard += 1;
        if (r.passcodeHash) roomSecurityBreakdown.passcodeProtected += 1;
        if (r.isE2EE) roomSecurityBreakdown.e2ee += 1;
        if (r.isLocked) roomSecurityBreakdown.locked += 1;
        liveRoomParticipants += io?.sockets?.adapter?.rooms?.get(r.roomId)?.size ?? 0;
      }

      // Daily series zero-filled
      const dailyMap = new Map((dailyDocs || []).map((d) => [d.date, d]));
      const dailySeries = dateKeys.map((date) => {
        const row = dailyMap.get(date) || {};
        return {
          date,
          label: date.slice(5), // MM-DD
          usersSignedUp: row.usersSignedUp || 0,
          usersSignedIn: row.usersSignedIn || 0,
          roomsCreated: row.roomsCreated || 0,
          messagesSent: row.messagesSent || 0,
          whispersSent: row.whispersSent || 0,
          icebreakersDrawn: row.icebreakersDrawn || 0,
          battlesCreated: row.battlesCreated || 0,
          challengesDrawn: row.challengesDrawn || 0,
          reportsSubmitted: row.reportsSubmitted || 0,
          arcadeMatchesPlayed: row.arcadeMatchesPlayed || 0,
          multiplayerMatchesPlayed: row.multiplayerMatchesPlayed || 0,
          botMatchesPlayed: row.botMatchesPlayed || 0,
          securityBlocks: row.securityBlocks || 0,
        };
      });

      // All-time cumulative sums from DailyMetric
      const allTimeTotals = {
        usersSignedUp: 0,
        usersSignedIn: 0,
        roomsCreated: 0,
        publicRoomsCreated: 0,
        privateRoomsCreated: 0,
        e2eeRoomsCreated: 0,
        messagesSent: 0,
        whispersSent: 0,
        icebreakersDrawn: 0,
        battlesCreated: 0,
        challengesDrawn: 0,
        reportsSubmitted: 0,
        arcadeMatchesPlayed: 0,
        multiplayerMatchesPlayed: 0,
        botMatchesPlayed: 0,
        securityBlocks: 0,
      };
      for (const row of allDailyDocs || []) {
        for (const key of Object.keys(allTimeTotals)) {
          allTimeTotals[key] += row[key] || 0;
        }
      }

      // Game distribution
      const gameMap = new Map((gameAgg || []).map((g) => [g._id, g]));
      const gameDistribution = ARCADE_GAMES.map((gt) => {
        const g = gameMap.get(gt) || {};
        return {
          gameType: gt,
          total: g.total || 0,
          multiplayer: g.multiplayer || 0,
          bot: g.bot || 0,
          draws: g.draws || 0,
        };
      });

      // Message type breakdown
      const messageTypeBreakdown = {
        chat: 0,
        icebreaker: 0,
        poll: 0,
        challenge: 0,
        qa: 0,
        hidden: hiddenMessagesCount,
        reported: reportedAgg,
        ghost: ghostMessagesCount,
      };
      for (const item of msgTypeAgg || []) {
        if (item._id && item._id in messageTypeBreakdown) {
          messageTypeBreakdown[item._id] = item.count;
        }
      }

      // 24-hour activity distribution (UTC hours)
      const hourlyActivity = Array.from({ length: 24 }, (_, hour) => ({
        hour,
        label: `${String(hour).padStart(2, '0')}:00`,
        messages: 0,
        matches: 0,
      }));
      for (const m of recentMsgDates || []) {
        if (m.createdAt) {
          const h = new Date(m.createdAt).getUTCHours();
          if (hourlyActivity[h]) hourlyActivity[h].messages += 1;
        }
      }
      for (const g of recentMatchDates || []) {
        if (g.playedAt) {
          const h = new Date(g.playedAt).getUTCHours();
          if (hourlyActivity[h]) hourlyActivity[h].matches += 1;
        }
      }

      return res.status(200).json({
        success: true,
        message: 'Admin overview fetched.',
        data: {
          generatedAt: now.toISOString(),
          live: {
            onlineConnections: io?.engine?.clientsCount ?? 0,
            liveRoomParticipants,
            activeRoomsCount: activeRooms.length,
            expiredRoomsPendingCleanup: expiredRoomsCount,
            liveArcade: liveArcadeBreakdown,
          },
          summary: {
            totalUsers,
            adminUsers,
            bannedUsers,
            newUsersToday,
            activeUsers24h,
            activeUsers7d,
            storedMessagesCount,
            hiddenMessagesCount,
            reportedMessagesCount: reportedAgg,
            ghostMessagesCount,
            totalArcadeMatches,
            multiplayerMatches,
            botMatches,
            totalSystemEvents,
            securityEventsCount,
          },
          allTimeTotals,
          charts: {
            dailySeries,
            gameDistribution,
            roomTemplateBreakdown,
            roomSecurityBreakdown,
            messageTypeBreakdown,
            hourlyActivity,
          },
          topPlayers: (topPlayers || []).map((u) => ({
            id: String(u._id),
            username: u.username,
            role: u.role || 'user',
            isBanned: Boolean(u.isBanned),
            stats: u.stats || {},
            lastActiveAt: u.lastActiveAt || null,
            createdAt: u.createdAt,
          })),
          recentEvents: recentEvents || [],
        },
      });
    } catch (err) {
      return res.status(500).json({
        success: false,
        message: err.message || 'Unable to fetch admin overview.',
        data: null,
      });
    }
  });

  // GET /api/admin/users
  router.get('/users', async (req, res) => {
    try {
      const page = parsePositiveInt(req.query.page, 1, 1, 1000);
      const limit = parsePositiveInt(req.query.limit, 25, 1, 100);
      const skip = (page - 1) * limit;
      const search = typeof req.query.search === 'string' ? req.query.search.trim() : '';
      const role = typeof req.query.role === 'string' ? req.query.role : 'all';
      const status = typeof req.query.status === 'string' ? req.query.status : 'all';
      const sortParam = typeof req.query.sort === 'string' ? req.query.sort : 'newest';

      const filter = {};
      if (search) {
        const rx = new RegExp(escapeRegex(search.slice(0, 48)), 'i');
        filter.$or = mongoose.trusted([{ username: rx }, { email: rx }]);
      }
      if (role === 'admin' || role === 'user') {
        filter.role = role;
      }
      if (status === 'banned') filter.isBanned = true;
      else if (status === 'active') filter.isBanned = mongoose.trusted({ $ne: true });

      const sortMap = {
        newest: { createdAt: -1 },
        active: { lastActiveAt: -1, createdAt: -1 },
        wins: { 'stats.gamesWon': -1, 'stats.gamesPlayed': -1 },
        games: { 'stats.gamesPlayed': -1 },
        messages: { 'stats.messagesSent': -1 },
        rooms: { 'stats.roomsCreated': -1 },
      };
      const sortObj = sortMap[sortParam] || sortMap.newest;

      const [users, total] = await Promise.all([
        User.find(filter)
          .select('username email role isBanned stats lastLoginAt lastActiveAt createdAt')
          .sort(sortObj)
          .skip(skip)
          .limit(limit)
          .maxTimeMS(5000)
          .lean(),
        User.countDocuments(filter).maxTimeMS(5000),
      ]);

      return res.status(200).json({
        success: true,
        message: 'Users fetched.',
        data: {
          users: users.map((u) => ({
            id: String(u._id),
            username: u.username,
            email: u.email,
            role: u.role || 'user',
            isBanned: Boolean(u.isBanned),
            stats: u.stats || {},
            lastLoginAt: u.lastLoginAt || null,
            lastActiveAt: u.lastActiveAt || null,
            createdAt: u.createdAt,
          })),
          pagination: {
            page,
            limit,
            total,
            totalPages: Math.max(1, Math.ceil(total / limit)),
          },
        },
      });
    } catch {
      return res.status(500).json({ success: false, message: 'Failed to load users.', data: null });
    }
  });

  // GET /api/admin/users/:userId
  router.get('/users/:userId', async (req, res) => {
    try {
      const userId = String(req.params.userId || '').trim();
      const user = await User.findOne({ _id: userId }).maxTimeMS(5000).lean();
      if (!user) {
        return res.status(404).json({ success: false, message: 'User not found.', data: null });
      }
      const hostedRooms = await Room.find({ ownerUserId: String(user._id) })
        .select('roomId roomName template isPrivate isE2EE isLocked expiresAt createdAt -_id')
        .sort({ createdAt: -1 })
        .limit(20)
        .maxTimeMS(5000)
        .lean();

      return res.status(200).json({
        success: true,
        message: 'User details fetched.',
        data: {
          user: {
            id: String(user._id),
            username: user.username,
            email: user.email,
            role: user.role || 'user',
            isBanned: Boolean(user.isBanned),
            stats: user.stats || {},
            recentRooms: user.recentRooms || [],
            recentMatches: user.recentMatches || [],
            lastLoginAt: user.lastLoginAt || null,
            lastActiveAt: user.lastActiveAt || null,
            createdAt: user.createdAt,
          },
          hostedRooms,
        },
      });
    } catch {
      return res.status(400).json({ success: false, message: 'Invalid user ID.', data: null });
    }
  });

  // PATCH /api/admin/users/:userId
  router.patch('/users/:userId', async (req, res) => {
    try {
      if (!isPlainObject(req.body)) {
        return res.status(400).json({ success: false, message: 'Invalid request body.', data: null });
      }
      const userId = String(req.params.userId || '').trim();
      const target = await User.findOne({ _id: userId }).maxTimeMS(5000).lean();
      if (!target) {
        return res.status(404).json({ success: false, message: 'User not found.', data: null });
      }

      const isSelf = req.adminActor?.userId && String(req.adminActor.userId) === String(target._id);
      const updates = {};
      if (req.body.role !== undefined) {
        if (!['user', 'admin'].includes(req.body.role)) {
          return res.status(400).json({ success: false, message: 'Invalid role.', data: null });
        }
        if (isSelf && req.body.role !== 'admin') {
          return res.status(400).json({ success: false, message: 'You cannot demote yourself.', data: null });
        }
        updates.role = req.body.role;
      }
      if (req.body.isBanned !== undefined) {
        if (typeof req.body.isBanned !== 'boolean') {
          return res.status(400).json({ success: false, message: 'isBanned must be boolean.', data: null });
        }
        if (isSelf && req.body.isBanned) {
          return res.status(400).json({ success: false, message: 'You cannot suspend your own account.', data: null });
        }
        updates.isBanned = req.body.isBanned;
      }
      if (req.body.resetStats === true) {
        updates.stats = {
          roomsCreated: 0,
          messagesSent: 0,
          gamesPlayed: 0,
          gamesWon: 0,
          gamesLost: 0,
          gamesDrawn: 0,
        };
      }

      if (Object.keys(updates).length === 0) {
        return res.status(400).json({ success: false, message: 'No valid updates provided.', data: null });
      }

      await User.updateOne({ _id: target._id }, { $set: updates }).maxTimeMS(5000);
      if (updates.isBanned === true && (mongoose.connection.readyState === 1 || RefreshToken.updateMany !== mongoose.Model.updateMany)) {
        await RefreshToken.updateMany(
          { userId: target._id, revokedAt: null },
          { $set: { revokedAt: new Date() } }
        ).catch(() => {});
      }
      const updated = await User.findOne({ _id: target._id }).maxTimeMS(5000).lean();

      recordSystemEvent({
        level: 'info',
        category: 'admin',
        event: 'ADMIN_USER_UPDATED',
        actorUserId: req.adminActor?.userId || null,
        actorName: req.adminActor?.username || 'Admin',
        ip: req.ip,
        detail: `Updated @${target.username}: ${JSON.stringify(updates)}`,
      }).catch(() => {});

      return res.status(200).json({
        success: true,
        message: 'User updated.',
        data: {
          user: {
            id: String(updated._id),
            username: updated.username,
            email: updated.email,
            role: updated.role || 'user',
            isBanned: Boolean(updated.isBanned),
            stats: updated.stats || {},
          },
        },
      });
    } catch {
      return res.status(500).json({ success: false, message: 'Failed to update user.', data: null });
    }
  });

  // DELETE /api/admin/users/:userId
  router.delete('/users/:userId', async (req, res) => {
    try {
      const userId = String(req.params.userId || '').trim();
      if (req.adminActor?.userId && String(req.adminActor.userId) === userId) {
        return res.status(400).json({ success: false, message: 'Use /account to delete your own account.', data: null });
      }
      const target = await User.findOne({ _id: userId }).select('_id username').maxTimeMS(5000).lean();
      if (!target) {
        return res.status(404).json({ success: false, message: 'User not found.', data: null });
      }
      await User.deleteMany({ _id: target._id });

      recordSystemEvent({
        level: 'warn',
        category: 'admin',
        event: 'ADMIN_USER_DELETED',
        actorUserId: req.adminActor?.userId || null,
        actorName: req.adminActor?.username || 'Admin',
        ip: req.ip,
        detail: `Deleted user @${target.username}`,
      }).catch(() => {});

      return res.status(200).json({ success: true, message: `Deleted user @${target.username}.`, data: null });
    } catch {
      return res.status(500).json({ success: false, message: 'Failed to delete user.', data: null });
    }
  });

  // GET /api/admin/rooms
  router.get('/rooms', async (req, res) => {
    try {
      const io = req.app.get('io');
      const now = new Date();
      const page = parsePositiveInt(req.query.page, 1, 1, 1000);
      const limit = parsePositiveInt(req.query.limit, 25, 1, 100);
      const skip = (page - 1) * limit;
      const search = typeof req.query.search === 'string' ? req.query.search.trim() : '';
      const status = typeof req.query.status === 'string' ? req.query.status : 'active';
      const visibility = typeof req.query.visibility === 'string' ? req.query.visibility : 'all';
      const template = typeof req.query.template === 'string' ? req.query.template : 'all';

      const filter = {};
      if (status === 'active') filter.expiresAt = mongoose.trusted({ $gt: now });
      else if (status === 'expired') filter.expiresAt = mongoose.trusted({ $lte: now });
      if (visibility === 'public') filter.isPrivate = false;
      else if (visibility === 'private') filter.isPrivate = true;
      if (['standard', 'confession', 'qa', 'game'].includes(template)) {
        filter.template = template;
      }
      if (search) {
        const rx = new RegExp(escapeRegex(search.slice(0, 48)), 'i');
        filter.$or = mongoose.trusted([{ roomName: rx }, { roomId: rx }]);
      }

      const [rooms, total] = await Promise.all([
        Room.find(filter)
          .select('roomName roomId isPrivate mood template maxParticipants isLocked isE2EE ownerUserId createdAt expiresAt +passcodeHash -_id')
          .sort({ createdAt: -1 })
          .skip(skip)
          .limit(limit)
          .maxTimeMS(5000)
          .lean(),
        Room.countDocuments(filter).maxTimeMS(5000),
      ]);

      const roomIds = rooms.map((r) => r.roomId);
      let msgCountMap = new Map();
      if (roomIds.length > 0) {
        const counts = await Message.aggregate([
          { $match: { roomId: { $in: roomIds } } },
          { $group: { _id: '$roomId', count: { $sum: 1 } } },
        ]).option({ maxTimeMS: 5000 });
        msgCountMap = new Map(counts.map((c) => [c._id, c.count]));
      }

      const enriched = rooms.map((r) => {
        const hasPasscode = Boolean(r.passcodeHash);
        const safe = { ...r };
        delete safe.passcodeHash;
        return {
          ...safe,
          hasPasscode,
          liveUsers: io?.sockets?.adapter?.rooms?.get(r.roomId)?.size ?? 0,
          messageCount: msgCountMap.get(r.roomId) || 0,
        };
      });

      return res.status(200).json({
        success: true,
        message: 'Rooms fetched.',
        data: {
          rooms: enriched,
          pagination: { page, limit, total, totalPages: Math.max(1, Math.ceil(total / limit)) },
        },
      });
    } catch {
      return res.status(500).json({ success: false, message: 'Failed to load rooms.', data: null });
    }
  });

  // POST /api/admin/rooms/:roomId/lock
  router.post('/rooms/:roomId/lock', async (req, res) => {
    try {
      const roomCheck = validateRoomId(req.params.roomId);
      if (!roomCheck.valid) {
        return res.status(400).json({ success: false, message: roomCheck.error, data: null });
      }
      if (!isPlainObject(req.body) || typeof req.body.locked !== 'boolean') {
        return res.status(400).json({ success: false, message: 'locked boolean is required.', data: null });
      }
      const roomId = roomCheck.value;
      const room = await Room.findOne({ roomId }).select('roomId').maxTimeMS(5000).lean();
      if (!room) {
        return res.status(404).json({ success: false, message: 'Room not found.', data: null });
      }
      const isLocked = req.body.locked;
      await Room.updateOne({ roomId }, { $set: { isLocked } }).maxTimeMS(5000);
      const io = req.app.get('io');
      io?.to(roomId).emit('room_locked', { isLocked });
      io?.to(roomId).emit('system_message', {
        text: isLocked ? 'Room locked by platform admin' : 'Room unlocked by platform admin',
      });
      recordSystemEvent({
        level: 'info',
        category: 'admin',
        event: isLocked ? 'ADMIN_ROOM_LOCKED' : 'ADMIN_ROOM_UNLOCKED',
        actorUserId: req.adminActor?.userId || null,
        actorName: req.adminActor?.username || 'Admin',
        roomId,
        ip: req.ip,
      }).catch(() => {});
      return res.status(200).json({ success: true, message: 'Room lock updated.', data: { isLocked } });
    } catch {
      return res.status(500).json({ success: false, message: 'Failed to update lock.', data: null });
    }
  });

  // POST /api/admin/rooms/:roomId/extend
  router.post('/rooms/:roomId/extend', async (req, res) => {
    try {
      const roomCheck = validateRoomId(req.params.roomId);
      if (!roomCheck.valid) {
        return res.status(400).json({ success: false, message: roomCheck.error, data: null });
      }
      const hours = parsePositiveInt(req.body?.hours, 2, 1, 24);
      const roomId = roomCheck.value;
      const room = await Room.findOne({ roomId }).select('roomId expiresAt').maxTimeMS(5000).lean();
      if (!room) {
        return res.status(404).json({ success: false, message: 'Room not found.', data: null });
      }
      const base = Math.max(Date.now(), new Date(room.expiresAt).getTime());
      const nextExpiresAt = new Date(base + hours * 3600_000);
      await Room.updateOne({ roomId }, { $set: { expiresAt: nextExpiresAt } }).maxTimeMS(5000);
      recordSystemEvent({
        level: 'info',
        category: 'admin',
        event: 'ADMIN_ROOM_EXTENDED',
        actorUserId: req.adminActor?.userId || null,
        actorName: req.adminActor?.username || 'Admin',
        roomId,
        ip: req.ip,
        detail: `Extended by ${hours}h`,
      }).catch(() => {});
      return res.status(200).json({ success: true, message: `Extended by ${hours}h.`, data: { expiresAt: nextExpiresAt } });
    } catch {
      return res.status(500).json({ success: false, message: 'Failed to extend room.', data: null });
    }
  });

  // DELETE /api/admin/rooms/:roomId
  router.delete('/rooms/:roomId', async (req, res) => {
    try {
      const roomCheck = validateRoomId(req.params.roomId);
      if (!roomCheck.valid) {
        return res.status(400).json({ success: false, message: roomCheck.error, data: null });
      }
      const roomId = roomCheck.value;
      const room = await Room.findOne({ roomId }).select('roomId roomName').maxTimeMS(5000).lean();
      if (!room) {
        return res.status(404).json({ success: false, message: 'Room not found.', data: null });
      }
      await Promise.all([Message.deleteMany({ roomId }), Room.deleteMany({ roomId })]);
      const io = req.app.get('io');
      if (io) {
        io.to(roomId).emit('room_burned', { message: 'Room was closed by an administrator.' });
        io.in(roomId).socketsLeave(roomId);
      }
      recordSystemEvent({
        level: 'warn',
        category: 'admin',
        event: 'ADMIN_ROOM_BURNED',
        actorUserId: req.adminActor?.userId || null,
        actorName: req.adminActor?.username || 'Admin',
        roomId,
        ip: req.ip,
        detail: `Burned room "${room.roomName}"`,
      }).catch(() => {});
      return res.status(200).json({ success: true, message: 'Room and its messages purged.', data: null });
    } catch {
      return res.status(500).json({ success: false, message: 'Failed to burn room.', data: null });
    }
  });

  // GET /api/admin/messages
  router.get('/messages', async (req, res) => {
    try {
      const page = parsePositiveInt(req.query.page, 1, 1, 1000);
      const limit = parsePositiveInt(req.query.limit, 30, 1, 100);
      const skip = (page - 1) * limit;
      const filterMode = typeof req.query.filter === 'string' ? req.query.filter : 'all';
      const roomId = typeof req.query.roomId === 'string' ? req.query.roomId.trim() : '';
      const search = typeof req.query.search === 'string' ? req.query.search.trim() : '';

      const query = {};
      if (roomId) query.roomId = roomId;
      if (filterMode === 'reported') query['reportedBy.0'] = mongoose.trusted({ $exists: true });
      else if (filterMode === 'hidden') query.isHidden = true;
      else if (filterMode === 'ghost') query.burnAt = mongoose.trusted({ $ne: null });
      else if (['chat', 'icebreaker', 'poll', 'challenge', 'qa'].includes(filterMode)) {
        query.type = filterMode;
      }

      if (search) {
        const rx = new RegExp(escapeRegex(search.slice(0, 48)), 'i');
        query.$or = mongoose.trusted([{ senderName: rx }, { text: rx }, { roomId: rx }]);
      }

      const [messages, total] = await Promise.all([
        Message.find(query)
          .select('roomId senderName text iv isHidden type burnAt createdAt +reportedBy')
          .sort({ createdAt: -1 })
          .skip(skip)
          .limit(limit)
          .maxTimeMS(5000)
          .lean(),
        Message.countDocuments(query).maxTimeMS(5000),
      ]);

      return res.status(200).json({
        success: true,
        message: 'Messages fetched.',
        data: {
          messages: messages.map((m) => ({
            _id: String(m._id),
            roomId: m.roomId,
            senderName: m.senderName,
            text: m.iv ? '[Encrypted E2EE Payload]' : m.text,
            isEncrypted: Boolean(m.iv),
            isHidden: Boolean(m.isHidden),
            reportCount: Array.isArray(m.reportedBy) ? m.reportedBy.length : 0,
            type: m.type || 'chat',
            burnAt: m.burnAt || null,
            createdAt: m.createdAt,
          })),
          pagination: { page, limit, total, totalPages: Math.max(1, Math.ceil(total / limit)) },
        },
      });
    } catch {
      return res.status(500).json({ success: false, message: 'Failed to load messages.', data: null });
    }
  });

  // POST /api/admin/messages/:messageId/moderate
  router.post('/messages/:messageId/moderate', async (req, res) => {
    try {
      const messageId = String(req.params.messageId || '').trim();
      const action = req.body?.action;
      if (!['hide', 'unhide', 'delete'].includes(action)) {
        return res.status(400).json({ success: false, message: 'Invalid moderation action.', data: null });
      }
      const msg = await Message.findOne({ _id: messageId }).select('_id roomId senderName').maxTimeMS(5000).lean();
      if (!msg) {
        return res.status(404).json({ success: false, message: 'Message not found.', data: null });
      }
      const io = req.app.get('io');
      if (action === 'delete') {
        await Message.deleteMany({ _id: msg._id });
        io?.to(msg.roomId).emit('message_hidden', { messageId: String(msg._id) });
      } else {
        const isHidden = action === 'hide';
        await Message.updateOne({ _id: msg._id }, { $set: { isHidden } }).maxTimeMS(5000);
        if (isHidden) {
          io?.to(msg.roomId).emit('message_hidden', { messageId: String(msg._id) });
        }
      }
      recordSystemEvent({
        level: 'info',
        category: 'moderation',
        event: `ADMIN_MESSAGE_${action.toUpperCase()}`,
        actorUserId: req.adminActor?.userId || null,
        actorName: req.adminActor?.username || 'Admin',
        roomId: msg.roomId,
        ip: req.ip,
        detail: `${action} message by ${msg.senderName}`,
      }).catch(() => {});

      return res.status(200).json({ success: true, message: `Message ${action}d.`, data: null });
    } catch {
      return res.status(500).json({ success: false, message: 'Failed to moderate message.', data: null });
    }
  });

  // GET /api/admin/arcade
  router.get('/arcade', async (req, res) => {
    try {
      const page = parsePositiveInt(req.query.page, 1, 1, 1000);
      const limit = parsePositiveInt(req.query.limit, 25, 1, 100);
      const skip = (page - 1) * limit;
      const gameType = typeof req.query.gameType === 'string' ? req.query.gameType : 'all';
      const mode = typeof req.query.mode === 'string' ? req.query.mode : 'all';
      const search = typeof req.query.search === 'string' ? req.query.search.trim() : '';

      const filter = {};
      if (ARCADE_GAMES.includes(gameType)) filter.gameType = gameType;
      if (mode === 'multiplayer' || mode === 'bot') filter.mode = mode;
      if (search) {
        const rx = new RegExp(escapeRegex(search.slice(0, 48)), 'i');
        filter.$or = mongoose.trusted([{ code: rx }, { winnerName: rx }, { 'players.name': rx }]);
      }

      const [matches, total] = await Promise.all([
        ArcadeMatch.find(filter)
          .sort({ playedAt: -1 })
          .skip(skip)
          .limit(limit)
          .maxTimeMS(5000)
          .lean(),
        ArcadeMatch.countDocuments(filter).maxTimeMS(5000),
      ]);

      return res.status(200).json({
        success: true,
        message: 'Arcade data fetched.',
        data: {
          liveTables: arcade ? arcade.listAllTables() : [],
          matches,
          pagination: { page, limit, total, totalPages: Math.max(1, Math.ceil(total / limit)) },
        },
      });
    } catch {
      return res.status(500).json({ success: false, message: 'Failed to load arcade data.', data: null });
    }
  });

  // DELETE /api/admin/arcade/tables/:code
  router.delete('/arcade/tables/:code', (req, res) => {
    const check = validateArcadeCode(req.params.code);
    if (!check.valid) {
      return res.status(400).json({ success: false, message: check.error, data: null });
    }
    const table = arcade ? arcade.forceCloseTable(check.value) : null;
    if (!table) {
      return res.status(404).json({ success: false, message: 'Active table not found.', data: null });
    }
    const io = req.app.get('io');
    if (io) {
      for (const p of table.players || []) {
        io.sockets.sockets.get(p.socketId)?.emit('arcade_notice', {
          message: 'This game table was closed by an administrator.',
        });
      }
    }
    broadcastArcadeLobby();
    recordSystemEvent({
      level: 'warn',
      category: 'admin',
      event: 'ADMIN_ARCADE_TABLE_CLOSED',
      actorUserId: req.adminActor?.userId || null,
      actorName: req.adminActor?.username || 'Admin',
      ip: req.ip,
      detail: `Force-closed table #${table.code}`,
    }).catch(() => {});
    return res.status(200).json({ success: true, message: `Closed table #${table.code}.`, data: null });
  });

  // GET /api/admin/tokens - List active non-revoked JWT refresh sessions
  router.get('/tokens', async (_req, res) => {
    try {
      const now = new Date();
      const sessions = await RefreshToken.find({
        revokedAt: null,
        expiresAt: mongoose.trusted({ $gt: now }),
      })
        .sort({ createdAt: -1 })
        .limit(100)
        .maxTimeMS(5000)
        .lean();

      const userIds = Array.from(new Set(sessions.map((s) => String(s.userId))));
      const users = userIds.length
        ? await User.find({ _id: mongoose.trusted({ $in: userIds }) })
            .select('_id username role email')
            .maxTimeMS(5000)
            .lean()
        : [];
      const userMap = new Map(users.map((u) => [String(u._id), u]));

      return res.status(200).json({
        success: true,
        message: 'Active JWT sessions fetched.',
        data: {
          sessions: sessions.map((s) => {
            const owner = userMap.get(String(s.userId));
            return {
              tokenId: s.tokenId,
              userId: String(s.userId),
              username: owner?.username || 'Unknown',
              role: owner?.role || 'user',
              ip: s.ip || null,
              userAgent: s.userAgent || null,
              createdAt: s.createdAt,
              expiresAt: s.expiresAt,
            };
          }),
        },
      });
    } catch {
      return res.status(500).json({ success: false, message: 'Failed to load active sessions.', data: null });
    }
  });

  // DELETE /api/admin/tokens/:tokenId - Revoke a specific JWT refresh session
  router.delete('/tokens/:tokenId', async (req, res) => {
    try {
      const tokenId = String(req.params.tokenId || '').trim();
      if (!tokenId) {
        return res.status(400).json({ success: false, message: 'tokenId is required.', data: null });
      }
      const upd = await RefreshToken.updateOne(
        { tokenId, revokedAt: null },
        { $set: { revokedAt: new Date() } }
      ).maxTimeMS(5000);
      if (!upd?.matchedCount) {
        return res.status(404).json({ success: false, message: 'Active session not found.', data: null });
      }
      return res.status(200).json({ success: true, message: 'Session revoked.', data: null });
    } catch {
      return res.status(500).json({ success: false, message: 'Failed to revoke session.', data: null });
    }
  });

  // GET /api/admin/events
  router.get('/events', async (req, res) => {
    try {
      const page = parsePositiveInt(req.query.page, 1, 1, 1000);
      const limit = parsePositiveInt(req.query.limit, 40, 1, 100);
      const skip = (page - 1) * limit;
      const level = typeof req.query.level === 'string' ? req.query.level : 'all';
      const category = typeof req.query.category === 'string' ? req.query.category : 'all';
      const search = typeof req.query.search === 'string' ? req.query.search.trim() : '';

      const filter = {};
      if (['info', 'warn', 'error'].includes(level)) filter.level = level;
      if (category && category !== 'all') filter.category = category.slice(0, 40);
      if (search) {
        const rx = new RegExp(escapeRegex(search.slice(0, 48)), 'i');
        filter.$or = mongoose.trusted([
          { event: rx },
          { detail: rx },
          { actorName: rx },
          { roomId: rx },
        ]);
      }

      const [events, total] = await Promise.all([
        SystemEvent.find(filter)
          .sort({ createdAt: -1 })
          .skip(skip)
          .limit(limit)
          .maxTimeMS(5000)
          .lean(),
        SystemEvent.countDocuments(filter).maxTimeMS(5000),
      ]);

      return res.status(200).json({
        success: true,
        message: 'System events fetched.',
        data: {
          events,
          pagination: { page, limit, total, totalPages: Math.max(1, Math.ceil(total / limit)) },
        },
      });
    } catch {
      return res.status(500).json({ success: false, message: 'Failed to load events.', data: null });
    }
  });

  // POST /api/admin/maintenance/cleanup
  router.post('/maintenance/cleanup', async (req, res) => {
    try {
      const io = req.app.get('io');
      await cleanupExpiredRooms();
      const ghostsPurged = await runGhostPurge(io);
      recordSystemEvent({
        level: 'info',
        category: 'admin',
        event: 'ADMIN_MANUAL_CLEANUP',
        actorUserId: req.adminActor?.userId || null,
        actorName: req.adminActor?.username || 'Admin',
        ip: req.ip,
        detail: `Manual cleanup executed (ghosts purged: ${ghostsPurged || 0})`,
      }).catch(() => {});
      return res.status(200).json({
        success: true,
        message: 'Expired rooms and ghost messages cleaned up.',
        data: { ghostsPurged: ghostsPurged || 0 },
      });
    } catch {
      return res.status(500).json({ success: false, message: 'Cleanup failed.', data: null });
    }
  });

  // POST /api/admin/maintenance/purge-events
  router.post('/maintenance/purge-events', async (req, res) => {
    try {
      const days = parsePositiveInt(req.body?.days, 30, 1, 365);
      const cutoff = new Date(Date.now() - days * 86_400_000);
      const result = await SystemEvent.deleteMany({ createdAt: mongoose.trusted({ $lt: cutoff }) });
      return res.status(200).json({
        success: true,
        message: `Purged ${result.deletedCount || 0} log entries older than ${days} days.`,
        data: { deletedCount: result.deletedCount || 0 },
      });
    } catch {
      return res.status(500).json({ success: false, message: 'Failed to purge events.', data: null });
    }
  });

  // GET /api/admin/export
  router.get('/export', async (_req, res) => {
    try {
      const [users, rooms, arcadeMatches, dailyMetrics, events] = await Promise.all([
        User.find({}).select('username email role isBanned stats lastLoginAt lastActiveAt createdAt').sort({ createdAt: -1 }).limit(1000).maxTimeMS(5000).lean(),
        Room.find({}).select('roomName roomId isPrivate mood template maxParticipants isLocked isE2EE createdAt expiresAt -_id').sort({ createdAt: -1 }).limit(1000).maxTimeMS(5000).lean(),
        ArcadeMatch.find({}).sort({ playedAt: -1 }).limit(1000).maxTimeMS(5000).lean(),
        DailyMetric.find({}).sort({ date: -1 }).limit(365).maxTimeMS(5000).lean(),
        SystemEvent.find({}).sort({ createdAt: -1 }).limit(1000).maxTimeMS(5000).lean(),
      ]);

      return res.status(200).json({
        success: true,
        message: 'Platform export generated.',
        data: {
          generatedAt: new Date().toISOString(),
          users,
          rooms,
          arcadeMatches,
          dailyMetrics,
          events,
        },
      });
    } catch {
      return res.status(500).json({ success: false, message: 'Export failed.', data: null });
    }
  });

  return router;
}

module.exports = createAdminRouter;
