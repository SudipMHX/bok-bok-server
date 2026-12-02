const express = require('express');
const http = require('http');
const crypto = require('crypto');
const cors = require('cors');
const helmet = require('helmet');
const mongoose = require('mongoose');
const { Server } = require('socket.io');

const Room = require('./models/Room');
const User = require('./models/User');
const createAuthRouter = require('./routes/auth');
const createRoomsRouter = require('./routes/rooms');
const createMessagesRouter = require('./routes/messages');
const createAdminRouter = require('./routes/admin');
const { createRateLimiters } = require('./middleware/rateLimiters');
const {
  createRoomMessage,
  toggleMessageReaction,
  cleanProfanity,
  castBattleVote,
  toggleQuestionUpvote,
  reportRoomMessage,
} = require('./services/messageService');
const { ARCADE_GAMES, createArcadeManager } = require('./services/arcadeService');
const {
  recordArcadeMatch,
  recordDailyMetric,
  recordSystemEvent,
} = require('./services/analyticsService');
const { checkUsernameOwnership, touchUserActive } = require('./utils/userOwnership');
const {
  hashSha256,
  verifyPasscode,
  verifyRoomAccessTicket,
  verifyUserAuthToken,
} = require('./utils/cryptoTokens');
const { ICEBREAKER_DECK, CHALLENGE_DECK } = require('./utils/constants');
const {
  isPlainObject,
  validateRoomId,
  validateClientMsgId,
  validateGhostSeconds,
  validateReactionPayload,
  validateWhisperPayload,
  validateMoodPayload,
  validateIcebreakerPayload,
  validateBattlePayload,
  validateVotePayload,
  validateChallengePayload,
  validateUpvotePayload,
  validateE2eeIv,
  validateReportPayload,
  validateArcadeCode,
  validateArcadeCreatePayload,
  validateArcadeJoinPayload,
  validateArcadeMovePayload,
  validateMessageText,
  validateJoinPayload,
} = require('./utils/validators');
const { logSecurityEvent } = require('./utils/securityLogger');

const MAX_CONNECTIONS_PER_IP = 25;
const MAX_INVALID_EVENTS_PER_MIN = 20;

/**
 * Sliding-window in-memory rate tracker for Socket.IO events.
 */
function createSlidingTracker(maxCount, windowMs) {
  const store = new Map();

  function hit(key) {
    const now = Date.now();
    const recent = (store.get(key) || []).filter((t) => now - t < windowMs);
    recent.push(now);
    store.set(key, recent);
    return recent.length > maxCount;
  }

  function remove(key) {
    store.delete(key);
  }

  return { hit, remove };
}

function getSocketIp(socket, trustProxy) {
  if (trustProxy) {
    const xff = socket.handshake.headers['x-forwarded-for'];
    if (typeof xff === 'string' && xff.trim()) {
      return xff.split(',')[0].trim();
    }
  }
  return socket.handshake.address || socket.conn?.remoteAddress || 'unknown';
}

function createServerApp(config) {
  const {
    allowedOrigins = [],
    trustProxy = false,
    nodeEnv = 'development',
    mailer = null,
    adminEmails = [],
    adminUsernames = [],
    adminSecret = '',
  } = config;
  const allowSet = new Set(allowedOrigins);

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', trustProxy);

  // Security headers
  app.use(
    helmet({
      crossOriginResourcePolicy: { policy: 'cross-origin' },
    })
  );

  // Strict CORS origin validation
  app.use(
    cors({
      origin(origin, callback) {
        // Allow server-to-server / curl without Origin header for health & REST API clients
        if (!origin) return callback(null, true);
        if (allowSet.has(origin)) return callback(null, true);
        const err = new Error('Origin not allowed by CORS');
        err.statusCode = 403;
        return callback(err);
      },
      methods: ['GET', 'POST', 'PATCH', 'DELETE', 'OPTIONS'],
      allowedHeaders: [
        'Content-Type',
        'Authorization',
        'x-admin-token',
        'x-admin-panel-token',
        'x-refresh-token',
        'x-room-ticket',
      ],
      maxAge: 600,
    })
  );

  // Guard against oversized / non-object JSON payloads
  app.use(express.json({ limit: '16kb', strict: true }));

  // Health Check (no sensitive internals exposed)
  app.get('/health', (_req, res) => res.status(200).json({ status: 'ok' }));

  const limiters = createRateLimiters();
  const arcade = createArcadeManager();
  const seenGuestBotNonces = new Set();
  app.use('/api', limiters.globalApiLimiter);
  app.use('/api/auth', createAuthRouter(limiters, { nodeEnv, mailer, adminEmails, adminUsernames }));
  app.use('/api/rooms', createRoomsRouter(limiters));
  app.use('/api/messages', createMessagesRouter(limiters));
  app.use(
    '/api/admin',
    createAdminRouter(limiters, {
      arcade,
      adminSecret,
      broadcastArcadeLobby: () => io.to('arcade:lobby').emit('arcade_tables', { tables: arcade.listPublicTables() }),
    })
  );
  app.get('/api/arcade/tables', limiters.publicRoomsLimiter, (_req, res) => {
    res.status(200).json({
      success: true,
      message: 'Active arcade tables fetched.',
      data: arcade.listPublicTables(),
    });
  });

  app.get('/api/arcade/tables/:code', limiters.roomLookupLimiter, (req, res) => {
    const codeCheck = validateArcadeCode(req.params.code);
    if (!codeCheck.valid) {
      return res.status(400).json({ success: false, message: codeCheck.error, data: null });
    }
    const summary = arcade.getTableSummary(codeCheck.value);
    if (!summary) {
      return res.status(404).json({
        success: false,
        message: 'Game table not found or has expired.',
        data: null,
      });
    }
    return res.status(200).json({ success: true, message: 'Table found.', data: summary });
  });

  app.post('/api/arcade/tables', limiters.publicRoomsLimiter, async (req, res) => {
    const authHeader = req.headers?.authorization;
    const authUser =
      typeof authHeader === 'string' && authHeader.startsWith('Bearer ')
        ? verifyUserAuthToken(authHeader.slice(7).trim())
        : null;
    const check = validateArcadeCreatePayload(req.body);
    if (!check.valid) {
      return res.status(400).json({ success: false, message: check.error, data: null });
    }
    const ownership = await checkUsernameOwnership(check.value.playerName, authUser?.userId || null);
    if (!ownership.allowed) {
      recordDailyMetric({ securityBlocks: 1 }).catch(() => {});
      recordSystemEvent({
        level: 'warn',
        category: 'security',
        event: 'REGISTERED_USERNAME_BLOCKED',
        actorUserId: authUser?.userId || null,
        actorName: check.value.playerName,
        ip: req.ip,
        detail: 'Blocked unauthenticated arcade table creation with registered username',
      }).catch(() => {});
      return res.status(403).json({
        success: false,
        code: ownership.code,
        message: ownership.message,
        data: null,
      });
    }
    const fn = req.body?.quickMatch ? arcade.quickMatch : arcade.createTable;
    const result = fn({
      gameType: check.value.gameType,
      playerId: check.value.playerId,
      userId: authUser?.userId || null,
      playerName: ownership.canonicalName,
      isPrivate: check.value.isPrivate,
    });
    if (!result.ok) {
      return res.status(400).json({ success: false, message: result.message, data: null });
    }
    if (authUser?.userId) touchUserActive(authUser.userId);
    broadcastArcadeLobby();
    return res.status(201).json({
      success: true,
      message: 'Arcade table ready.',
      data: arcade.getTableSummary(result.table.code),
    });
  });

  // POST /api/arcade/bot-match - Persist solo vs-Bot matches (including guest sessions)
  app.post('/api/arcade/bot-match', limiters.messagePostLimiter, async (req, res) => {
    if (!isPlainObject(req.body)) {
      return res.status(400).json({ success: false, message: 'Invalid match payload.', data: null });
    }
    const { gameType, result, scoreLine, playerName, playerId, matchNonce } = req.body;
    if (typeof gameType !== 'string' || !ARCADE_GAMES.includes(gameType)) {
      return res.status(400).json({ success: false, message: 'Unsupported game type.', data: null });
    }
    if (typeof result !== 'string' || !['win', 'loss', 'draw'].includes(result)) {
      return res.status(400).json({ success: false, message: 'Invalid match result.', data: null });
    }
    const cleanScoreLine =
      typeof scoreLine === 'string' && /^\d{1,3}-\d{1,3}$/.test(scoreLine.trim())
        ? scoreLine.trim()
        : '1-0';
    const cleanName = typeof playerName === 'string' && playerName.trim()
      ? playerName.trim().slice(0, 30)
      : 'Guest';
    if (matchNonce !== undefined) {
      if (typeof matchNonce !== 'string' || !/^[a-zA-Z0-9_-]{8,64}$/.test(matchNonce)) {
        return res.status(400).json({ success: false, message: 'Invalid match nonce.', data: null });
      }
      const nonceKey = `guest:${matchNonce}`;
      if (seenGuestBotNonces.has(nonceKey)) {
        return res.status(200).json({ success: true, message: 'Match already recorded.', data: { deduped: true } });
      }
      seenGuestBotNonces.add(nonceKey);
      if (seenGuestBotNonces.size > 2000) {
        const oldest = seenGuestBotNonces.values().next().value;
        if (oldest) seenGuestBotNonces.delete(oldest);
      }
    }

    const isDraw = result === 'draw';
    const isWin = result === 'win';
    await recordArcadeMatch({
      code: `BOT-${gameType.slice(0, 3).toUpperCase()}`,
      gameType,
      mode: 'bot',
      isPrivate: true,
      players: [
        { name: cleanName, playerId: typeof playerId === 'string' ? playerId.slice(0, 64) : null, isBot: false, seatIndex: 0 },
        { name: 'BokBot', isBot: true, seatIndex: 1 },
      ],
      winnerIndex: isDraw ? null : isWin ? 0 : 1,
      winnerName: isDraw ? null : isWin ? cleanName : 'BokBot',
      isDraw,
      scoreLine: cleanScoreLine,
    });
    return res.status(201).json({ success: true, message: 'Bot match stored.', data: null });
  });

  // Catch-all 404
  app.use((req, res) => {
    res.status(404).json({
      success: false,
      message: `Route ${req.method} ${req.originalUrl} not found.`,
      data: null,
    });
  });

  // Centralized error handler (malformed JSON, CORS rejection, unexpected errors)
  app.use((err, req, res, _next) => {
    if (err.type === 'entity.too.large') {
      logSecurityEvent({
        level: 'warn',
        category: 'dos',
        event: 'PAYLOAD_TOO_LARGE',
        ip: req.ip,
      });
      return res.status(413).json({
        success: false,
        message: 'Request payload too large.',
        data: null,
      });
    }

    if (err instanceof SyntaxError && err.status === 400 && 'body' in err) {
      logSecurityEvent({
        level: 'warn',
        category: 'validation',
        event: 'MALFORMED_JSON',
        ip: req.ip,
      });
      return res.status(400).json({
        success: false,
        message: 'Malformed JSON request body.',
        data: null,
      });
    }

    if (err.statusCode === 403) {
      logSecurityEvent({
        level: 'warn',
        category: 'cors',
        event: 'CORS_ORIGIN_REJECTED',
        ip: req.ip,
        detail: req.headers.origin || 'unknown-origin',
      });
      return res.status(403).json({
        success: false,
        message: 'CORS origin not allowed.',
        data: null,
      });
    }

    logSecurityEvent({
      level: 'error',
      category: 'server',
      event: 'UNHANDLED_HTTP_ERROR',
      ip: req.ip,
      detail: err.message,
    });
    return res.status(500).json({
      success: false,
      message: 'Internal server error.',
      data: null,
    });
  });

  const server = http.createServer(app);
  // Mitigate slowloris / incomplete HTTP requests
  server.requestTimeout = 15_000;
  server.headersTimeout = 10_000;
  server.keepAliveTimeout = 65_000;

  const io = new Server(server, {
    maxHttpBufferSize: 16 * 1024, // 16 KB WebSocket frame limit
    pingTimeout: 20_000,
    pingInterval: 25_000,
    cors: {
      origin(origin, callback) {
        if (!origin && nodeEnv !== 'production') return callback(null, true);
        if (origin && allowSet.has(origin)) return callback(null, true);
        return callback(new Error('WebSocket origin not allowed'), false);
      },
      methods: ['GET', 'POST'],
    },
    allowRequest(req, callback) {
      const origin = req.headers.origin;
      if (origin && !allowSet.has(origin)) {
        logSecurityEvent({
          level: 'warn',
          category: 'websocket',
          event: 'UNAUTHORIZED_WS_ORIGIN',
          ip: req.socket?.remoteAddress,
          detail: origin,
        });
        return callback('Origin not allowed', false);
      }
      if (!origin && nodeEnv === 'production') {
        logSecurityEvent({
          level: 'warn',
          category: 'websocket',
          event: 'MISSING_WS_ORIGIN_PROD',
          ip: req.socket?.remoteAddress,
        });
        return callback('Origin required', false);
      }
      return callback(null, true);
    },
  });

  app.set('io', io);

  // Per-IP & per-socket anti-abuse trackers
  const ipConnectionCounts = new Map();
  const msgBurstPerSec = createSlidingTracker(3, 1000);
  const msgSustainedPerMin = createSlidingTracker(30, 60_000);
  const roomMsgFloodPer10s = createSlidingTracker(120, 10_000);
  const joinPerMin = createSlidingTracker(10, 60_000);
  const ipJoinPerMin = createSlidingTracker(30, 60_000);
  const typingPer5s = createSlidingTracker(10, 5_000);
  const reactionPer5s = createSlidingTracker(15, 5_000);
  const reportPerMin = createSlidingTracker(6, 60_000);
  const roomMetaPerMin = createSlidingTracker(10, 60_000);
  const arcadeActionPer10s = createSlidingTracker(30, 10_000);
  const icebreakerCooldowns = new Map();
  const battleCooldowns = new Map();
  const challengeCooldowns = new Map();
  const confessionAliases = new Map(); // Map<roomId, Map<participantId, "Confessor #01">>
  const invalidEventsPerMin = createSlidingTracker(MAX_INVALID_EVENTS_PER_MIN, 60_000);

  function emitArcadeTable(table) {
    if (!table) return;
    for (const p of table.players) {
      const targetSocket = io.sockets.sockets.get(p.socketId);
      if (targetSocket) {
        targetSocket.emit('arcade_state', arcade.getClientView(table, p.socketId));
      }
    }
  }

  function broadcastArcadeLobby() {
    io.to('arcade:lobby').emit('arcade_tables', { tables: arcade.listPublicTables() });
  }

  function getConfessionAlias(roomId, participantId) {
    if (!confessionAliases.has(roomId)) {
      confessionAliases.set(roomId, new Map());
    }
    const map = confessionAliases.get(roomId);
    if (!map.has(participantId)) {
      const num = String(map.size + 1).padStart(2, '0');
      map.set(participantId, `Confessor #${num}`);
    }
    return map.get(participantId);
  }

  function emitRoomPresence(roomId) {
    const sids = io.sockets.adapter.rooms.get(roomId);
    const count = sids?.size ?? 0;
    io.to(roomId).emit('room_users_count', { count });
    if (!sids) {
      io.to(roomId).emit('room_participants', { participants: [] });
      return;
    }
    const byPid = new Map();
    for (const sid of sids) {
      const s = io.sockets.sockets.get(sid);
      if (s?.data?.participantId && s?.data?.senderName) {
        byPid.set(s.data.participantId, {
          participantId: s.data.participantId,
          senderName: s.data.senderName,
        });
      }
    }
    io.to(roomId).emit('room_participants', {
      participants: Array.from(byPid.values()),
    });
  }

  io.on('connection', (socket) => {
    const clientIp = getSocketIp(socket, trustProxy);

    // Concurrent socket cap per IP
    const currentIpCount = ipConnectionCounts.get(clientIp) || 0;
    if (currentIpCount >= MAX_CONNECTIONS_PER_IP) {
      logSecurityEvent({
        level: 'warn',
        category: 'dos',
        event: 'SOCKET_CONN_LIMIT',
        ip: clientIp,
        socketId: socket.id,
      });
      socket.emit('error', { message: 'Too many concurrent connections.' });
      socket.disconnect(true);
      return;
    }
    ipConnectionCounts.set(clientIp, currentIpCount + 1);

    let currentRoomId = null;
    let currentSenderName = null;
    let currentParticipantId = null;
    let currentRoomTemplate = 'standard';
    let currentRoomIsE2EE = false;
    const authToken = socket.handshake.auth?.token;
    const authUser = typeof authToken === 'string' ? verifyUserAuthToken(authToken) : null;
    socket.data.userId = authUser?.userId || null;

    function recordInvalidEvent(eventName, detail) {
      logSecurityEvent({
        level: 'warn',
        category: 'websocket',
        event: 'INVALID_WS_EVENT',
        ip: clientIp,
        socketId: socket.id,
        detail: `${eventName}: ${detail}`,
      });
      if (invalidEventsPerMin.hit(socket.id)) {
        logSecurityEvent({
          level: 'warn',
          category: 'dos',
          event: 'WS_EVENT_FLOOD_DISCONNECT',
          ip: clientIp,
          socketId: socket.id,
        });
        socket.disconnect(true);
      }
    }

    // ── join_room ────────────────────────────────────────────────────────────
    socket.on('join_room', async (payload) => {
      if (joinPerMin.hit(socket.id) || ipJoinPerMin.hit(clientIp)) {
        logSecurityEvent({
          level: 'warn',
          category: 'rate_limit',
          event: 'WS_JOIN_RATE_LIMIT',
          ip: clientIp,
          socketId: socket.id,
        });
        socket.emit('error', { message: 'Too many room join attempts. Slow down.' });
        return;
      }

      const check = validateJoinPayload(payload);
      if (!check.valid) {
        recordInvalidEvent('join_room', check.error);
        socket.emit('error', { message: check.error });
        return;
      }

      const {
        roomId,
        senderName,
        participantId: requestedPid,
        accessTicket,
        passcode,
        inviteToken,
      } = check.value;

      try {
        const now = new Date();
        const room = await Room.findOne({
          roomId,
          expiresAt: mongoose.trusted({ $gt: now }),
        })
          .select('roomId template mood maxParticipants isLocked isE2EE expiresAt +passcodeHash +passcodeSalt -_id')
          .maxTimeMS(5000)
          .lean();

        if (!room) {
          logSecurityEvent({
            level: 'info',
            category: 'access',
            event: 'WS_ROOM_NOT_FOUND_OR_EXPIRED',
            ip: clientIp,
            roomId,
            socketId: socket.id,
          });
          socket.emit('error', { message: 'Room not found or has expired.' });
          return;
        }

        if (currentRoomId !== roomId) {
          if (room.isLocked) {
            socket.emit('error', { message: 'This room is currently locked by the host.' });
            return;
          }

          const currentSize = io.sockets.adapter.rooms.get(roomId)?.size ?? 0;
          if (currentSize >= (room.maxParticipants || 50)) {
            socket.emit('error', { message: 'Room has reached its participant capacity.' });
            return;
          }

          if (room.passcodeHash) {
            let authorized = verifyRoomAccessTicket(accessTicket, roomId);
            if (!authorized && passcode) {
              authorized = verifyPasscode(passcode, room.passcodeSalt, room.passcodeHash);
            }
            if (!authorized && inviteToken) {
              const tokenHash = hashSha256(inviteToken);
              const redeemed = await Room.findOneAndUpdate(
                {
                  roomId,
                  expiresAt: mongoose.trusted({ $gt: now }),
                  'oneTimeInvites.tokenHash': tokenHash,
                },
                mongoose.trusted({ $pull: { oneTimeInvites: { tokenHash } } }),
                { new: false }
              )
                .select('roomId')
                .maxTimeMS(5000)
                .lean();
              authorized = Boolean(redeemed);
            }
            if (!authorized) {
              socket.emit('error', { message: 'Room passcode verification required.' });
              return;
            }
          }
        }

        // Leave previous room cleanly if re-joining a different room
        if (currentRoomId && currentRoomId !== roomId) {
          const prevRoom = currentRoomId;
          const prevName = currentSenderName;
          const prevPid = currentParticipantId;
          await socket.leave(prevRoom);
          if (prevName) {
            socket.to(prevRoom).emit('user_typing', {
              senderName: prevName,
              participantId: prevPid,
              isTyping: false,
            });
            io.to(prevRoom).emit('system_message', { text: `${prevName} left the room` });
            emitRoomPresence(prevRoom);
          }
        }

        const resolvedPid =
          requestedPid ||
          currentParticipantId ||
          crypto.randomBytes(12).toString('base64url');
        const roomTemplate = room.template || 'standard';
        let effectiveName = senderName;
        if (roomTemplate === 'confession') {
          effectiveName = getConfessionAlias(roomId, resolvedPid);
        } else {
          const ownership = await checkUsernameOwnership(senderName, socket.data.userId);
          if (!ownership.allowed) {
            recordDailyMetric({ securityBlocks: 1 }).catch(() => {});
            recordSystemEvent({
              level: 'warn',
              category: 'security',
              event: 'REGISTERED_USERNAME_BLOCKED',
              actorUserId: socket.data.userId || null,
              actorName: senderName,
              roomId,
              ip: clientIp,
              detail: 'WS join_room blocked unauthenticated registered username',
            }).catch(() => {});
            socket.emit('error', { code: ownership.code, message: ownership.message });
            return;
          }
          effectiveName = ownership.canonicalName;
        }

        if (currentRoomId !== roomId) {
          await socket.join(roomId);
          currentRoomId = roomId;
          currentSenderName = effectiveName;
          currentParticipantId = resolvedPid;
          currentRoomTemplate = roomTemplate;
          currentRoomIsE2EE = Boolean(room.isE2EE);
          socket.data.roomId = roomId;
          socket.data.senderName = effectiveName;
          socket.data.participantId = resolvedPid;
          socket.data.roomTemplate = roomTemplate;

          io.to(roomId).emit('system_message', {
            text:
              roomTemplate === 'confession'
                ? 'A masked confessor entered the room'
                : `${effectiveName} joined the room`,
          });
          emitRoomPresence(roomId);
        } else {
          // Updating nickname within already-joined room (ignored for confession rooms)
          const prevName = currentSenderName;
          currentSenderName = effectiveName;
          currentParticipantId = resolvedPid;
          currentRoomTemplate = roomTemplate;
          currentRoomIsE2EE = Boolean(room.isE2EE);
          socket.data.senderName = effectiveName;
          socket.data.participantId = resolvedPid;
          if (roomTemplate !== 'confession' && prevName && prevName !== effectiveName) {
            io.to(roomId).emit('system_message', {
              text: `${prevName} is now ${effectiveName}`,
            });
          }
          emitRoomPresence(roomId);
        }

        socket.emit('room_joined', {
          roomId,
          senderName: currentSenderName,
          participantId: currentParticipantId,
          template: currentRoomTemplate,
          isE2EE: currentRoomIsE2EE,
        });

        if (socket.data.userId) {
          touchUserActive(socket.data.userId);
          User.updateOne(
            { _id: socket.data.userId },
            {
              $push: {
                recentRooms: {
                  $each: [
                    {
                      roomId,
                      roomName: room.roomName || roomId,
                      template: currentRoomTemplate,
                      role: 'guest',
                      joinedAt: new Date(),
                    },
                  ],
                  $position: 0,
                  $slice: 20,
                },
              },
            }
          ).then(null, () => {});
        }
      } catch (err) {
        logSecurityEvent({
          level: 'error',
          category: 'database',
          event: 'WS_JOIN_DB_ERROR',
          ip: clientIp,
          roomId,
          socketId: socket.id,
          detail: err.message,
        });
        socket.emit('error', { message: 'Unable to join room right now.' });
      }
    });

    // ── typing ───────────────────────────────────────────────────────────────
    socket.on('typing', (payload) => {
      if (!isPlainObject(payload)) return recordInvalidEvent('typing', 'invalid payload');
      const roomCheck = validateRoomId(payload.roomId);
      if (!roomCheck.valid) return recordInvalidEvent('typing', roomCheck.error);
      if (!currentRoomId || currentRoomId !== roomCheck.value || !socket.rooms.has(currentRoomId)) {
        return recordInvalidEvent('typing', 'not a member of room');
      }
      if (typingPer5s.hit(socket.id)) return;
      socket.to(currentRoomId).emit('user_typing', {
        senderName: currentSenderName,
        participantId: currentParticipantId,
        isTyping: true,
      });
    });

    // ── stop_typing ──────────────────────────────────────────────────────────
    socket.on('stop_typing', (payload) => {
      if (!isPlainObject(payload)) return recordInvalidEvent('stop_typing', 'invalid payload');
      const roomCheck = validateRoomId(payload.roomId);
      if (!roomCheck.valid) return recordInvalidEvent('stop_typing', roomCheck.error);
      if (!currentRoomId || currentRoomId !== roomCheck.value || !socket.rooms.has(currentRoomId)) {
        return recordInvalidEvent('stop_typing', 'not a member of room');
      }
      if (typingPer5s.hit(socket.id)) return;
      socket.to(currentRoomId).emit('user_typing', {
        senderName: currentSenderName,
        participantId: currentParticipantId,
        isTyping: false,
      });
    });

    // ── send_message ─────────────────────────────────────────────────────────
    socket.on('send_message', async (payload, callback) => {
      const ack = typeof callback === 'function' ? callback : () => {};

      if (!isPlainObject(payload)) {
        recordInvalidEvent('send_message', 'non-object payload');
        return ack({ success: false, message: 'Invalid message payload.' });
      }

      const roomCheck = validateRoomId(payload.roomId);
      if (!roomCheck.valid) {
        recordInvalidEvent('send_message', roomCheck.error);
        return ack({ success: false, message: roomCheck.error });
      }

      const roomId = roomCheck.value;

      // Enforce actual Socket.IO room membership
      if (!currentRoomId || currentRoomId !== roomId || !socket.rooms.has(roomId) || !currentSenderName) {
        logSecurityEvent({
          level: 'warn',
          category: 'authorization',
          event: 'UNAUTHORIZED_ROOM_SEND',
          ip: clientIp,
          roomId,
          socketId: socket.id,
        });
        return ack({ success: false, message: 'You must join the room before sending messages.' });
      }

      // Prevent per-message senderName spoofing (allow masked alias match in confession rooms)
      if (
        currentRoomTemplate !== 'confession' &&
        payload.senderName !== undefined &&
        (typeof payload.senderName !== 'string' || payload.senderName.trim() !== currentSenderName)
      ) {
        logSecurityEvent({
          level: 'warn',
          category: 'authorization',
          event: 'SENDER_SPOOF_ATTEMPT',
          ip: clientIp,
          roomId,
          socketId: socket.id,
        });
        return ack({ success: false, message: 'Sender identity mismatch.' });
      }

      const textCheck = validateMessageText(payload.text, { isE2EE: currentRoomIsE2EE });
      if (!textCheck.valid) {
        recordInvalidEvent('send_message', textCheck.error);
        return ack({ success: false, message: textCheck.error });
      }

      const ivCheck = validateE2eeIv(payload.iv);
      if (!ivCheck.valid) {
        recordInvalidEvent('send_message', ivCheck.error);
        return ack({ success: false, message: ivCheck.error });
      }

      const ghostCheck = validateGhostSeconds(payload.ghostSeconds);
      if (!ghostCheck.valid) {
        recordInvalidEvent('send_message', ghostCheck.error);
        return ack({ success: false, message: ghostCheck.error });
      }

      let clientMsgId = null;
      if (payload.clientMsgId !== undefined) {
        const cidCheck = validateClientMsgId(payload.clientMsgId);
        if (!cidCheck.valid) {
          recordInvalidEvent('send_message', cidCheck.error);
          return ack({ success: false, message: cidCheck.error });
        }
        clientMsgId = cidCheck.value;
      }

      // Multi-tier anti-spam: per-socket 1s burst, per-socket 60s sustained, per-room 10s flood
      if (
        msgBurstPerSec.hit(socket.id) ||
        msgSustainedPerMin.hit(socket.id) ||
        roomMsgFloodPer10s.hit(roomId)
      ) {
        logSecurityEvent({
          level: 'warn',
          category: 'rate_limit',
          event: 'SOCKET_SPAM_BLOCKED',
          ip: clientIp,
          roomId,
          socketId: socket.id,
        });
        return ack({ success: false, message: 'You are sending messages too fast. Slow down!' });
      }

      try {
        const result = await createRoomMessage({
          roomId,
          senderName: currentSenderName,
          participantId: currentParticipantId,
          text: textCheck.value,
          iv: ivCheck.value,
          ghostSeconds: ghostCheck.value,
          type: currentRoomTemplate === 'qa' ? 'qa' : 'chat',
        });

        if (!result.ok) {
          socket.emit('error', { message: result.message });
          return ack({ success: false, message: result.message });
        }

        io.to(roomId).emit('receive_message', result.data);
        recordDailyMetric({ messagesSent: 1 }).catch(() => {});
        if (socket.data.userId) {
          touchUserActive(socket.data.userId);
          User.updateOne(
            { _id: socket.data.userId },
            { $inc: { 'stats.messagesSent': 1 } }
          ).then(null, () => {});
        }
        return ack({
          success: true,
          message: 'Delivered',
          data: { ...result.data, clientMsgId },
        });
      } catch (err) {
        logSecurityEvent({
          level: 'error',
          category: 'database',
          event: 'WS_SEND_MESSAGE_DB_ERROR',
          ip: clientIp,
          roomId,
          socketId: socket.id,
          detail: err.message,
        });
        return ack({ success: false, message: 'Failed to send message. Please try again.' });
      }
    });

    // ── toggle_reaction ──────────────────────────────────────────────────────
    socket.on('toggle_reaction', async (payload, callback) => {
      const ack = typeof callback === 'function' ? callback : () => {};
      const check = validateReactionPayload(payload);
      if (!check.valid) {
        recordInvalidEvent('toggle_reaction', check.error);
        return ack({ success: false, message: check.error });
      }
      const { roomId, messageId, emoji } = check.value;
      if (!currentRoomId || currentRoomId !== roomId || !socket.rooms.has(roomId) || !currentParticipantId) {
        return ack({ success: false, message: 'You must join the room first.' });
      }
      if (reactionPer5s.hit(socket.id)) {
        return ack({ success: false, message: 'Reacting too fast. Slow down!' });
      }

      try {
        const result = await toggleMessageReaction({
          roomId,
          messageId,
          participantId: currentParticipantId,
          emoji,
        });
        if (!result.ok) {
          return ack({ success: false, message: result.message });
        }
        io.to(roomId).emit('message_reaction_updated', result.data);
        return ack({ success: true, data: result.data });
      } catch (err) {
        logSecurityEvent({
          level: 'error',
          category: 'database',
          event: 'WS_REACTION_ERROR',
          ip: clientIp,
          roomId,
          detail: err.message,
        });
        return ack({ success: false, message: 'Unable to update reaction.' });
      }
    });

    // ── send_whisper (ephemeral private reply — never persisted) ─────────────
    socket.on('send_whisper', (payload, callback) => {
      const ack = typeof callback === 'function' ? callback : () => {};
      const check = validateWhisperPayload(payload);
      if (!check.valid) {
        recordInvalidEvent('send_whisper', check.error);
        return ack({ success: false, message: check.error });
      }
      const { roomId, targetParticipantId, text, replySnippet } = check.value;
      if (!currentRoomId || currentRoomId !== roomId || !socket.rooms.has(roomId) || !currentParticipantId) {
        return ack({ success: false, message: 'You must join the room first.' });
      }
      if (targetParticipantId === currentParticipantId) {
        return ack({ success: false, message: 'Cannot whisper to yourself.' });
      }
      if (msgBurstPerSec.hit(socket.id) || msgSustainedPerMin.hit(socket.id)) {
        return ack({ success: false, message: 'You are sending messages too fast. Slow down!' });
      }

      const sids = io.sockets.adapter.rooms.get(roomId);
      const targetSockets = [];
      let targetName = null;
      if (sids) {
        for (const sid of sids) {
          const s = io.sockets.sockets.get(sid);
          if (s?.data?.participantId === targetParticipantId) {
            targetSockets.push(s);
            targetName = s.data.senderName || targetName;
          }
        }
      }
      if (targetSockets.length === 0) {
        return ack({ success: false, message: 'Recipient is no longer in the room.' });
      }

      const whisperMsg = {
        _id: `whisper_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`,
        roomId,
        type: 'whisper',
        senderName: currentSenderName,
        participantId: currentParticipantId,
        targetParticipantId,
        targetName,
        replySnippet,
        text: cleanProfanity(text),
        createdAt: new Date().toISOString(),
      };

      for (const ts of targetSockets) {
        ts.emit('receive_whisper', whisperMsg);
      }
      if (!targetSockets.some((ts) => ts.id === socket.id)) {
        socket.emit('receive_whisper', whisperMsg);
      }
      recordDailyMetric({ whispersSent: 1 }).catch(() => {});
      return ack({ success: true, data: whisperMsg });
    });

    // ── set_room_mood ────────────────────────────────────────────────────────
    socket.on('set_room_mood', async (payload, callback) => {
      const ack = typeof callback === 'function' ? callback : () => {};
      const check = validateMoodPayload(payload);
      if (!check.valid) {
        recordInvalidEvent('set_room_mood', check.error);
        return ack({ success: false, message: check.error });
      }
      const { roomId, mood } = check.value;
      if (!currentRoomId || currentRoomId !== roomId || !socket.rooms.has(roomId)) {
        return ack({ success: false, message: 'You must join the room first.' });
      }
      if (roomMetaPerMin.hit(socket.id)) {
        return ack({ success: false, message: 'Mood updates rate limited.' });
      }

      try {
        await Room.updateOne(
          { roomId, expiresAt: mongoose.trusted({ $gt: new Date() }) },
          { $set: { mood } }
        ).maxTimeMS(5000);

        io.to(roomId).emit('room_mood_updated', { mood, updatedBy: currentSenderName });
        io.to(roomId).emit('system_message', {
          text: `${currentSenderName} set room mood to ${mood}`,
        });
        return ack({ success: true, data: { mood } });
      } catch (err) {
        logSecurityEvent({
          level: 'error',
          category: 'database',
          event: 'WS_MOOD_ERROR',
          ip: clientIp,
          roomId,
          detail: err.message,
        });
        return ack({ success: false, message: 'Unable to update room mood.' });
      }
    });

    // ── trigger_icebreaker ───────────────────────────────────────────────────
    socket.on('trigger_icebreaker', async (payload, callback) => {
      const ack = typeof callback === 'function' ? callback : () => {};
      const check = validateIcebreakerPayload(payload);
      if (!check.valid) {
        recordInvalidEvent('trigger_icebreaker', check.error);
        return ack({ success: false, message: check.error });
      }
      const { roomId, category } = check.value;
      if (!currentRoomId || currentRoomId !== roomId || !socket.rooms.has(roomId)) {
        return ack({ success: false, message: 'You must join the room first.' });
      }

      const now = Date.now();
      const last = icebreakerCooldowns.get(roomId) || 0;
      if (now - last < 15_000) {
        return ack({ success: false, message: 'Wait a few seconds before drawing another icebreaker.' });
      }
      icebreakerCooldowns.set(roomId, now);

      const pool = category
        ? ICEBREAKER_DECK.filter((p) => p.category === category)
        : ICEBREAKER_DECK;
      const picked = pool[Math.floor(Math.random() * pool.length)] || ICEBREAKER_DECK[0];

      try {
        const result = await createRoomMessage({
          roomId,
          senderName: currentSenderName,
          participantId: currentParticipantId,
          text: picked.text,
          type: 'icebreaker',
          meta: { category: picked.category },
        });
        if (!result.ok) {
          return ack({ success: false, message: result.message });
        }
        io.to(roomId).emit('receive_message', result.data);
        recordDailyMetric({ icebreakersDrawn: 1 }).catch(() => {});
        return ack({ success: true, data: result.data });
      } catch (err) {
        logSecurityEvent({
          level: 'error',
          category: 'database',
          event: 'WS_ICEBREAKER_ERROR',
          ip: clientIp,
          roomId,
          detail: err.message,
        });
        return ack({ success: false, message: 'Unable to draw icebreaker.' });
      }
    });

    // ── create_battle (ephemeral live poll) ──────────────────────────────────
    socket.on('create_battle', async (payload, callback) => {
      const ack = typeof callback === 'function' ? callback : () => {};
      const check = validateBattlePayload(payload);
      if (!check.valid) {
        recordInvalidEvent('create_battle', check.error);
        return ack({ success: false, message: check.error });
      }
      const { roomId, question, options, durationSeconds } = check.value;
      if (!currentRoomId || currentRoomId !== roomId || !socket.rooms.has(roomId) || !currentParticipantId) {
        return ack({ success: false, message: 'You must join the room first.' });
      }

      const now = Date.now();
      const last = battleCooldowns.get(roomId) || 0;
      if (now - last < 20_000) {
        return ack({ success: false, message: 'Wait a few seconds before launching another battle.' });
      }
      battleCooldowns.set(roomId, now);

      try {
        const result = await createRoomMessage({
          roomId,
          senderName: currentSenderName,
          participantId: currentParticipantId,
          text: cleanProfanity(question),
          type: 'poll',
          meta: {
            question: cleanProfanity(question),
            options: options.map((label, idx) => ({
              id: `opt_${idx}`,
              label: cleanProfanity(label),
              votes: 0,
            })),
            voterIds: [],
            closesAt: new Date(now + durationSeconds * 1000).toISOString(),
          },
        });
        if (!result.ok) return ack({ success: false, message: result.message });
        io.to(roomId).emit('receive_message', result.data);
        recordDailyMetric({ battlesCreated: 1 }).catch(() => {});
        return ack({ success: true, data: result.data });
      } catch (err) {
        logSecurityEvent({
          level: 'error',
          category: 'database',
          event: 'WS_BATTLE_ERROR',
          ip: clientIp,
          roomId,
          detail: err.message,
        });
        return ack({ success: false, message: 'Unable to create decision battle.' });
      }
    });

    // ── vote_battle ──────────────────────────────────────────────────────────
    socket.on('vote_battle', async (payload, callback) => {
      const ack = typeof callback === 'function' ? callback : () => {};
      const check = validateVotePayload(payload);
      if (!check.valid) {
        recordInvalidEvent('vote_battle', check.error);
        return ack({ success: false, message: check.error });
      }
      const { roomId, messageId, optionId } = check.value;
      if (!currentRoomId || currentRoomId !== roomId || !socket.rooms.has(roomId) || !currentParticipantId) {
        return ack({ success: false, message: 'You must join the room first.' });
      }

      try {
        const result = await castBattleVote({
          roomId,
          messageId,
          participantId: currentParticipantId,
          optionId,
        });
        if (!result.ok) return ack({ success: false, message: result.message });
        io.to(roomId).emit('battle_updated', result.data);
        return ack({ success: true, data: result.data });
      } catch (err) {
        logSecurityEvent({
          level: 'error',
          category: 'database',
          event: 'WS_VOTE_ERROR',
          ip: clientIp,
          roomId,
          detail: err.message,
        });
        return ack({ success: false, message: 'Unable to record vote.' });
      }
    });

    // ── draw_challenge (Truth / Dare / 60s Challenge) ────────────────────────
    socket.on('draw_challenge', async (payload, callback) => {
      const ack = typeof callback === 'function' ? callback : () => {};
      const check = validateChallengePayload(payload);
      if (!check.valid) {
        recordInvalidEvent('draw_challenge', check.error);
        return ack({ success: false, message: check.error });
      }
      const { roomId, kind } = check.value;
      if (!currentRoomId || currentRoomId !== roomId || !socket.rooms.has(roomId)) {
        return ack({ success: false, message: 'You must join the room first.' });
      }

      const now = Date.now();
      const last = challengeCooldowns.get(roomId) || 0;
      if (now - last < 15_000) {
        return ack({ success: false, message: 'Wait a few seconds before drawing another challenge.' });
      }
      challengeCooldowns.set(roomId, now);

      const pool = kind ? CHALLENGE_DECK.filter((c) => c.kind === kind) : CHALLENGE_DECK;
      const picked = pool[Math.floor(Math.random() * pool.length)] || CHALLENGE_DECK[0];

      try {
        const result = await createRoomMessage({
          roomId,
          senderName: currentSenderName,
          participantId: currentParticipantId,
          text: picked.text,
          type: 'challenge',
          meta: {
            kind: picked.kind,
            expiresAt: picked.kind === '60s Challenge' ? new Date(now + 60_000).toISOString() : null,
          },
        });
        if (!result.ok) return ack({ success: false, message: result.message });
        io.to(roomId).emit('receive_message', result.data);
        recordDailyMetric({ challengesDrawn: 1 }).catch(() => {});
        return ack({ success: true, data: result.data });
      } catch (err) {
        logSecurityEvent({
          level: 'error',
          category: 'database',
          event: 'WS_CHALLENGE_ERROR',
          ip: clientIp,
          roomId,
          detail: err.message,
        });
        return ack({ success: false, message: 'Unable to draw challenge.' });
      }
    });

    // ── upvote_question (Q&A Stage) ──────────────────────────────────────────
    socket.on('upvote_question', async (payload, callback) => {
      const ack = typeof callback === 'function' ? callback : () => {};
      const check = validateUpvotePayload(payload);
      if (!check.valid) {
        recordInvalidEvent('upvote_question', check.error);
        return ack({ success: false, message: check.error });
      }
      const { roomId, messageId } = check.value;
      if (!currentRoomId || currentRoomId !== roomId || !socket.rooms.has(roomId) || !currentParticipantId) {
        return ack({ success: false, message: 'You must join the room first.' });
      }
      if (reactionPer5s.hit(socket.id)) {
        return ack({ success: false, message: 'Too many upvotes. Slow down!' });
      }

      try {
        const result = await toggleQuestionUpvote({
          roomId,
          messageId,
          participantId: currentParticipantId,
        });
        if (!result.ok) return ack({ success: false, message: result.message });
        io.to(roomId).emit('question_upvoted', result.data);
        return ack({ success: true, data: result.data });
      } catch (err) {
        logSecurityEvent({
          level: 'error',
          category: 'database',
          event: 'WS_UPVOTE_ERROR',
          ip: clientIp,
          roomId,
          detail: err.message,
        });
        return ack({ success: false, message: 'Unable to upvote question.' });
      }
    });

    // ── report_message ───────────────────────────────────────────────────────
    socket.on('report_message', async (payload, callback) => {
      const ack = typeof callback === 'function' ? callback : () => {};
      const check = validateReportPayload(payload);
      if (!check.valid) {
        recordInvalidEvent('report_message', check.error);
        return ack({ success: false, message: check.error });
      }
      const { roomId, messageId } = check.value;
      if (!currentRoomId || currentRoomId !== roomId || !socket.rooms.has(roomId) || !currentParticipantId) {
        return ack({ success: false, message: 'You must join the room first.' });
      }
      if (reportPerMin.hit(socket.id)) {
        return ack({ success: false, message: 'Too many reports. Please wait a minute.' });
      }

      try {
        const activeCount = io.sockets.adapter.rooms.get(roomId)?.size ?? 2;
        const result = await reportRoomMessage({
          roomId,
          messageId,
          participantId: currentParticipantId,
          activeRoomCount: activeCount,
        });
        if (!result.ok) return ack({ success: false, message: result.message });
        recordDailyMetric({ reportsSubmitted: 1 }).catch(() => {});
        if (result.data.hidden) {
          io.to(roomId).emit('message_hidden', { messageId: result.data.messageId });
          recordSystemEvent({
            level: 'warn',
            category: 'moderation',
            event: 'MESSAGE_AUTO_HIDDEN',
            roomId,
            ip: clientIp,
            detail: `Message ${result.data.messageId} auto-hidden after ${result.data.reportCount} reports`,
          }).catch(() => {});
        }
        return ack({ success: true, data: result.data });
      } catch (err) {
        logSecurityEvent({
          level: 'error',
          category: 'database',
          event: 'WS_REPORT_ERROR',
          ip: clientIp,
          roomId,
          detail: err.message,
        });
        return ack({ success: false, message: 'Unable to submit report.' });
      }
    });

    // ── Multiplayer Arcade Handlers ─────────────────────────────────────────
    socket.on('arcade_subscribe_lobby', async (callback) => {
      const ack = typeof callback === 'function' ? callback : () => {};
      await socket.join('arcade:lobby');
      return ack({ success: true, tables: arcade.listPublicTables() });
    });

    socket.on('arcade_create', async (payload, callback) => {
      const ack = typeof callback === 'function' ? callback : () => {};
      if (arcadeActionPer10s.hit(socket.id)) {
        return ack({ success: false, message: 'Too many arcade actions. Slow down.' });
      }
      const check = validateArcadeCreatePayload(payload);
      if (!check.valid) {
        recordInvalidEvent('arcade_create', check.error);
        return ack({ success: false, message: check.error });
      }
      const ownership = await checkUsernameOwnership(check.value.playerName, socket.data.userId);
      if (!ownership.allowed) {
        recordDailyMetric({ securityBlocks: 1 }).catch(() => {});
        recordSystemEvent({
          level: 'warn',
          category: 'security',
          event: 'REGISTERED_USERNAME_BLOCKED',
          actorUserId: socket.data.userId || null,
          actorName: check.value.playerName,
          ip: clientIp,
          detail: 'WS arcade_create blocked unauthenticated registered username',
        }).catch(() => {});
        return ack({ success: false, code: ownership.code, message: ownership.message });
      }
      const res = arcade.createTable({
        gameType: check.value.gameType,
        socketId: socket.id,
        playerId: check.value.playerId,
        userId: socket.data.userId,
        playerName: ownership.canonicalName,
        isPrivate: check.value.isPrivate,
      });
      if (!res.ok) return ack({ success: false, message: res.message });
      if (socket.data.userId) touchUserActive(socket.data.userId);
      emitArcadeTable(res.table);
      broadcastArcadeLobby();
      return ack({ success: true, data: arcade.getClientView(res.table, socket.id) });
    });

    socket.on('arcade_join', async (payload, callback) => {
      const ack = typeof callback === 'function' ? callback : () => {};
      if (arcadeActionPer10s.hit(socket.id)) {
        return ack({ success: false, message: 'Too many arcade actions. Slow down.' });
      }
      const check = validateArcadeJoinPayload(payload);
      if (!check.valid) {
        recordInvalidEvent('arcade_join', check.error);
        return ack({ success: false, message: check.error });
      }
      const ownership = await checkUsernameOwnership(check.value.playerName, socket.data.userId);
      if (!ownership.allowed) {
        recordDailyMetric({ securityBlocks: 1 }).catch(() => {});
        recordSystemEvent({
          level: 'warn',
          category: 'security',
          event: 'REGISTERED_USERNAME_BLOCKED',
          actorUserId: socket.data.userId || null,
          actorName: check.value.playerName,
          ip: clientIp,
          detail: `WS arcade_join (${check.value.code}) blocked unauthenticated registered username`,
        }).catch(() => {});
        return ack({ success: false, code: ownership.code, message: ownership.message });
      }
      const res = arcade.joinTable({
        code: check.value.code,
        socketId: socket.id,
        playerId: check.value.playerId,
        userId: socket.data.userId,
        playerName: ownership.canonicalName,
      });
      if (!res.ok) return ack({ success: false, message: res.message });
      if (socket.data.userId) touchUserActive(socket.data.userId);
      emitArcadeTable(res.table);
      broadcastArcadeLobby();
      return ack({ success: true, data: arcade.getClientView(res.table, socket.id) });
    });

    socket.on('arcade_quick_match', async (payload, callback) => {
      const ack = typeof callback === 'function' ? callback : () => {};
      if (arcadeActionPer10s.hit(socket.id)) {
        return ack({ success: false, message: 'Too many arcade actions. Slow down.' });
      }
      const check = validateArcadeCreatePayload({ ...payload, isPrivate: false });
      if (!check.valid) {
        recordInvalidEvent('arcade_quick_match', check.error);
        return ack({ success: false, message: check.error });
      }
      const ownership = await checkUsernameOwnership(check.value.playerName, socket.data.userId);
      if (!ownership.allowed) {
        recordDailyMetric({ securityBlocks: 1 }).catch(() => {});
        recordSystemEvent({
          level: 'warn',
          category: 'security',
          event: 'REGISTERED_USERNAME_BLOCKED',
          actorUserId: socket.data.userId || null,
          actorName: check.value.playerName,
          ip: clientIp,
          detail: 'WS arcade_quick_match blocked unauthenticated registered username',
        }).catch(() => {});
        return ack({ success: false, code: ownership.code, message: ownership.message });
      }
      const res = arcade.quickMatch({
        gameType: check.value.gameType,
        socketId: socket.id,
        playerId: check.value.playerId,
        userId: socket.data.userId,
        playerName: ownership.canonicalName,
      });
      if (!res.ok) return ack({ success: false, message: res.message });
      if (socket.data.userId) touchUserActive(socket.data.userId);
      emitArcadeTable(res.table);
      broadcastArcadeLobby();
      return ack({ success: true, data: arcade.getClientView(res.table, socket.id) });
    });

    socket.on('arcade_move', async (payload, callback) => {
      const ack = typeof callback === 'function' ? callback : () => {};
      if (arcadeActionPer10s.hit(socket.id)) {
        return ack({ success: false, message: 'Slow down!' });
      }
      const check = validateArcadeMovePayload(payload);
      if (!check.valid) {
        recordInvalidEvent('arcade_move', check.error);
        return ack({ success: false, message: check.error });
      }
      const prevStatus = arcade.getTable(check.value.code)?.status;
      const res = arcade.applyMove({
        code: check.value.code,
        socketId: socket.id,
        move: check.value.move,
      });
      if (!res.ok) return ack({ success: false, message: res.message });
      emitArcadeTable(res.table);

      // Persist match stats for all matches (ArcadeMatch) + signed-in User stats when a round finishes
      if (prevStatus === 'playing' && res.table.status === 'finished') {
        const { state, players, scores, code: tableCode, gameType, isPrivate, roundStartedAt } = res.table;
        const isDrawMatch = Boolean(state.isDraw);
        const winnerIdx = isDrawMatch ? null : state.winner;
        const winnerName =
          winnerIdx === 0 || winnerIdx === 1 ? players[winnerIdx]?.name || null : null;
        const durationMs = roundStartedAt ? Math.max(0, Date.now() - roundStartedAt) : null;

        const persistOps = [
          recordArcadeMatch({
            code: tableCode,
            gameType,
            mode: 'multiplayer',
            isPrivate: Boolean(isPrivate),
            players: players.map((p, idx) => ({
              name: p.name,
              playerId: p.playerId,
              userId: p.userId,
              isBot: false,
              seatIndex: idx,
            })),
            winnerIndex: winnerIdx,
            winnerName,
            isDraw: isDrawMatch,
            scoreLine: `${scores[0]}-${scores[1]}`,
            durationMs,
          }),
        ];

        for (let i = 0; i < players.length; i += 1) {
          const p = players[i];
          if (!p?.userId) continue;
          const opp = players[i === 0 ? 1 : 0];
          const isDraw = Boolean(state.isDraw);
          const isWin = !isDraw && state.winner === i;
          const isLoss = !isDraw && !isWin;
          const resultLabel = isDraw ? 'draw' : isWin ? 'win' : 'loss';
          persistOps.push(
            Promise.resolve(
              User.updateOne(
                { _id: p.userId },
                {
                  $inc: {
                    'stats.gamesPlayed': 1,
                    ...(isWin ? { 'stats.gamesWon': 1 } : {}),
                    ...(isLoss ? { 'stats.gamesLost': 1 } : {}),
                    ...(isDraw ? { 'stats.gamesDrawn': 1 } : {}),
                  },
                  $set: { lastActiveAt: new Date() },
                  $push: {
                    recentMatches: {
                      $each: [
                        {
                          code: tableCode,
                          gameType,
                          opponentName: String(opp?.name || 'Opponent').slice(0, 30),
                          result: resultLabel,
                          scoreLine: `${scores[0]}-${scores[1]}`,
                          playedAt: new Date(),
                        },
                      ],
                      $position: 0,
                      $slice: 20,
                    },
                  },
                }
              )
            ).catch((err) => {
              logSecurityEvent({
                level: 'error',
                category: 'database',
                event: 'ARCADE_STAT_UPDATE_ERROR',
                ip: clientIp,
                detail: err?.message || 'Failed to update user match stats',
              });
            })
          );
        }
        await Promise.all(persistOps);
      }

      return ack({ success: true });
    });

    socket.on('arcade_rematch', (payload, callback) => {
      const ack = typeof callback === 'function' ? callback : () => {};
      if (!isPlainObject(payload)) {
        return ack({ success: false, message: 'Invalid rematch payload.' });
      }
      const codeCheck = validateArcadeCode(payload.code);
      if (!codeCheck.valid) return ack({ success: false, message: codeCheck.error });
      const res = arcade.requestRematch({ code: codeCheck.value, socketId: socket.id });
      if (!res.ok) return ack({ success: false, message: res.message });
      emitArcadeTable(res.table);
      return ack({ success: true });
    });

    socket.on('arcade_leave', (payload) => {
      if (!isPlainObject(payload)) return;
      const codeCheck = validateArcadeCode(payload.code);
      if (!codeCheck.valid) return;
      const info = arcade.leaveTable({ code: codeCheck.value, socketId: socket.id });
      if (info && !info.deleted && info.table) {
        emitArcadeTable(info.table);
        for (const p of info.table.players) {
          io.sockets.sockets.get(p.socketId)?.emit('arcade_notice', {
            message: `${info.leftName} left the table.`,
          });
        }
      }
      broadcastArcadeLobby();
    });

    // ── disconnect ───────────────────────────────────────────────────────────
    socket.on('disconnect', () => {
      msgBurstPerSec.remove(socket.id);
      msgSustainedPerMin.remove(socket.id);
      joinPerMin.remove(socket.id);
      typingPer5s.remove(socket.id);
      reactionPer5s.remove(socket.id);
      reportPerMin.remove(socket.id);
      arcadeActionPer10s.remove(socket.id);

      const leftTables = arcade.removeSocket(socket.id);
      if (leftTables.length > 0) {
        for (const info of leftTables) {
          emitArcadeTable(info.table);
          for (const p of info.table.players) {
            io.sockets.sockets.get(p.socketId)?.emit('arcade_notice', {
              message: `${info.leftName} disconnected.`,
            });
          }
        }
        broadcastArcadeLobby();
      }
      roomMetaPerMin.remove(socket.id);
      invalidEventsPerMin.remove(socket.id);

      const remaining = (ipConnectionCounts.get(clientIp) || 1) - 1;
      if (remaining <= 0) {
        ipConnectionCounts.delete(clientIp);
      } else {
        ipConnectionCounts.set(clientIp, remaining);
      }

      if (currentRoomId && currentSenderName) {
        socket.to(currentRoomId).emit('user_typing', {
          senderName: currentSenderName,
          participantId: currentParticipantId,
          isTyping: false,
        });
        io.to(currentRoomId).emit('system_message', {
          text: `${currentSenderName} left the room`,
        });
        emitRoomPresence(currentRoomId);
      }
    });
  });

  return { app, server, io };
}

module.exports = { createServerApp };
