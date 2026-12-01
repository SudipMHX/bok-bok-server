const express = require('express');
const http = require('http');
const cors = require('cors');
const helmet = require('helmet');
const mongoose = require('mongoose');
const { Server } = require('socket.io');

const Room = require('./models/Room');
const createRoomsRouter = require('./routes/rooms');
const createMessagesRouter = require('./routes/messages');
const { createRateLimiters } = require('./middleware/rateLimiters');
const { createRoomMessage } = require('./services/messageService');
const {
  isPlainObject,
  validateRoomId,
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
  const { allowedOrigins = [], trustProxy = false, nodeEnv = 'development' } = config;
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
      methods: ['GET', 'POST', 'OPTIONS'],
      allowedHeaders: ['Content-Type'],
      maxAge: 600,
    })
  );

  // Guard against oversized / non-object JSON payloads
  app.use(express.json({ limit: '16kb', strict: true }));

  // Health Check (no sensitive internals exposed)
  app.get('/health', (_req, res) => res.status(200).json({ status: 'ok' }));

  const limiters = createRateLimiters();
  app.use('/api', limiters.globalApiLimiter);
  app.use('/api/rooms', createRoomsRouter(limiters));
  app.use('/api/messages', createMessagesRouter(limiters));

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
  const invalidEventsPerMin = createSlidingTracker(MAX_INVALID_EVENTS_PER_MIN, 60_000);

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

      const { roomId, senderName } = check.value;

      try {
        const roomExists = await Room.exists({
          roomId,
          expiresAt: mongoose.trusted({ $gt: new Date() }),
        }).maxTimeMS(5000);

        if (!roomExists) {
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

        // Leave previous room cleanly if re-joining a different room
        if (currentRoomId && currentRoomId !== roomId) {
          const prevRoom = currentRoomId;
          const prevName = currentSenderName;
          await socket.leave(prevRoom);
          if (prevName) {
            io.to(prevRoom).emit('system_message', { text: `${prevName} left the room` });
            const prevCount = io.sockets.adapter.rooms.get(prevRoom)?.size ?? 0;
            io.to(prevRoom).emit('room_users_count', { count: prevCount });
          }
        }

        if (currentRoomId !== roomId) {
          await socket.join(roomId);
          currentRoomId = roomId;
          currentSenderName = senderName;

          io.to(roomId).emit('system_message', { text: `${senderName} joined the room` });
          const count = io.sockets.adapter.rooms.get(roomId)?.size ?? 0;
          io.to(roomId).emit('room_users_count', { count });
        } else {
          // Updating nickname within already-joined room
          currentSenderName = senderName;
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
      socket.to(currentRoomId).emit('user_typing', { senderName: currentSenderName });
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
      socket.to(currentRoomId).emit('user_typing', { senderName: null });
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

      // Prevent per-message senderName spoofing (if senderName provided, must match joined identity)
      if (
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

      const textCheck = validateMessageText(payload.text);
      if (!textCheck.valid) {
        recordInvalidEvent('send_message', textCheck.error);
        return ack({ success: false, message: textCheck.error });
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
          text: textCheck.value,
        });

        if (!result.ok) {
          socket.emit('error', { message: result.message });
          return ack({ success: false, message: result.message });
        }

        io.to(roomId).emit('receive_message', result.data);
        return ack({ success: true, message: 'Delivered' });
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

    // ── disconnect ───────────────────────────────────────────────────────────
    socket.on('disconnect', () => {
      msgBurstPerSec.remove(socket.id);
      msgSustainedPerMin.remove(socket.id);
      joinPerMin.remove(socket.id);
      typingPer5s.remove(socket.id);
      invalidEventsPerMin.remove(socket.id);

      const remaining = (ipConnectionCounts.get(clientIp) || 1) - 1;
      if (remaining <= 0) {
        ipConnectionCounts.delete(clientIp);
      } else {
        ipConnectionCounts.set(clientIp, remaining);
      }

      if (currentRoomId && currentSenderName) {
        io.to(currentRoomId).emit('system_message', {
          text: `${currentSenderName} left the room`,
        });
        const count = io.sockets.adapter.rooms.get(currentRoomId)?.size ?? 0;
        io.to(currentRoomId).emit('room_users_count', { count });
      }
    });
  });

  return { app, server, io };
}

module.exports = { createServerApp };
