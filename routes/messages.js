const express = require('express');
const mongoose = require('mongoose');
const Message = require('../models/Message');
const Room = require('../models/Room');
const { createRoomMessage, serializeMessage } = require('../services/messageService');
const { optionalAuth } = require('../middleware/auth');
const { verifyRoomAccessTicket } = require('../utils/cryptoTokens');
const { checkUsernameOwnership, touchUserActive } = require('../utils/userOwnership');
const { recordDailyMetric, recordSystemEvent } = require('../services/analyticsService');
const {
  validateRoomId,
  validateMessagePayload,
  validatePaginationQuery,
} = require('../utils/validators');
const { logSecurityEvent } = require('../utils/securityLogger');

function createMessagesRouter(limiters) {
  const router = express.Router();

  // GET /api/messages/:roomId - Paginated messages for an active room (newest first)
  router.get('/:roomId', limiters.messageReadLimiter, async (req, res) => {
    try {
      const roomCheck = validateRoomId(req.params.roomId);
      if (!roomCheck.valid) {
        return res.status(400).json({ success: false, message: roomCheck.error, data: null });
      }

      const pageCheck = validatePaginationQuery(req.query);
      if (!pageCheck.valid) {
        logSecurityEvent({
          level: 'warn',
          category: 'validation',
          event: 'INVALID_PAGINATION_QUERY',
          ip: req.ip,
          roomId: roomCheck.value,
          detail: pageCheck.error,
        });
        return res.status(400).json({ success: false, message: pageCheck.error, data: null });
      }

      const roomId = roomCheck.value;
      const { page, limit } = pageCheck.value;
      const skip = (page - 1) * limit;

      // Verify room exists, is not expired, and passes passcode gate before exposing message history
      const room = await Room.findOne({
        roomId,
        expiresAt: mongoose.trusted({ $gt: new Date() }),
      })
        .select('roomId +passcodeHash -_id')
        .maxTimeMS(5000)
        .lean();

      if (!room) {
        return res.status(404).json({
          success: false,
          message: 'Room not found or has expired.',
          data: null,
        });
      }

      if (room.passcodeHash) {
        const ticket = req.headers['x-room-ticket'];
        if (!verifyRoomAccessTicket(ticket, roomId)) {
          return res.status(401).json({
            success: false,
            message: 'Room passcode verification required.',
            data: null,
          });
        }
      }

      const now = new Date();
      const activeMsgFilter = {
        roomId,
        isHidden: mongoose.trusted({ $ne: true }),
        $or: mongoose.trusted([{ burnAt: null }, { burnAt: { $gt: now } }]),
      };

      const [messages, total] = await Promise.all([
        Message.find(activeMsgFilter)
          .sort({ createdAt: -1 })
          .skip(skip)
          .limit(limit)
          .select('-__v')
          .maxTimeMS(5000)
          .lean(),
        Message.countDocuments(activeMsgFilter).maxTimeMS(5000),
      ]);

      return res.status(200).json({
        success: true,
        message: 'Messages fetched successfully.',
        data: {
          messages: messages.map(serializeMessage),
          pagination: {
            page,
            limit,
            total,
            totalPages: Math.ceil(total / limit),
          },
        },
      });
    } catch (err) {
      logSecurityEvent({
        level: 'error',
        category: 'database',
        event: 'GET_MESSAGES_ERROR',
        ip: req.ip,
        detail: err.message,
      });
      return res.status(500).json({ success: false, message: 'Internal server error.', data: null });
    }
  });

  // POST /api/messages/:roomId - Post a new message to an active room
  router.post('/:roomId', limiters.messagePostLimiter, optionalAuth, async (req, res) => {
    try {
      const roomCheck = validateRoomId(req.params.roomId);
      if (!roomCheck.valid) {
        return res.status(400).json({ success: false, message: roomCheck.error, data: null });
      }

      const bodyCheck = validateMessagePayload(req.body);
      if (!bodyCheck.valid) {
        logSecurityEvent({
          level: 'warn',
          category: 'validation',
          event: 'INVALID_POST_MESSAGE_INPUT',
          ip: req.ip,
          roomId: roomCheck.value,
          detail: bodyCheck.error,
        });
        return res.status(400).json({ success: false, message: bodyCheck.error, data: null });
      }

      const roomId = roomCheck.value;
      const { senderName, text } = bodyCheck.value;

      const ownership = await checkUsernameOwnership(senderName, req.authUser?.userId || null);
      if (!ownership.allowed) {
        recordDailyMetric({ securityBlocks: 1 }).catch(() => {});
        recordSystemEvent({
          level: 'warn',
          category: 'security',
          event: 'REGISTERED_USERNAME_BLOCKED',
          actorUserId: req.authUser?.userId || null,
          actorName: senderName,
          roomId,
          ip: req.ip,
          detail: 'REST POST /api/messages blocked unauthenticated registered username',
        }).catch(() => {});
        return res.status(403).json({
          success: false,
          code: ownership.code,
          message: ownership.message,
          data: null,
        });
      }

      const room = await Room.findOne({
        roomId,
        expiresAt: mongoose.trusted({ $gt: new Date() }),
      })
        .select('roomId +passcodeHash isLocked -_id')
        .maxTimeMS(5000)
        .lean();

      if (!room) {
        return res.status(404).json({
          success: false,
          message: 'Room not found or has expired.',
          data: null,
        });
      }

      if (room.passcodeHash && !verifyRoomAccessTicket(req.headers['x-room-ticket'], roomId)) {
        return res.status(401).json({
          success: false,
          message: 'Room passcode verification required.',
          data: null,
        });
      }

      const result = await createRoomMessage({
        roomId,
        senderName: ownership.canonicalName,
        text,
      });
      if (!result.ok) {
        return res.status(result.status).json({
          success: false,
          message: result.message,
          data: null,
        });
      }

      recordDailyMetric({ messagesSent: 1 }).catch(() => {});
      if (req.authUser?.userId) {
        touchUserActive(req.authUser.userId);
      }

      const io = req.app.get('io');
      io?.to(roomId).emit('receive_message', result.data);

      return res.status(201).json({
        success: true,
        message: 'Message posted successfully.',
        data: result.data,
      });
    } catch (err) {
      logSecurityEvent({
        level: 'error',
        category: 'database',
        event: 'POST_MESSAGE_ERROR',
        ip: req.ip,
        detail: err.message,
      });
      return res.status(500).json({ success: false, message: 'Internal server error.', data: null });
    }
  });

  return router;
}

module.exports = createMessagesRouter;
