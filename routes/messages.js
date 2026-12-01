const express = require('express');
const mongoose = require('mongoose');
const Message = require('../models/Message');
const Room = require('../models/Room');
const { createRoomMessage } = require('../services/messageService');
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

      // Verify room exists and is not expired before exposing message history
      const roomExists = await Room.exists({
        roomId,
        expiresAt: mongoose.trusted({ $gt: new Date() }),
      }).maxTimeMS(5000);

      if (!roomExists) {
        return res.status(404).json({
          success: false,
          message: 'Room not found or has expired.',
          data: null,
        });
      }

      const [messages, total] = await Promise.all([
        Message.find({ roomId })
          .sort({ createdAt: -1 })
          .skip(skip)
          .limit(limit)
          .select('-_id -__v')
          .maxTimeMS(5000)
          .lean(),
        Message.countDocuments({ roomId }).maxTimeMS(5000),
      ]);

      return res.status(200).json({
        success: true,
        message: 'Messages fetched successfully.',
        data: {
          messages,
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
  router.post('/:roomId', limiters.messagePostLimiter, async (req, res) => {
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

      const result = await createRoomMessage({ roomId, senderName, text });
      if (!result.ok) {
        return res.status(result.status).json({
          success: false,
          message: result.message,
          data: null,
        });
      }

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
