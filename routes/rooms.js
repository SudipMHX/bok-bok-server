const express = require('express');
const crypto = require('crypto');
const mongoose = require('mongoose');
const Room = require('../models/Room');
const Message = require('../models/Message');
const { validateCreateRoomPayload, validateRoomId } = require('../utils/validators');
const { logSecurityEvent } = require('../utils/securityLogger');

function createRoomsRouter(limiters) {
  const router = express.Router();

  // POST /api/rooms - Create a new room
  router.post('/', limiters.createRoomLimiter, async (req, res) => {
    try {
      const check = validateCreateRoomPayload(req.body);
      if (!check.valid) {
        logSecurityEvent({
          level: 'warn',
          category: 'validation',
          event: 'INVALID_CREATE_ROOM_INPUT',
          ip: req.ip,
          detail: check.error,
        });
        return res.status(400).json({ success: false, message: check.error, data: null });
      }

      const { roomName, expireHours, isPrivate } = check.value;

      // High-entropy CSPRNG URL-safe ID: 128-bit for private rooms, 96-bit for public rooms
      const byteLength = isPrivate ? 16 : 12;
      const roomId = crypto.randomBytes(byteLength).toString('base64url');
      const expiresAt = new Date(Date.now() + expireHours * 60 * 60 * 1000);

      const room = await Room.create({
        roomName,
        roomId,
        isPrivate,
        expiresAt,
      });

      return res.status(201).json({
        success: true,
        message: 'Room created successfully.',
        data: {
          roomName: room.roomName,
          roomId: room.roomId,
          isPrivate: room.isPrivate,
          createdAt: room.createdAt,
          expiresAt: room.expiresAt,
        },
      });
    } catch (err) {
      logSecurityEvent({
        level: 'error',
        category: 'database',
        event: 'CREATE_ROOM_ERROR',
        ip: req.ip,
        detail: err.message,
      });
      return res.status(500).json({ success: false, message: 'Internal server error.', data: null });
    }
  });

  // GET /api/rooms/public - List active public rooms with live userCount and totalJoined
  router.get('/public', limiters.publicRoomsLimiter, async (req, res) => {
    try {
      const io = req.app.get('io');
      const now = new Date();

      const rooms = await Room.find({
        isPrivate: false,
        expiresAt: mongoose.trusted({ $gt: now }),
      })
        .select('roomName roomId expiresAt -_id')
        .sort({ createdAt: -1 })
        .limit(100)
        .maxTimeMS(5000)
        .lean();

      const publicRoomIds = rooms.map((r) => r.roomId);
      let joinedMap = new Map();

      if (publicRoomIds.length > 0) {
        const joinedCounts = await Message.aggregate([
          { $match: { roomId: { $in: publicRoomIds } } },
          { $group: { _id: '$roomId', senders: { $addToSet: '$senderName' } } },
          { $project: { _id: 1, totalJoined: { $size: '$senders' } } },
        ]).option({ maxTimeMS: 5000 });

        joinedMap = new Map(joinedCounts.map((r) => [r._id, r.totalJoined]));
      }

      const roomsWithStats = rooms.map((room) => ({
        ...room,
        userCount: io?.sockets.adapter.rooms.get(room.roomId)?.size ?? 0,
        totalJoined: joinedMap.get(room.roomId) ?? 0,
      }));

      return res.status(200).json({
        success: true,
        message: 'Public rooms fetched successfully.',
        data: roomsWithStats,
      });
    } catch (err) {
      logSecurityEvent({
        level: 'error',
        category: 'database',
        event: 'PUBLIC_ROOMS_ERROR',
        ip: req.ip,
        detail: err.message,
      });
      return res.status(500).json({ success: false, message: 'Internal server error.', data: null });
    }
  });

  // GET /api/rooms/:roomId - Get a single active room by roomId
  router.get('/:roomId', limiters.roomLookupLimiter, async (req, res) => {
    try {
      const roomCheck = validateRoomId(req.params.roomId);
      if (!roomCheck.valid) {
        logSecurityEvent({
          level: 'warn',
          category: 'validation',
          event: 'INVALID_ROOM_ID_LOOKUP',
          ip: req.ip,
          detail: roomCheck.error,
        });
        return res.status(400).json({ success: false, message: roomCheck.error, data: null });
      }

      const roomId = roomCheck.value;
      const room = await Room.findOne({
        roomId,
        expiresAt: mongoose.trusted({ $gt: new Date() }),
      })
        .select('-_id -__v')
        .maxTimeMS(5000)
        .lean();

      if (!room) {
        logSecurityEvent({
          level: 'info',
          category: 'access',
          event: 'ROOM_NOT_FOUND_OR_EXPIRED',
          ip: req.ip,
          roomId,
        });
        return res.status(404).json({
          success: false,
          message: 'Room not found or has expired.',
          data: null,
        });
      }

      const uniqueNicknames = await Message.distinct('senderName', { roomId }).maxTimeMS(5000);

      return res.status(200).json({
        success: true,
        message: 'Room found.',
        data: { ...room, totalJoined: uniqueNicknames.length },
      });
    } catch (err) {
      logSecurityEvent({
        level: 'error',
        category: 'database',
        event: 'GET_ROOM_ERROR',
        ip: req.ip,
        detail: err.message,
      });
      return res.status(500).json({ success: false, message: 'Internal server error.', data: null });
    }
  });

  return router;
}

module.exports = createRoomsRouter;
