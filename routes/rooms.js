const express = require('express');
const crypto = require('crypto');
const mongoose = require('mongoose');
const Room = require('../models/Room');
const Message = require('../models/Message');
const User = require('../models/User');
const { optionalAuth } = require('../middleware/auth');
const { isPlainObject, validateCreateRoomPayload, validateRoomId } = require('../utils/validators');
const {
  generateRandomToken,
  hashSha256,
  safeEqualHex,
  hashPasscode,
  verifyPasscode,
  signRoomAccessTicket,
} = require('../utils/cryptoTokens');
const { logSecurityEvent } = require('../utils/securityLogger');
const { recordDailyMetric, recordSystemEvent } = require('../services/analyticsService');

function createRoomsRouter(limiters) {
  const router = express.Router();

  // POST /api/rooms - Create a new room (optional signed-in owner tracking)
  router.post('/', limiters.createRoomLimiter, optionalAuth, async (req, res) => {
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

      const {
        roomName,
        expireHours,
        isPrivate,
        isE2EE,
        template,
        maxParticipants,
        passcode,
      } = check.value;

      // High-entropy CSPRNG URL-safe ID: 128-bit for private rooms, 96-bit for public rooms
      const byteLength = isPrivate ? 16 : 12;
      const roomId = crypto.randomBytes(byteLength).toString('base64url');
      const expiresAt = new Date(Date.now() + expireHours * 60 * 60 * 1000);

      const adminToken = generateRandomToken(24);
      const adminTokenHash = hashSha256(adminToken);

      let passcodeHash = null;
      let passcodeSalt = null;
      let accessTicket = null;
      if (passcode) {
        const hashed = hashPasscode(passcode);
        passcodeHash = hashed.hash;
        passcodeSalt = hashed.salt;
        accessTicket = signRoomAccessTicket(roomId, expiresAt);
      }

      const ownerUserId = req.authUser?.userId || null;

      const room = await Room.create({
        roomName,
        roomId,
        isPrivate,
        isE2EE,
        ownerUserId,
        template,
        maxParticipants,
        adminTokenHash,
        passcodeHash,
        passcodeSalt,
        expiresAt,
      });

      if (ownerUserId) {
        User.updateOne(
          { _id: ownerUserId },
          {
            $inc: { 'stats.roomsCreated': 1 },
            $set: { lastActiveAt: new Date() },
            $push: {
              recentRooms: {
                $each: [
                  {
                    roomId: room.roomId,
                    roomName: room.roomName,
                    template: room.template,
                    role: 'host',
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

      recordDailyMetric({
        roomsCreated: 1,
        ...(room.isPrivate ? { privateRoomsCreated: 1 } : { publicRoomsCreated: 1 }),
        ...(room.isE2EE ? { e2eeRoomsCreated: 1 } : {}),
      }).catch(() => {});
      recordSystemEvent({
        level: 'info',
        category: 'room',
        event: 'ROOM_CREATED',
        actorUserId: ownerUserId ? String(ownerUserId) : null,
        roomId: room.roomId,
        ip: req.ip,
        detail: `${room.template} room "${room.roomName}" (${room.isPrivate ? 'private' : 'public'})`,
      }).catch(() => {});

      return res.status(201).json({
        success: true,
        message: 'Room created successfully.',
        data: {
          roomName: room.roomName,
          roomId: room.roomId,
          isPrivate: room.isPrivate,
          isE2EE: room.isE2EE,
          template: room.template,
          mood: room.mood,
          maxParticipants: room.maxParticipants,
          isLocked: room.isLocked,
          hasPasscode: Boolean(passcodeHash),
          adminToken,
          accessTicket,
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
        .select('roomName roomId template mood maxParticipants isLocked expiresAt +passcodeHash -_id')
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

      const roomsWithStats = rooms.map((room) => {
        const hasPasscode = Boolean(room.passcodeHash);
        const safeRoom = { ...room };
        delete safeRoom.passcodeHash;
        return {
          ...safeRoom,
          hasPasscode,
          userCount: io?.sockets.adapter.rooms.get(room.roomId)?.size ?? 0,
          totalJoined: joinedMap.get(room.roomId) ?? 0,
        };
      });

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
        .select('-_id -__v +passcodeHash')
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

      const hasPasscode = Boolean(room.passcodeHash);
      delete room.passcodeHash;
      const uniqueNicknames = await Message.distinct('senderName', { roomId }).maxTimeMS(5000);

      return res.status(200).json({
        success: true,
        message: 'Room found.',
        data: { ...room, hasPasscode, totalJoined: uniqueNicknames.length },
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

  // POST /api/rooms/:roomId/verify - Verify room passcode or redeem single-use invite token
  router.post('/:roomId/verify', limiters.roomLookupLimiter, async (req, res) => {
    try {
      const roomCheck = validateRoomId(req.params.roomId);
      if (!roomCheck.valid) {
        return res.status(400).json({ success: false, message: roomCheck.error, data: null });
      }
      if (!isPlainObject(req.body)) {
        return res.status(400).json({ success: false, message: 'Invalid request body.', data: null });
      }

      const roomId = roomCheck.value;
      const now = new Date();
      const rawInvite = typeof req.body.inviteToken === 'string' ? req.body.inviteToken.trim() : '';
      const rawPasscode = typeof req.body.passcode === 'string' ? req.body.passcode : '';

      if (rawInvite) {
        if (!/^[a-zA-Z0-9_-]{8,128}$/.test(rawInvite)) {
          return res.status(400).json({ success: false, message: 'Invalid invite token.', data: null });
        }
        const tokenHash = hashSha256(rawInvite);
        const redeemed = await Room.findOneAndUpdate(
          {
            roomId,
            expiresAt: mongoose.trusted({ $gt: now }),
            'oneTimeInvites.tokenHash': tokenHash,
          },
          mongoose.trusted({ $pull: { oneTimeInvites: { tokenHash } } }),
          { new: false }
        )
          .select('roomId expiresAt')
          .maxTimeMS(5000)
          .lean();

        if (!redeemed) {
          return res.status(401).json({
            success: false,
            message: 'Invite link is invalid or has already been used.',
            data: null,
          });
        }

        const accessTicket = signRoomAccessTicket(roomId, redeemed.expiresAt);
        return res.status(200).json({
          success: true,
          message: 'One-time invite redeemed.',
          data: { accessTicket, redeemedInvite: true },
        });
      }

      const room = await Room.findOne({
        roomId,
        expiresAt: mongoose.trusted({ $gt: now }),
      })
        .select('roomId expiresAt +passcodeHash +passcodeSalt')
        .maxTimeMS(5000)
        .lean();

      if (!room) {
        return res.status(404).json({ success: false, message: 'Room not found or has expired.', data: null });
      }

      if (!room.passcodeHash) {
        return res.status(200).json({
          success: true,
          message: 'No passcode required.',
          data: { accessTicket: signRoomAccessTicket(roomId, room.expiresAt) },
        });
      }

      if (!verifyPasscode(rawPasscode, room.passcodeSalt, room.passcodeHash)) {
        logSecurityEvent({
          level: 'warn',
          category: 'authentication',
          event: 'INVALID_ROOM_PASSCODE',
          ip: req.ip,
          roomId,
        });
        return res.status(401).json({ success: false, message: 'Incorrect room passcode.', data: null });
      }

      return res.status(200).json({
        success: true,
        message: 'Room unlocked.',
        data: { accessTicket: signRoomAccessTicket(roomId, room.expiresAt) },
      });
    } catch (err) {
      logSecurityEvent({
        level: 'error',
        category: 'database',
        event: 'VERIFY_ROOM_ERROR',
        ip: req.ip,
        detail: err.message,
      });
      return res.status(500).json({ success: false, message: 'Internal server error.', data: null });
    }
  });

  // POST /api/rooms/:roomId/lock - Host emergency lock/unlock
  router.post('/:roomId/lock', limiters.roomLookupLimiter, async (req, res) => {
    try {
      const roomCheck = validateRoomId(req.params.roomId);
      if (!roomCheck.valid) {
        return res.status(400).json({ success: false, message: roomCheck.error, data: null });
      }
      if (!isPlainObject(req.body) || typeof req.body.locked !== 'boolean') {
        return res.status(400).json({ success: false, message: 'locked boolean is required.', data: null });
      }

      const roomId = roomCheck.value;
      const rawAdminToken = req.headers['x-admin-token'];
      const room = await Room.findOne({
        roomId,
        expiresAt: mongoose.trusted({ $gt: new Date() }),
      })
        .select('roomId isLocked +adminTokenHash')
        .maxTimeMS(5000)
        .lean();

      if (!room) {
        return res.status(404).json({ success: false, message: 'Room not found or has expired.', data: null });
      }
      if (!rawAdminToken || !room.adminTokenHash || !safeEqualHex(hashSha256(rawAdminToken), room.adminTokenHash)) {
        return res.status(403).json({ success: false, message: 'Host authorization required.', data: null });
      }

      const isLocked = req.body.locked;
      await Room.updateOne({ roomId }, { $set: { isLocked } }).maxTimeMS(5000);

      const io = req.app.get('io');
      io?.to(roomId).emit('room_locked', { isLocked });
      io?.to(roomId).emit('system_message', {
        text: isLocked ? 'Host locked the room (no new joins allowed)' : 'Host unlocked the room',
      });

      return res.status(200).json({
        success: true,
        message: isLocked ? 'Room locked.' : 'Room unlocked.',
        data: { isLocked },
      });
    } catch (err) {
      logSecurityEvent({
        level: 'error',
        category: 'database',
        event: 'LOCK_ROOM_ERROR',
        ip: req.ip,
        detail: err.message,
      });
      return res.status(500).json({ success: false, message: 'Internal server error.', data: null });
    }
  });

  // POST /api/rooms/:roomId/invites - Host generates a single-use invite token
  router.post('/:roomId/invites', limiters.roomLookupLimiter, async (req, res) => {
    try {
      const roomCheck = validateRoomId(req.params.roomId);
      if (!roomCheck.valid) {
        return res.status(400).json({ success: false, message: roomCheck.error, data: null });
      }

      const roomId = roomCheck.value;
      const rawAdminToken = req.headers['x-admin-token'];
      const room = await Room.findOne({
        roomId,
        expiresAt: mongoose.trusted({ $gt: new Date() }),
      })
        .select('roomId +adminTokenHash +oneTimeInvites')
        .maxTimeMS(5000)
        .lean();

      if (!room) {
        return res.status(404).json({ success: false, message: 'Room not found or has expired.', data: null });
      }
      if (!rawAdminToken || !room.adminTokenHash || !safeEqualHex(hashSha256(rawAdminToken), room.adminTokenHash)) {
        return res.status(403).json({ success: false, message: 'Host authorization required.', data: null });
      }

      const existing = Array.isArray(room.oneTimeInvites) ? room.oneTimeInvites : [];
      if (existing.length >= 20) {
        return res.status(400).json({
          success: false,
          message: 'Maximum active one-time invites (20) reached for this room.',
          data: null,
        });
      }

      const inviteToken = generateRandomToken(18);
      const tokenHash = hashSha256(inviteToken);
      const nextInvites = [...existing, { tokenHash, createdAt: new Date() }];

      await Room.updateOne({ roomId }, { $set: { oneTimeInvites: nextInvites } }).maxTimeMS(5000);

      return res.status(201).json({
        success: true,
        message: 'One-time invite created.',
        data: { inviteToken },
      });
    } catch (err) {
      logSecurityEvent({
        level: 'error',
        category: 'database',
        event: 'CREATE_INVITE_ERROR',
        ip: req.ip,
        detail: err.message,
      });
      return res.status(500).json({ success: false, message: 'Internal server error.', data: null });
    }
  });

  // DELETE /api/rooms/:roomId - Host emergency "Burn Room Now"
  router.delete('/:roomId', limiters.roomLookupLimiter, async (req, res) => {
    try {
      const roomCheck = validateRoomId(req.params.roomId);
      if (!roomCheck.valid) {
        return res.status(400).json({ success: false, message: roomCheck.error, data: null });
      }

      const roomId = roomCheck.value;
      const rawAdminToken = req.headers['x-admin-token'];
      const room = await Room.findOne({ roomId })
        .select('roomId +adminTokenHash')
        .maxTimeMS(5000)
        .lean();

      if (!room) {
        return res.status(404).json({ success: false, message: 'Room not found or has expired.', data: null });
      }
      if (!rawAdminToken || !room.adminTokenHash || !safeEqualHex(hashSha256(rawAdminToken), room.adminTokenHash)) {
        return res.status(403).json({ success: false, message: 'Host authorization required.', data: null });
      }

      await Promise.all([
        Message.deleteMany({ roomId }),
        Room.deleteMany({ roomId }),
      ]);

      const io = req.app.get('io');
      if (io) {
        io.to(roomId).emit('room_burned', { message: 'Room was permanently burned by the host.' });
        io.in(roomId).socketsLeave(roomId);
      }

      logSecurityEvent({
        level: 'info',
        category: 'cleanup',
        event: 'ROOM_BURNED_BY_HOST',
        ip: req.ip,
        roomId,
      });
      recordSystemEvent({
        level: 'info',
        category: 'room',
        event: 'ROOM_BURNED_BY_HOST',
        roomId,
        ip: req.ip,
      }).catch(() => {});

      return res.status(200).json({
        success: true,
        message: 'Room and all messages have been purged.',
        data: null,
      });
    } catch (err) {
      logSecurityEvent({
        level: 'error',
        category: 'database',
        event: 'BURN_ROOM_ERROR',
        ip: req.ip,
        detail: err.message,
      });
      return res.status(500).json({ success: false, message: 'Internal server error.', data: null });
    }
  });

  return router;
}

module.exports = createRoomsRouter;
