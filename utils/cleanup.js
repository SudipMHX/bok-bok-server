const mongoose = require('mongoose');
const Room = require('../models/Room');
const Message = require('../models/Message');
const { logSecurityEvent } = require('./securityLogger');

let isCleaning = false;

/**
 * Finds all expired rooms, deletes their messages, then deletes the rooms.
 * Also sweeps for orphaned messages from rooms that no longer exist.
 * Guarded against concurrent execution.
 */
async function cleanupExpiredRooms() {
  if (isCleaning) return;
  isCleaning = true;

  try {
    const now = new Date();

    // 1. Find all rooms whose expiry has passed
    const expiredRooms = await Room.find({ expiresAt: mongoose.trusted({ $lte: now }) })
      .select('roomId')
      .maxTimeMS(10_000)
      .lean();
    const expiredRoomIds = expiredRooms.map((r) => r.roomId);

    if (expiredRoomIds.length > 0) {
      const [msgResult, roomResult] = await Promise.all([
        Message.deleteMany({ roomId: mongoose.trusted({ $in: expiredRoomIds }) }),
        Room.deleteMany({ roomId: mongoose.trusted({ $in: expiredRoomIds }) }),
      ]);

      logSecurityEvent({
        level: 'info',
        category: 'cleanup',
        event: 'EXPIRED_ROOMS_PURGED',
        detail: `Removed ${roomResult.deletedCount} room(s) and ${msgResult.deletedCount} message(s).`,
      });
    }

    // 2. Sweep for orphaned messages (room deleted outside this job)
    const messageRoomIds = await Message.distinct('roomId').maxTimeMS(10_000);
    if (messageRoomIds.length === 0) return;

    const activeRooms = await Room.find({ roomId: mongoose.trusted({ $in: messageRoomIds }) })
      .select('roomId')
      .maxTimeMS(10_000)
      .lean();
    const activeRoomSet = new Set(activeRooms.map((r) => r.roomId));

    const orphanedRoomIds = messageRoomIds.filter((id) => !activeRoomSet.has(id));

    if (orphanedRoomIds.length > 0) {
      const orphanResult = await Message.deleteMany({
        roomId: mongoose.trusted({ $in: orphanedRoomIds }),
      });
      logSecurityEvent({
        level: 'info',
        category: 'cleanup',
        event: 'ORPHANED_MESSAGES_PURGED',
        detail: `Removed ${orphanResult.deletedCount} orphaned message(s).`,
      });
    }
  } catch (err) {
    logSecurityEvent({
      level: 'error',
      category: 'cleanup',
      event: 'CLEANUP_JOB_ERROR',
      detail: err.message,
    });
  } finally {
    isCleaning = false;
  }
}

/**
 * Starts the cleanup interval. Returns the interval handle for clean shutdown.
 * @param {number} intervalMs - How often to run (default: 60 000ms / 1 min)
 */
async function startCleanupJob(intervalMs = 60_000) {
  try {
    await Room.collection.dropIndex('expiresAt_1');
  } catch {
    // Index doesn't exist — fine
  }

  cleanupExpiredRooms();

  const timer = setInterval(cleanupExpiredRooms, intervalMs);
  if (typeof timer.unref === 'function') {
    timer.unref();
  }
  return timer;
}

module.exports = { startCleanupJob, cleanupExpiredRooms };
