const mongoose = require('mongoose');
const Room = require('../models/Room');
const Message = require('../models/Message');
const { purgeExpiredGhostMessages } = require('../services/messageService');
const { logSecurityEvent } = require('./securityLogger');

let isCleaning = false;
let isPurgingGhosts = false;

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

async function runGhostPurge(io) {
  if (isPurgingGhosts) return;
  isPurgingGhosts = true;
  try {
    await purgeExpiredGhostMessages(io);
  } catch (err) {
    logSecurityEvent({
      level: 'error',
      category: 'cleanup',
      event: 'GHOST_PURGE_ERROR',
      detail: err.message,
    });
  } finally {
    isPurgingGhosts = false;
  }
}

/**
 * Starts the cleanup and ghost-message purge intervals.
 * Returns a stoppable handle (also compatible with clearInterval if timer is ignored).
 * @param {number} intervalMs - How often to run room cleanup (default: 60 000ms / 1 min)
 * @param {import('socket.io').Server|null} io - Socket.IO server for live ghost burn broadcasts
 */
async function startCleanupJob(intervalMs = 60_000, io = null) {
  cleanupExpiredRooms();

  const timer = setInterval(cleanupExpiredRooms, intervalMs);
  if (typeof timer.unref === 'function') {
    timer.unref();
  }

  let ghostTimer = null;
  if (io) {
    ghostTimer = setInterval(() => runGhostPurge(io), 5_000);
    if (typeof ghostTimer.unref === 'function') {
      ghostTimer.unref();
    }
  }

  return {
    stop() {
      clearInterval(timer);
      if (ghostTimer) clearInterval(ghostTimer);
    },
  };
}

module.exports = { startCleanupJob, cleanupExpiredRooms, runGhostPurge };
