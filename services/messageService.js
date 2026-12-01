const mongoose = require('mongoose');
const leoProfanity = require('leo-profanity');
const Room = require('../models/Room');
const Message = require('../models/Message');

function cleanProfanity(text) {
  try {
    return leoProfanity.clean(text);
  } catch {
    return text;
  }
}

/**
 * Verifies the room exists and has not expired, cleans profanity, and saves the message.
 */
async function createRoomMessage({ roomId, senderName, text }) {
  const roomExists = await Room.exists({
    roomId,
    expiresAt: mongoose.trusted({ $gt: new Date() }),
  }).maxTimeMS(5000);

  if (!roomExists) {
    return {
      ok: false,
      status: 404,
      message: 'Room not found or has expired.',
    };
  }

  const cleanedText = cleanProfanity(text);
  const savedMessage = await Message.create({
    roomId,
    senderName,
    text: cleanedText,
  });

  return {
    ok: true,
    data: {
      roomId: savedMessage.roomId,
      senderName: savedMessage.senderName,
      text: savedMessage.text,
      createdAt: savedMessage.createdAt,
    },
  };
}

module.exports = {
  cleanProfanity,
  createRoomMessage,
};
