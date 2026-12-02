const mongoose = require('mongoose');
const User = require('../models/User');

function isUserModelReady() {
  return mongoose.connection.readyState === 1 || User.findOne !== mongoose.Model.findOne;
}

function isUserUpdateReady() {
  return mongoose.connection.readyState === 1 || User.updateOne !== mongoose.Model.updateOne;
}

/**
 * Ensures a registered username cannot be used by guests or other accounts.
 * Returns { allowed, canonicalName, ownerUser, code?, message? }.
 */
async function checkUsernameOwnership(candidateName, authUserId = null) {
  const clean = typeof candidateName === 'string' ? candidateName.trim() : '';
  if (!clean) {
    return { allowed: false, code: 'INVALID_NAME', message: 'Nickname is required.' };
  }

  if (!isUserModelReady()) {
    return { allowed: true, canonicalName: clean, ownerUser: null };
  }

  const lower = clean.toLowerCase();
  const strippedLower = lower.startsWith('@') ? lower.slice(1).trim() : null;

  let owner = await User.findOne({ usernameLower: lower })
    .select('_id username usernameLower isBanned role')
    .maxTimeMS(3000)
    .lean();

  if (!owner && strippedLower && strippedLower.length >= 3) {
    owner = await User.findOne({ usernameLower: strippedLower })
      .select('_id username usernameLower isBanned role')
      .maxTimeMS(3000)
      .lean();
  }

  if (!owner) {
    return { allowed: true, canonicalName: clean, ownerUser: null };
  }

  if (!authUserId || String(owner._id) !== String(authUserId)) {
    return {
      allowed: false,
      code: 'REGISTERED_USERNAME',
      message: `The username "${owner.username}" is registered to an account. Sign in to use it, or choose a different nickname.`,
    };
  }

  if (owner.isBanned) {
    return {
      allowed: false,
      code: 'ACCOUNT_SUSPENDED',
      message: 'This account has been suspended.',
    };
  }

  return {
    allowed: true,
    canonicalName: owner.username,
    ownerUser: owner,
  };
}

/**
 * Resolves the canonical registered username for an authenticated user ID.
 */
async function getAuthenticatedUserRecord(authUserId) {
  if (!authUserId || !isUserModelReady()) return null;
  try {
    return await User.findOne({ _id: authUserId })
      .select('_id username usernameLower role isBanned')
      .maxTimeMS(3000)
      .lean();
  } catch {
    return null;
  }
}

function touchUserActive(userId) {
  if (!userId || !isUserUpdateReady()) return;
  Promise.resolve(
    User.updateOne({ _id: userId }, { $set: { lastActiveAt: new Date() } }).maxTimeMS(3000)
  ).catch(() => {});
}

module.exports = {
  checkUsernameOwnership,
  getAuthenticatedUserRecord,
  touchUserActive,
};
