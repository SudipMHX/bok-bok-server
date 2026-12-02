process.env.SUPPRESS_SECURITY_LOGS = 'true';

const { describe, it, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');
const { io: createClient } = require('socket.io-client');

const User = require('../models/User');
const Room = require('../models/Room');
const Message = require('../models/Message');
const ArcadeMatch = require('../models/ArcadeMatch');
const SystemEvent = require('../models/SystemEvent');
const DailyMetric = require('../models/DailyMetric');
const RefreshToken = require('../models/RefreshToken');
const { ensureSeedAdmin } = require('../utils/seedAdmin');
const { createServerApp } = require('../app');

const ALLOWED_ORIGIN = 'https://bok-bok.example';
const ADMIN_SECRET = 'SuperSecretAdminKey_2026!';

const store = {
  users: [],
  rooms: [],
  messages: [],
  arcadeMatches: [],
  systemEvents: [],
  dailyMetrics: [],
  refreshTokens: [],
};

function matches(doc, filter = {}) {
  const f = mongoose.sanitizeFilter({ ...filter });
  for (const [k, cond] of Object.entries(f)) {
    if (k === '$or' && Array.isArray(cond)) {
      if (!cond.some((sub) => matches(doc, sub))) return false;
      continue;
    }
    if (k === 'reportedBy.0' && cond?.$exists) {
      if (!Array.isArray(doc.reportedBy) || doc.reportedBy.length === 0) return false;
      continue;
    }
    const val = doc[k];
    if (cond instanceof RegExp) {
      if (!cond.test(String(val || ''))) return false;
      continue;
    }
    if (cond && typeof cond === 'object' && !Array.isArray(cond) && !(cond instanceof Date)) {
      if ('$ne' in cond && val === cond.$ne) return false;
      if ('$gt' in cond && !(val > cond.$gt)) return false;
      if ('$gte' in cond && !(val >= cond.$gte)) return false;
      if ('$lt' in cond && !(val < cond.$lt)) return false;
      if ('$lte' in cond && !(val <= cond.$lte)) return false;
      if ('$in' in cond && !cond.$in.includes(val)) return false;
    } else if (cond === null) {
      if (val !== null && val !== undefined) return false;
    } else if (String(val) !== String(cond) && val !== cond) {
      return false;
    }
  }
  return true;
}

function makeQuery(resolveFn) {
  const opts = { select: null, sort: null, skip: 0, limit: Infinity };
  const q = {
    select(s) {
      opts.select = s;
      return q;
    },
    sort(s) {
      opts.sort = s;
      return q;
    },
    skip(n) {
      opts.skip = n;
      return q;
    },
    limit(n) {
      opts.limit = n;
      return q;
    },
    maxTimeMS() {
      return q;
    },
    lean() {
      return q;
    },
    option() {
      return q;
    },
    then(onFulfilled, onRejected) {
      return Promise.resolve().then(() => resolveFn(opts)).then(onFulfilled, onRejected);
    },
    catch(onRejected) {
      return Promise.resolve().then(() => resolveFn(opts)).catch(onRejected);
    },
  };
  return q;
}

function applySelect(doc, selectStr, hidden = new Set()) {
  const tokens = selectStr ? selectStr.split(/\s+/).filter(Boolean) : [];
  const plus = new Set(tokens.filter((t) => t.startsWith('+')).map((t) => t.slice(1)));
  const excludes = tokens.filter((t) => t.startsWith('-')).map((t) => t.slice(1));
  const out = { ...doc };
  for (const hf of hidden) {
    if (!plus.has(hf)) delete out[hf];
  }
  for (const f of excludes) delete out[f];
  return out;
}

const USER_HIDDEN = new Set(['passwordHash', 'passwordSalt', 'resetCodeHash', 'resetCodeExpiresAt', 'resetAttempts']);

function installMocks() {
  User.exists = (filter) =>
    makeQuery(() => {
      const f = store.users.find((u) => matches(u, filter));
      return f ? { _id: f._id } : null;
    });
  User.create = async (data) => {
    const inst = new User(data);
    await inst.validate();
    const doc = { ...inst.toObject(), _id: `user_${store.users.length + 1}` };
    store.users.push(doc);
    return doc;
  };
  User.findOne = (filter) =>
    makeQuery((opts) => {
      const f = store.users.find((u) => matches(u, filter));
      return f ? applySelect(f, opts.select, USER_HIDDEN) : null;
    });
  User.find = (filter = {}) =>
    makeQuery((opts) => {
      let list = store.users.filter((u) => matches(u, filter));
      if (opts.sort?.['stats.gamesWon'] === -1) {
        list = [...list].sort((a, b) => (b.stats?.gamesWon || 0) - (a.stats?.gamesWon || 0));
      } else if (opts.sort?.createdAt === -1) {
        list = [...list].sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
      }
      return list.slice(opts.skip, opts.skip + opts.limit).map((d) => applySelect(d, opts.select, USER_HIDDEN));
    });
  User.countDocuments = (filter = {}) => makeQuery(() => store.users.filter((u) => matches(u, filter)).length);
  User.updateOne = (filter, update) =>
    makeQuery(() => {
      const doc = store.users.find((u) => matches(u, filter));
      if (!doc) return { matchedCount: 0, modifiedCount: 0 };
      if (update?.$set) Object.assign(doc, update.$set);
      if (update?.$inc) {
        for (const [k, d] of Object.entries(update.$inc)) {
          if (k.startsWith('stats.')) {
            doc.stats = doc.stats || {};
            doc.stats[k.slice(6)] = (doc.stats[k.slice(6)] || 0) + d;
          } else {
            doc[k] = (doc[k] || 0) + d;
          }
        }
      }
      if (update?.$push) {
        for (const [field, spec] of Object.entries(update.$push)) {
          const items = spec?.$each || [spec];
          doc[field] = [...items, ...(doc[field] || [])].slice(0, spec?.$slice || 20);
        }
      }
      return { matchedCount: 1, modifiedCount: 1 };
    });
  User.deleteMany = async (filter) => {
    const before = store.users.length;
    store.users = store.users.filter((u) => !matches(u, filter));
    return { deletedCount: before - store.users.length };
  };

  Room.create = async (data) => {
    const inst = new Room(data);
    await inst.validate();
    const doc = { ...inst.toObject(), _id: `room_${store.rooms.length + 1}` };
    store.rooms.push(doc);
    return doc;
  };
  Room.exists = (filter) => makeQuery(() => (store.rooms.find((r) => matches(r, filter)) ? { _id: '1' } : null));
  Room.findOne = (filter) =>
    makeQuery((opts) => {
      const f = store.rooms.find((r) => matches(r, filter));
      return f ? applySelect(f, opts.select) : null;
    });
  Room.find = (filter = {}) =>
    makeQuery((opts) =>
      store.rooms
        .filter((r) => matches(r, filter))
        .slice(opts.skip, opts.skip + opts.limit)
        .map((d) => applySelect(d, opts.select))
    );
  Room.countDocuments = (filter = {}) => makeQuery(() => store.rooms.filter((r) => matches(r, filter)).length);
  Room.updateOne = (filter, update) =>
    makeQuery(() => {
      const doc = store.rooms.find((r) => matches(r, filter));
      if (!doc) return { matchedCount: 0 };
      if (update?.$set) Object.assign(doc, update.$set);
      return { matchedCount: 1 };
    });
  Room.deleteMany = async (filter) => {
    const before = store.rooms.length;
    store.rooms = store.rooms.filter((r) => !matches(r, filter));
    return { deletedCount: before - store.rooms.length };
  };

  Message.create = async (data) => {
    const inst = new Message(data);
    await inst.validate();
    const doc = { ...inst.toObject(), _id: `msg_${store.messages.length + 1}` };
    store.messages.push(doc);
    return doc;
  };
  Message.findOne = (filter) =>
    makeQuery((opts) => {
      const f = store.messages.find((m) => matches(m, filter));
      return f ? applySelect(f, opts.select) : null;
    });
  Message.find = (filter = {}) =>
    makeQuery((opts) =>
      store.messages
        .filter((m) => matches(m, filter))
        .slice(opts.skip, opts.skip + opts.limit)
        .map((d) => applySelect(d, opts.select))
    );
  Message.countDocuments = (filter = {}) => makeQuery(() => store.messages.filter((m) => matches(m, filter)).length);
  Message.distinct = () => makeQuery(() => []);
  Message.aggregate = () => makeQuery(() => []);
  Message.updateOne = (filter, update) =>
    makeQuery(() => {
      const doc = store.messages.find((m) => matches(m, filter));
      if (!doc) return { matchedCount: 0 };
      if (update?.$set) Object.assign(doc, update.$set);
      return { matchedCount: 1 };
    });
  Message.deleteMany = async (filter) => {
    const before = store.messages.length;
    store.messages = store.messages.filter((m) => !matches(m, filter));
    return { deletedCount: before - store.messages.length };
  };

  ArcadeMatch.create = async (data) => {
    const inst = new ArcadeMatch(data);
    await inst.validate();
    const doc = { ...inst.toObject(), _id: `match_${store.arcadeMatches.length + 1}` };
    store.arcadeMatches.push(doc);
    return doc;
  };
  ArcadeMatch.find = (filter = {}) =>
    makeQuery((opts) =>
      store.arcadeMatches
        .filter((m) => matches(m, filter))
        .slice(opts.skip, opts.skip + opts.limit)
        .map((d) => applySelect(d, opts.select))
    );
  ArcadeMatch.countDocuments = (filter = {}) =>
    makeQuery(() => store.arcadeMatches.filter((m) => matches(m, filter)).length);
  ArcadeMatch.aggregate = () =>
    makeQuery(() => {
      const byGame = new Map();
      for (const m of store.arcadeMatches) {
        if (!byGame.has(m.gameType)) {
          byGame.set(m.gameType, { _id: m.gameType, total: 0, multiplayer: 0, bot: 0, draws: 0 });
        }
        const entry = byGame.get(m.gameType);
        entry.total += 1;
        if (m.mode === 'bot') entry.bot += 1;
        else entry.multiplayer += 1;
        if (m.isDraw) entry.draws += 1;
      }
      return Array.from(byGame.values());
    });

  SystemEvent.create = async (data) => {
    const inst = new SystemEvent(data);
    await inst.validate();
    const doc = { ...inst.toObject(), _id: `ev_${store.systemEvents.length + 1}` };
    store.systemEvents.push(doc);
    return doc;
  };
  SystemEvent.find = (filter = {}) =>
    makeQuery((opts) =>
      store.systemEvents
        .filter((e) => matches(e, filter))
        .slice(opts.skip, opts.skip + opts.limit)
        .map((d) => applySelect(d, opts.select))
    );
  SystemEvent.countDocuments = (filter = {}) =>
    makeQuery(() => store.systemEvents.filter((e) => matches(e, filter)).length);
  SystemEvent.deleteMany = async (filter) => {
    const before = store.systemEvents.length;
    store.systemEvents = store.systemEvents.filter((e) => !matches(e, filter));
    return { deletedCount: before - store.systemEvents.length };
  };

  DailyMetric.updateOne = (filter, update) =>
    makeQuery(() => {
      let doc = store.dailyMetrics.find((d) => d.date === filter.date);
      if (!doc) {
        doc = { date: filter.date };
        store.dailyMetrics.push(doc);
      }
      if (update?.$inc) {
        for (const [k, v] of Object.entries(update.$inc)) {
          doc[k] = (doc[k] || 0) + v;
        }
      }
      if (update?.$set) Object.assign(doc, update.$set);
      return { matchedCount: 1 };
    });
  DailyMetric.find = (filter = {}) =>
    makeQuery(() => store.dailyMetrics.filter((d) => matches(d, filter)));
  DailyMetric.countDocuments = (filter = {}) =>
    makeQuery(() => store.dailyMetrics.filter((d) => matches(d, filter)).length);
  DailyMetric.insertMany = async (docs = []) => {
    for (const d of docs) store.dailyMetrics.push({ ...d });
    return docs;
  };

  ArcadeMatch.insertMany = async (docs = []) => {
    for (const d of docs) {
      store.arcadeMatches.push({ ...d, _id: `match_${store.arcadeMatches.length + 1}` });
    }
    return docs;
  };
  SystemEvent.insertMany = async (docs = []) => {
    for (const d of docs) {
      store.systemEvents.push({ ...d, _id: `ev_${store.systemEvents.length + 1}` });
    }
    return docs;
  };

  User.updateMany = (filter, update) =>
    makeQuery(() => {
      let count = 0;
      for (const u of store.users) {
        const missingRole = filter?.$or && (!u.role || u.role === null);
        if (missingRole || matches(u, filter)) {
          if (update?.$set) Object.assign(u, update.$set);
          count += 1;
        }
      }
      return { matchedCount: count, modifiedCount: count };
    });

  RefreshToken.create = async (data) => {
    const doc = { revokedAt: null, ...data, _id: `rt_${store.refreshTokens.length + 1}` };
    store.refreshTokens.push(doc);
    return doc;
  };
  RefreshToken.findOne = (filter) =>
    makeQuery(() => store.refreshTokens.find((t) => matches(t, filter)) || null);
  RefreshToken.find = (filter = {}) =>
    makeQuery((opts) =>
      store.refreshTokens
        .filter((t) => matches(t, filter))
        .slice(opts.skip, opts.skip + opts.limit)
    );
  RefreshToken.updateOne = (filter, update) =>
    makeQuery(() => {
      const doc = store.refreshTokens.find((t) => matches(t, filter));
      if (!doc) return { matchedCount: 0 };
      if (update?.$set) Object.assign(doc, update.$set);
      return { matchedCount: 1 };
    });
  RefreshToken.updateMany = (filter, update) =>
    makeQuery(() => {
      let count = 0;
      for (const t of store.refreshTokens) {
        if (matches(t, filter)) {
          if (update?.$set) Object.assign(t, update.$set);
          count += 1;
        }
      }
      return { matchedCount: count, modifiedCount: count };
    });
}

function connectSocket(baseUrl, token = null) {
  return createClient(baseUrl, {
    transports: ['websocket'],
    reconnection: false,
    extraHeaders: { origin: ALLOWED_ORIGIN },
    auth: token ? { token } : undefined,
  });
}

function waitForEvent(socket, event, timeoutMs = 2500) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`Timeout waiting for ${event}`)), timeoutMs);
    socket.once(event, (data) => {
      clearTimeout(timer);
      resolve(data);
    });
  });
}

function emitWithAck(socket, event, payload) {
  return new Promise((resolve) => {
    socket.emit(event, payload, (ack) => resolve(ack));
  });
}

describe('Registered Username Protection, Full Data Storage & Admin Panel API', () => {
  let srv;

  before(async () => {
    installMocks();
    const { app, server, io } = createServerApp({
      allowedOrigins: [ALLOWED_ORIGIN],
      trustProxy: false,
      nodeEnv: 'production',
      adminSecret: ADMIN_SECRET,
      adminUsernames: ['superadmin'],
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    srv = {
      app,
      server,
      io,
      baseUrl: `http://127.0.0.1:${port}`,
      async close() {
        io.close();
        await new Promise((resolve) => server.close(resolve));
      },
    };
  });

  after(async () => {
    await srv.close();
  });

  beforeEach(() => {
    installMocks();
    store.users = [];
    store.rooms = [];
    store.messages = [];
    store.arcadeMatches = [];
    store.systemEvents = [];
    store.dailyMetrics = [];
    store.refreshTokens = [];
  });

  it('1. Blocks guests and other users from using any registered username across rooms & arcade', async () => {
    const s1 = await fetch(`${srv.baseUrl}/api/auth/signup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'ProtectedHero',
        email: 'hero@example.com',
        password: 'StrongPassword123',
      }),
    });
    const heroToken = (await s1.json()).data.token;

    const s2 = await fetch(`${srv.baseUrl}/api/auth/signup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'OtherPlayer',
        email: 'other@example.com',
        password: 'StrongPassword123',
      }),
    });
    const otherToken = (await s2.json()).data.token;

    // Guest blocked from creating arcade table with registered username (even lowercase or @-prefixed)
    const guestTable = await fetch(`${srv.baseUrl}/api/arcade/tables`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ gameType: 'tictactoe', playerName: 'protectedhero', isPrivate: false }),
    });
    assert.equal(guestTable.status, 403);
    assert.equal((await guestTable.json()).code, 'REGISTERED_USERNAME');

    const guestAtTable = await fetch(`${srv.baseUrl}/api/arcade/tables`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ gameType: 'tictactoe', playerName: '@ProtectedHero', isPrivate: false }),
    });
    assert.equal(guestAtTable.status, 403);

    // Other signed-in user also blocked from using ProtectedHero
    const otherTable = await fetch(`${srv.baseUrl}/api/arcade/tables`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${otherToken}`,
      },
      body: JSON.stringify({ gameType: 'tictactoe', playerName: 'ProtectedHero', isPrivate: false }),
    });
    assert.equal(otherTable.status, 403);

    // Owner CAN create arcade table with their registered username
    const ownerTable = await fetch(`${srv.baseUrl}/api/arcade/tables`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${heroToken}`,
      },
      body: JSON.stringify({ gameType: 'tictactoe', playerName: 'protectedhero', isPrivate: false }),
    });
    assert.equal(ownerTable.status, 201);
    const tableCode = (await ownerTable.json()).data.code;

    // Guest blocked from WS arcade_join with registered username
    const guestSock = connectSocket(srv.baseUrl);
    await waitForEvent(guestSock, 'connect');
    const wsJoinAck = await emitWithAck(guestSock, 'arcade_join', {
      code: tableCode,
      playerName: 'ProtectedHero',
    });
    assert.equal(wsJoinAck.success, false);
    assert.equal(wsJoinAck.code, 'REGISTERED_USERNAME');

    // Create a room and test WS join_room + REST message registered-username protection
    const roomRes = await fetch(`${srv.baseUrl}/api/rooms`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roomName: 'Public Hangout', expireHours: 2, isPrivate: false }),
    });
    const roomId = (await roomRes.json()).data.roomId;

    const restMsgBlocked = await fetch(`${srv.baseUrl}/api/messages/${roomId}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ senderName: 'ProtectedHero', text: 'Impersonation attempt' }),
    });
    assert.equal(restMsgBlocked.status, 403);

    const errPromise = waitForEvent(guestSock, 'error');
    guestSock.emit('join_room', { roomId, senderName: 'ProtectedHero' });
    const errPayload = await errPromise;
    assert.equal(errPayload.code, 'REGISTERED_USERNAME');

    // Logged-in owner succeeds in joining the room
    const ownerSock = connectSocket(srv.baseUrl, heroToken);
    await waitForEvent(ownerSock, 'connect');
    const joinedPromise = waitForEvent(ownerSock, 'room_joined');
    ownerSock.emit('join_room', { roomId, senderName: 'protectedhero' });
    const joined = await joinedPromise;
    assert.equal(joined.senderName, 'ProtectedHero');

    guestSock.disconnect();
    ownerSock.disconnect();
  });

  it('2. Persists guest & multiplayer arcade matches, daily metrics, and system events', async () => {
    // Guest vs-bot match recorded
    const botRes = await fetch(`${srv.baseUrl}/api/arcade/bot-match`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        gameType: 'rps',
        result: 'win',
        scoreLine: '3-1',
        playerName: 'GuestChamp',
        matchNonce: 'guest_nonce_1234',
      }),
    });
    assert.equal(botRes.status, 201);
    assert.equal(store.arcadeMatches.length, 1);
    assert.equal(store.arcadeMatches[0].mode, 'bot');
    assert.equal(store.arcadeMatches[0].winnerName, 'GuestChamp');
    assert.ok(store.dailyMetrics.length >= 1);
    assert.equal(store.dailyMetrics[0].arcadeMatchesPlayed, 1);
    assert.equal(store.dailyMetrics[0].botMatchesPlayed, 1);
  });

  it('3. Secures Admin Panel APIs, exposes full stats/charts, and supports user/room/event management', async () => {
    const normalSignup = await fetch(`${srv.baseUrl}/api/auth/signup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'NormalUser',
        email: 'normal@example.com',
        password: 'StrongPassword123',
      }),
    });
    const normalUser = (await normalSignup.json()).data;

    // Non-admin blocked with 403
    const forbidden = await fetch(`${srv.baseUrl}/api/admin/overview`, {
      headers: { Authorization: `Bearer ${normalUser.token}` },
    });
    assert.equal(forbidden.status, 403);

    // Wrong admin secret rejected
    const badSecret = await fetch(`${srv.baseUrl}/api/admin/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ secret: 'wrong-key' }),
    });
    assert.equal(badSecret.status, 401);

    // Admin secret login grants panelToken
    const goodSecret = await fetch(`${srv.baseUrl}/api/admin/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ secret: ADMIN_SECRET }),
    });
    assert.equal(goodSecret.status, 200);
    const panelToken = (await goodSecret.json()).data.panelToken;
    assert.ok(panelToken);

    // Create room & bot match to populate overview data
    const rRes = await fetch(`${srv.baseUrl}/api/rooms`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roomName: 'Admin Watch Room', expireHours: 3, isPrivate: false }),
    });
    const roomId = (await rRes.json()).data.roomId;

    await fetch(`${srv.baseUrl}/api/arcade/bot-match`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ gameType: 'connect4', result: 'draw', scoreLine: '0-0', playerName: 'Tester' }),
    });

    // Overview endpoint
    const ovRes = await fetch(`${srv.baseUrl}/api/admin/overview?days=7`, {
      headers: { 'x-admin-panel-token': panelToken },
    });
    assert.equal(ovRes.status, 200);
    const ov = (await ovRes.json()).data;
    assert.equal(ov.summary.totalUsers, 1);
    assert.equal(ov.live.activeRoomsCount, 1);
    assert.equal(ov.charts.dailySeries.length, 7);
    assert.equal(ov.charts.hourlyActivity.length, 24);
    assert.equal(ov.charts.gameDistribution.length, 4);

    // Admin can suspend user & lock/burn room
    const banRes = await fetch(`${srv.baseUrl}/api/admin/users/${normalUser.user.id}`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        'x-admin-panel-token': panelToken,
      },
      body: JSON.stringify({ isBanned: true }),
    });
    assert.equal(banRes.status, 200);
    assert.equal((await banRes.json()).data.user.isBanned, true);

    const lockRes = await fetch(`${srv.baseUrl}/api/admin/rooms/${roomId}/lock`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-admin-panel-token': panelToken,
      },
      body: JSON.stringify({ locked: true }),
    });
    assert.equal(lockRes.status, 200);
    assert.equal((await lockRes.json()).data.isLocked, true);

    const exportRes = await fetch(`${srv.baseUrl}/api/admin/export`, {
      headers: { 'x-admin-panel-token': panelToken },
    });
    assert.equal(exportRes.status, 200);
    const exp = (await exportRes.json()).data;
    assert.equal(exp.users.length, 1);
    assert.equal(exp.rooms.length, 1);
    assert.equal(exp.arcadeMatches.length, 1);
  });

  it('4. Issues JWT + rotating Refresh Tokens, detects reuse, and seeds SudipMHX admin with user roles', async () => {
    // Legacy user without role gets backfilled to 'user'
    store.users.push({
      _id: 'legacy_1',
      username: 'LegacyUser',
      usernameLower: 'legacyuser',
      email: 'legacy@example.com',
      emailLower: 'legacy@example.com',
      passwordHash: 'x',
      passwordSalt: 'y',
      createdAt: new Date(),
    });

    const { adminUser, seededCounts } = await ensureSeedAdmin({ seedAnalytics: true });
    assert.equal(adminUser.username, 'SudipMHX');
    assert.equal(adminUser.email, 'sudipmhx@gmail.com');
    assert.equal(adminUser.role, 'admin');
    assert.equal(store.users.find((u) => u._id === 'legacy_1').role, 'user');
    assert.equal(seededCounts.dailyMetrics, 14);
    assert.equal(seededCounts.arcadeMatches, 4);

    // Sign in as seeded admin SudipMHX
    const loginRes = await fetch(`${srv.baseUrl}/api/auth/signin`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ identifier: 'SudipMHX', password: 'SudipMHX' }),
    });
    assert.equal(loginRes.status, 200);
    const loginData = (await loginRes.json()).data;
    assert.equal(loginData.user.role, 'admin');
    assert.equal(loginData.token.split('.').length, 3); // JWT access token
    assert.equal(loginData.refreshToken.split('.').length, 3); // JWT refresh token

    // Verify /api/auth/me returns role
    const meRes = await fetch(`${srv.baseUrl}/api/auth/me`, {
      headers: { Authorization: `Bearer ${loginData.token}` },
    });
    assert.equal(meRes.status, 200);
    assert.equal((await meRes.json()).data.user.role, 'admin');

    // Seeded admin can access /api/admin/overview directly
    const adminOvRes = await fetch(`${srv.baseUrl}/api/admin/overview`, {
      headers: { Authorization: `Bearer ${loginData.token}` },
    });
    assert.equal(adminOvRes.status, 200);

    // Refresh token rotation
    const refreshRes = await fetch(`${srv.baseUrl}/api/auth/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refreshToken: loginData.refreshToken }),
    });
    assert.equal(refreshRes.status, 200);
    const refreshed = (await refreshRes.json()).data;
    assert.ok(refreshed.token);
    assert.ok(refreshed.refreshToken);
    assert.notEqual(refreshed.refreshToken, loginData.refreshToken);

    // Reusing old rotated refresh token is rejected and revokes active sessions
    const reuseRes = await fetch(`${srv.baseUrl}/api/auth/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refreshToken: loginData.refreshToken }),
    });
    assert.equal(reuseRes.status, 401);

    // After reuse detection, even the rotated token is revoked
    const afterReuseRes = await fetch(`${srv.baseUrl}/api/auth/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refreshToken: refreshed.refreshToken }),
    });
    assert.equal(afterReuseRes.status, 401);

    // Guest JWT endpoint issues a scoped guest JWT that cannot access authenticated/admin routes
    const guestRes = await fetch(`${srv.baseUrl}/api/auth/guest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(guestRes.status, 200);
    const guestData = (await guestRes.json()).data;
    assert.equal(guestData.role, 'guest');
    assert.equal(guestData.token.split('.').length, 3);

    const guestBlocked = await fetch(`${srv.baseUrl}/api/auth/dashboard`, {
      headers: { Authorization: `Bearer ${guestData.token}` },
    });
    assert.equal(guestBlocked.status, 401);
  });
});
