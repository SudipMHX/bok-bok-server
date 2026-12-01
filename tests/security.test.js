process.env.SUPPRESS_SECURITY_LOGS = 'true';

const { describe, it, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');
const { io: createClient } = require('socket.io-client');

const Room = require('../models/Room');
const Message = require('../models/Message');
const { createServerApp } = require('../app');
const { cleanupExpiredRooms } = require('../utils/cleanup');
const { validateEnv } = require('../utils/env');

// ─── Isolated In-Memory Mongoose Store (never touches real/prod MongoDB) ────
const store = {
  rooms: [],
  messages: [],
};

function matchesFilter(doc, filter = {}) {
  const sanitized = mongoose.sanitizeFilter({ ...filter });
  for (const [key, cond] of Object.entries(sanitized)) {
    const val = doc[key];
    if (cond && typeof cond === 'object' && !Array.isArray(cond) && !(cond instanceof Date)) {
      if ('$eq' in cond) {
        if (val !== cond.$eq) return false;
      } else {
        if ('$gt' in cond && !(val > cond.$gt)) return false;
        if ('$lte' in cond && !(val <= cond.$lte)) return false;
        if ('$in' in cond && !cond.$in.includes(val)) return false;
      }
    } else if (val !== cond) {
      return false;
    }
  }
  return true;
}

function makeQuery(resolveFn) {
  const opts = { sort: null, skip: 0, limit: Infinity, select: null };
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
  };
  return q;
}

function applySelect(doc, selectStr) {
  if (!selectStr) return { ...doc };
  const tokens = selectStr.split(/\s+/).filter(Boolean);
  const excludes = tokens.filter((t) => t.startsWith('-')).map((t) => t.slice(1));
  const includes = tokens.filter((t) => !t.startsWith('-'));
  let out;
  if (includes.length > 0) {
    out = {};
    for (const f of includes) out[f] = doc[f];
    if (!excludes.includes('_id') && doc._id !== undefined) out._id = doc._id;
  } else {
    out = { ...doc };
    for (const f of excludes) delete out[f];
  }
  return out;
}

// Install model stubs once for isolated security testing
Room.create = async (data) => {
  const instance = new Room(data);
  await instance.validate();
  const doc = { ...instance.toObject(), _id: `room_${store.rooms.length + 1}` };
  store.rooms.push(doc);
  return doc;
};

Room.exists = (filter) =>
  makeQuery(() => {
    const found = store.rooms.find((r) => matchesFilter(r, filter));
    return found ? { _id: found._id } : null;
  });

Room.findOne = (filter) =>
  makeQuery((opts) => {
    const found = store.rooms.find((r) => matchesFilter(r, filter));
    return found ? applySelect(found, opts.select) : null;
  });

Room.find = (filter) =>
  makeQuery((opts) => {
    let list = store.rooms.filter((r) => matchesFilter(r, filter));
    if (opts.sort?.createdAt === -1) {
      list = [...list].sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
    }
    if (Number.isFinite(opts.limit)) {
      list = list.slice(0, opts.limit);
    }
    return list.map((d) => applySelect(d, opts.select));
  });

Room.deleteMany = async (filter) => {
  const beforeLen = store.rooms.length;
  store.rooms = store.rooms.filter((r) => !matchesFilter(r, filter));
  return { deletedCount: beforeLen - store.rooms.length };
};

Message.create = async (data) => {
  const instance = new Message(data);
  await instance.validate();
  const doc = { ...instance.toObject(), _id: `msg_${store.messages.length + 1}` };
  store.messages.push(doc);
  return doc;
};

Message.find = (filter) =>
  makeQuery((opts) => {
    let list = store.messages.filter((m) => matchesFilter(m, filter));
    if (opts.sort?.createdAt === -1) {
      list = [...list].sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
    }
    list = list.slice(opts.skip, opts.skip + opts.limit);
    return list.map((d) => applySelect(d, opts.select));
  });

Message.countDocuments = (filter) =>
  makeQuery(() => store.messages.filter((m) => matchesFilter(m, filter)).length);

Message.distinct = (field, filter = {}) =>
  makeQuery(() => {
    const set = new Set();
    for (const m of store.messages) {
      if (matchesFilter(m, filter)) set.add(m[field]);
    }
    return Array.from(set);
  });

Message.aggregate = (pipeline) =>
  makeQuery(() => {
    const matchStage = pipeline.find((s) => s.$match)?.$match || {};
    const matched = store.messages.filter((m) => matchesFilter(m, matchStage));
    const groups = new Map();
    for (const m of matched) {
      if (!groups.has(m.roomId)) groups.set(m.roomId, new Set());
      groups.get(m.roomId).add(m.senderName);
    }
    return Array.from(groups.entries()).map(([roomId, senders]) => ({
      _id: roomId,
      totalJoined: senders.size,
    }));
  });

Message.deleteMany = async (filter) => {
  const beforeLen = store.messages.length;
  store.messages = store.messages.filter((m) => !matchesFilter(m, filter));
  return { deletedCount: beforeLen - store.messages.length };
};

mongoose.set('sanitizeFilter', true);

// ─── Test Harness Helpers ───────────────────────────────────────────────────
const ALLOWED_ORIGIN = 'https://bok-bok.example';

async function startTestServer(overrides = {}) {
  const { app, server, io } = createServerApp({
    allowedOrigins: [ALLOWED_ORIGIN],
    trustProxy: false,
    nodeEnv: 'production',
    ...overrides,
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  return {
    app,
    server,
    io,
    baseUrl,
    async close() {
      io.close();
      await new Promise((resolve) => server.close(resolve));
    },
  };
}

function connectSocket(baseUrl, origin = ALLOWED_ORIGIN) {
  return createClient(baseUrl, {
    transports: ['websocket'],
    reconnection: false,
    extraHeaders: origin ? { origin } : {},
  });
}

function waitForEvent(socket, event, timeoutMs = 2000) {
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

// ─── Security & Penetration Test Matrix (25+ Scenarios) ─────────────────────
describe('BokBok Comprehensive Security & Penetration Test Suite', () => {
  let srv;

  before(async () => {
    srv = await startTestServer();
  });

  after(async () => {
    await srv.close();
  });

  beforeEach(() => {
    store.rooms = [];
    store.messages = [];
  });

  it('1. Rejects invalid room IDs across REST endpoints (400)', async () => {
    for (const badId of ['ab', 'bad!id', 'a'.repeat(33), '..%2Fetc', '$ne']) {
      const r1 = await fetch(`${srv.baseUrl}/api/rooms/${badId}`);
      assert.equal(r1.status, 400);
      const r2 = await fetch(`${srv.baseUrl}/api/messages/${badId}`);
      assert.equal(r2.status, 400);
      const r3 = await fetch(`${srv.baseUrl}/api/messages/${badId}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ senderName: 'Alice', text: 'hi' }),
      });
      assert.equal(r3.status, 400);
    }
  });

  it('2. Protects private rooms: high-entropy ID, unlisted in /public, uniform 404 on unknown', async () => {
    const createRes = await fetch(`${srv.baseUrl}/api/rooms`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roomName: 'Secret Ops', expireHours: 2, isPrivate: true }),
    });
    assert.equal(createRes.status, 201);
    const created = await createRes.json();
    assert.equal(created.data.roomId.length, 22); // 128-bit base64url

    const pubRes = await fetch(`${srv.baseUrl}/api/rooms/public`);
    assert.equal(pubRes.status, 200);
    const pubJson = await pubRes.json();
    assert.equal(pubJson.data.length, 0);

    const missingRes = await fetch(`${srv.baseUrl}/api/rooms/nonexistent_room_id_1`);
    assert.equal(missingRes.status, 404);
    const missingJson = await missingRes.json();
    assert.equal(missingJson.message, 'Room not found or has expired.');
  });

  it('3. Blocks Socket.IO send_message when socket has not joined the room', async () => {
    const room = await Room.create({
      roomName: 'Active Room',
      roomId: 'validRoom123',
      isPrivate: false,
      expiresAt: new Date(Date.now() + 3600_000),
    });

    const socket = connectSocket(srv.baseUrl);
    await waitForEvent(socket, 'connect');

    const ack = await emitWithAck(socket, 'send_message', {
      roomId: room.roomId,
      senderName: 'Attacker',
      text: 'Injected without joining',
    });

    assert.equal(ack.success, false);
    assert.match(ack.message, /join the room/i);
    assert.equal(store.messages.length, 0);
    socket.disconnect();
  });

  it('4. Rejects REST and Socket.IO messages after room expiration', async () => {
    await Room.create({
      roomName: 'Expired Room',
      roomId: 'expiredRoom123',
      isPrivate: false,
      expiresAt: new Date(Date.now() - 10_000),
    });

    // REST POST rejected
    const postRes = await fetch(`${srv.baseUrl}/api/messages/expiredRoom123`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ senderName: 'Alice', text: 'Too late' }),
    });
    assert.equal(postRes.status, 404);

    // Socket join_room rejected
    const socket = connectSocket(srv.baseUrl);
    await waitForEvent(socket, 'connect');
    const errPromise = waitForEvent(socket, 'error');
    socket.emit('join_room', { roomId: 'expiredRoom123', senderName: 'Alice' });
    const errEvt = await errPromise;
    assert.match(errEvt.message, /expired/i);

    // Join active room, then expire it before send_message
    const active = await Room.create({
      roomName: 'Soon Expired',
      roomId: 'soonExpired123',
      isPrivate: false,
      expiresAt: new Date(Date.now() + 60_000),
    });
    const sysPromise = waitForEvent(socket, 'system_message');
    socket.emit('join_room', { roomId: active.roomId, senderName: 'Alice' });
    await sysPromise;

    store.rooms.find((r) => r.roomId === active.roomId).expiresAt = new Date(Date.now() - 1000);
    const ack = await emitWithAck(socket, 'send_message', {
      roomId: active.roomId,
      senderName: 'Alice',
      text: 'After expiry',
    });
    assert.equal(ack.success, false);
    assert.match(ack.message, /expired/i);
    socket.disconnect();
  });

  it('5. Rejects oversized messages (>500 chars) on both REST and Socket.IO', async () => {
    await Room.create({
      roomName: 'Length Room',
      roomId: 'lenRoom12345',
      isPrivate: false,
      expiresAt: new Date(Date.now() + 3600_000),
    });

    const longText = 'a'.repeat(501);
    const res = await fetch(`${srv.baseUrl}/api/messages/lenRoom12345`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ senderName: 'Alice', text: longText }),
    });
    assert.equal(res.status, 400);

    const socket = connectSocket(srv.baseUrl);
    await waitForEvent(socket, 'connect');
    const sys = waitForEvent(socket, 'system_message');
    socket.emit('join_room', { roomId: 'lenRoom12345', senderName: 'Alice' });
    await sys;

    const ack = await emitWithAck(socket, 'send_message', {
      roomId: 'lenRoom12345',
      senderName: 'Alice',
      text: longText,
    });
    assert.equal(ack.success, false);
    assert.match(ack.message, /500 characters/i);
    socket.disconnect();
  });

  it('6. Rejects empty, whitespace-only, and malformed messages', async () => {
    await Room.create({
      roomName: 'Malformed Room',
      roomId: 'malRoom12345',
      isPrivate: false,
      expiresAt: new Date(Date.now() + 3600_000),
    });

    for (const bad of [{ senderName: 'Alice', text: '   ' }, { senderName: '', text: 'hi' }, { senderName: 'Alice', text: 12345 }]) {
      const res = await fetch(`${srv.baseUrl}/api/messages/malRoom12345`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(bad),
      });
      assert.equal(res.status, 400);
    }
  });

  it('7. Blocks Socket.IO message spam (>3 msgs/sec) and REST message flooding (429)', async () => {
    const isolated = await startTestServer();
    try {
      await Room.create({
        roomName: 'Spam Room',
        roomId: 'spamRoom1234',
        isPrivate: false,
        expiresAt: new Date(Date.now() + 3600_000),
      });

      const socket = connectSocket(isolated.baseUrl);
      await waitForEvent(socket, 'connect');
      const sys = waitForEvent(socket, 'system_message');
      socket.emit('join_room', { roomId: 'spamRoom1234', senderName: 'Spammer' });
      await sys;

      const acks = [];
      for (let i = 0; i < 5; i++) {
        acks.push(
          await emitWithAck(socket, 'send_message', {
            roomId: 'spamRoom1234',
            senderName: 'Spammer',
            text: `msg ${i}`,
          })
        );
      }
      assert.equal(acks[0].success, true);
      assert.equal(acks[1].success, true);
      assert.equal(acks[2].success, true);
      assert.equal(acks[3].success, false);
      assert.match(acks[3].message, /too fast/i);
      socket.disconnect();

      // REST POST rate limit (30/min)
      let hit429 = false;
      for (let i = 0; i < 32; i++) {
        const res = await fetch(`${isolated.baseUrl}/api/messages/spamRoom1234`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ senderName: 'Bot', text: `rest ${i}` }),
        });
        if (res.status === 429) {
          hit429 = true;
          break;
        }
      }
      assert.equal(hit429, true);
    } finally {
      await isolated.close();
    }
  });

  it('8. Rate-limits repeated room creation (5/hour -> 6th returns 429)', async () => {
    const isolated = await startTestServer();
    try {
      for (let i = 0; i < 5; i++) {
        const res = await fetch(`${isolated.baseUrl}/api/rooms`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ roomName: `Room ${i}`, expireHours: 1, isPrivate: false }),
        });
        assert.equal(res.status, 201);
        assert.ok(res.headers.get('ratelimit-limit'));
      }
      const blocked = await fetch(`${isolated.baseUrl}/api/rooms`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ roomName: 'Room 6', expireHours: 1, isPrivate: false }),
      });
      assert.equal(blocked.status, 429);
    } finally {
      await isolated.close();
    }
  });

  it('9. Rate-limits repeated WebSocket join_room attempts (>10/min)', async () => {
    const isolated = await startTestServer();
    try {
      const socket = connectSocket(isolated.baseUrl);
      await waitForEvent(socket, 'connect');

      let rateLimited = false;
      socket.on('error', (err) => {
        if (/too many room join attempts/i.test(err.message)) {
          rateLimited = true;
        }
      });

      for (let i = 0; i < 12; i++) {
        socket.emit('join_room', { roomId: `guess_${i}_room`, senderName: 'Scanner' });
      }

      await new Promise((r) => setTimeout(r, 150));
      assert.equal(rateLimited, true);
      socket.disconnect();
    } finally {
      await isolated.close();
    }
  });

  it('10. Disconnects sockets flooding malformed events (>20/min)', async () => {
    const isolated = await startTestServer();
    try {
      const socket = connectSocket(isolated.baseUrl);
      await waitForEvent(socket, 'connect');

      const disconnected = new Promise((resolve) => {
        socket.on('disconnect', (reason) => resolve(reason));
      });

      for (let i = 0; i < 23; i++) {
        socket.emit('send_message', 'malformed-string');
      }

      const reason = await disconnected;
      assert.ok(reason);
    } finally {
      await isolated.close();
    }
  });

  it('11. Rejects oversized HTTP (>16KB -> 413) and oversized WebSocket frames', async () => {
    const bigBody = JSON.stringify({ roomName: 'A'.repeat(20_000), expireHours: 1 });
    const res = await fetch(`${srv.baseUrl}/api/rooms`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: bigBody,
    });
    assert.equal(res.status, 413);

    const socket = connectSocket(srv.baseUrl);
    await waitForEvent(socket, 'connect');
    const disconnected = new Promise((resolve) => socket.on('disconnect', resolve));
    socket.emit('send_message', { roomId: 'room1234', text: 'X'.repeat(20_000) });
    const reason = await disconnected;
    assert.ok(reason);
  });

  it('12. Returns clean 400 JSON without stack trace on invalid JSON body', async () => {
    const res = await fetch(`${srv.baseUrl}/api/rooms`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{"roomName": "broken',
    });
    assert.equal(res.status, 400);
    const json = await res.json();
    assert.equal(json.message, 'Malformed JSON request body.');
    assert.equal(JSON.stringify(json).includes('SyntaxError'), false);
  });

  it('13. Rejects MongoDB operator injection and prototype pollution keys', async () => {
    const payloads = [
      { roomName: { $gt: '' }, expireHours: 1 },
      { roomName: 'Valid', expireHours: { $ne: 0 } },
      '{"__proto__":{"polluted":true},"roomName":"Valid","expireHours":1}',
      '{"$where":"1==1","roomName":"Valid","expireHours":1}',
    ];

    for (const p of payloads) {
      const res = await fetch(`${srv.baseUrl}/api/rooms`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: typeof p === 'string' ? p : JSON.stringify(p),
      });
      assert.equal(res.status, 400);
    }

    assert.equal({}.polluted, undefined);
    const sanitized = mongoose.sanitizeFilter({ roomId: { $ne: '' } });
    assert.equal(sanitized.roomId.$ne, undefined);
  });

  it('14. Safely persists XSS test strings as inert text', async () => {
    await Room.create({
      roomName: 'XSS Room',
      roomId: 'xssRoom12345',
      isPrivate: false,
      expiresAt: new Date(Date.now() + 3600_000),
    });

    const xss = '<script>alert("xss")</script>';
    const res = await fetch(`${srv.baseUrl}/api/messages/xssRoom12345`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ senderName: 'Eve', text: xss }),
    });
    assert.equal(res.status, 201);
    const json = await res.json();
    assert.equal(json.data.text, xss);
  });

  it('15. Prevents cross-room message injection and per-message sender spoofing', async () => {
    await Room.create({
      roomName: 'Room A',
      roomId: 'roomA_123456',
      isPrivate: false,
      expiresAt: new Date(Date.now() + 3600_000),
    });
    await Room.create({
      roomName: 'Room B',
      roomId: 'roomB_123456',
      isPrivate: false,
      expiresAt: new Date(Date.now() + 3600_000),
    });

    const sockA = connectSocket(srv.baseUrl);
    const sockB = connectSocket(srv.baseUrl);
    await Promise.all([waitForEvent(sockA, 'connect'), waitForEvent(sockB, 'connect')]);

    const sysA = waitForEvent(sockA, 'system_message');
    const sysB = waitForEvent(sockB, 'system_message');
    sockA.emit('join_room', { roomId: 'roomA_123456', senderName: 'Alice' });
    sockB.emit('join_room', { roomId: 'roomB_123456', senderName: 'Bob' });
    await Promise.all([sysA, sysB]);

    let bReceived = false;
    sockB.on('receive_message', () => {
      bReceived = true;
    });

    // Cross-room injection attempt
    const crossAck = await emitWithAck(sockA, 'send_message', {
      roomId: 'roomB_123456',
      senderName: 'Alice',
      text: 'Cross room injection',
    });
    assert.equal(crossAck.success, false);
    assert.equal(bReceived, false);

    // Sender identity spoofing attempt inside joined room A
    const spoofAck = await emitWithAck(sockA, 'send_message', {
      roomId: 'roomA_123456',
      senderName: 'AdminImpostor',
      text: 'Spoofed sender',
    });
    assert.equal(spoofAck.success, false);
    assert.match(spoofAck.message, /identity mismatch/i);

    sockA.disconnect();
    sockB.disconnect();
  });

  it('16. Enforces HTTP CORS allowlist and rejects disallowed origins (403)', async () => {
    const evilRes = await fetch(`${srv.baseUrl}/api/rooms/public`, {
      headers: { Origin: 'https://evil.example' },
    });
    assert.equal(evilRes.status, 403);

    const okRes = await fetch(`${srv.baseUrl}/api/rooms/public`, {
      headers: { Origin: ALLOWED_ORIGIN },
    });
    assert.equal(okRes.status, 200);
    assert.equal(okRes.headers.get('access-control-allow-origin'), ALLOWED_ORIGIN);
  });

  it('17. Enforces WebSocket handshake origin allowlist', async () => {
    const evilSocket = connectSocket(srv.baseUrl, 'https://evil.example');
    const err = await waitForEvent(evilSocket, 'connect_error');
    assert.ok(err);
    evilSocket.disconnect();

    const okSocket = connectSocket(srv.baseUrl, ALLOWED_ORIGIN);
    await waitForEvent(okSocket, 'connect');
    okSocket.disconnect();
  });

  it('18. Rate-limits room lookup endpoint (60 / 5 min) against enumeration', async () => {
    const isolated = await startTestServer();
    try {
      let hit429 = false;
      for (let i = 0; i < 62; i++) {
        const res = await fetch(`${isolated.baseUrl}/api/rooms/lookup_${i}_id`);
        if (res.status === 429) {
          hit429 = true;
          break;
        }
      }
      assert.equal(hit429, true);
    } finally {
      await isolated.close();
    }
  });

  it('19. Sets Helmet security headers and avoids sensitive info leakage', async () => {
    const healthRes = await fetch(`${srv.baseUrl}/health`);
    assert.equal(healthRes.status, 200);
    assert.equal(healthRes.headers.get('x-powered-by'), null);
    assert.equal(healthRes.headers.get('x-content-type-options'), 'nosniff');
    assert.ok(healthRes.headers.get('x-frame-options'));

    const notFoundRes = await fetch(`${srv.baseUrl}/api/nonexistent`);
    assert.equal(notFoundRes.status, 404);
    const nfJson = await notFoundRes.json();
    assert.equal(nfJson.success, false);
    assert.equal(nfJson.data, null);
  });

  it('20. Cleanup job purges expired rooms and orphaned messages while preserving active rooms', async () => {
    await Room.create({
      roomName: 'Keep Me',
      roomId: 'keepRoom1234',
      isPrivate: false,
      expiresAt: new Date(Date.now() + 3600_000),
    });
    await Room.create({
      roomName: 'Delete Me',
      roomId: 'delRoom12345',
      isPrivate: false,
      expiresAt: new Date(Date.now() - 1000),
    });
    await Message.create({ roomId: 'keepRoom1234', senderName: 'A', text: 'alive' });
    await Message.create({ roomId: 'delRoom12345', senderName: 'B', text: 'expired' });
    await Message.create({ roomId: 'orphanRoom99', senderName: 'C', text: 'orphan' });

    await cleanupExpiredRooms();

    assert.equal(store.rooms.length, 1);
    assert.equal(store.rooms[0].roomId, 'keepRoom1234');
    assert.equal(store.messages.length, 1);
    assert.equal(store.messages[0].text, 'alive');
  });

  it('21. Handles reconnect & duplicate rejoin cleanly with accurate room_users_count', async () => {
    await Room.create({
      roomName: 'Reconnect Room',
      roomId: 'reconnRoom12',
      isPrivate: false,
      expiresAt: new Date(Date.now() + 3600_000),
    });

    const s1 = connectSocket(srv.baseUrl);
    await waitForEvent(s1, 'connect');
    const c1 = waitForEvent(s1, 'room_users_count');
    s1.emit('join_room', { roomId: 'reconnRoom12', senderName: 'Alice' });
    assert.equal((await c1).count, 1);

    // Duplicate join in same room should not inflate count
    s1.emit('join_room', { roomId: 'reconnRoom12', senderName: 'Alice' });
    s1.disconnect();

    const s2 = connectSocket(srv.baseUrl);
    await waitForEvent(s2, 'connect');
    const c2 = waitForEvent(s2, 'room_users_count');
    s2.emit('join_room', { roomId: 'reconnRoom12', senderName: 'Alice' });
    assert.equal((await c2).count, 1);
    s2.disconnect();
  });

  it('22. Blocks unauthorized message history reads for expired or missing rooms', async () => {
    await Room.create({
      roomName: 'Expired Hist',
      roomId: 'expHist12345',
      isPrivate: false,
      expiresAt: new Date(Date.now() - 5000),
    });
    await Message.create({ roomId: 'expHist12345', senderName: 'Alice', text: 'secret' });

    const r1 = await fetch(`${srv.baseUrl}/api/messages/expHist12345`);
    assert.equal(r1.status, 404);

    const r2 = await fetch(`${srv.baseUrl}/api/messages/missingRoom123`);
    assert.equal(r2.status, 404);
  });

  it('23. Rejects invalid pagination parameters (400)', async () => {
    await Room.create({
      roomName: 'Paging Room',
      roomId: 'pageRoom1234',
      isPrivate: false,
      expiresAt: new Date(Date.now() + 3600_000),
    });

    for (const qs of ['page=-1', 'page=abc', 'page[$ne]=1', 'limit=500', 'page=1001', 'limit=0']) {
      const res = await fetch(`${srv.baseUrl}/api/messages/pageRoom1234?${qs}`);
      assert.equal(res.status, 400, `Expected 400 for ?${qs}`);
    }
  });

  it('24. Returns generic 500 on DB errors and rejects insecure environment configurations', async () => {
    const origFindOne = Room.findOne;
    Room.findOne = () => {
      throw new Error('ECONNREFUSED internal-mongo-secret:27017');
    };
    try {
      const res = await fetch(`${srv.baseUrl}/api/rooms/someValidRoom1`);
      assert.equal(res.status, 500);
      const json = await res.json();
      assert.equal(json.message, 'Internal server error.');
      assert.equal(JSON.stringify(json).includes('internal-mongo-secret'), false);
    } finally {
      Room.findOne = origFindOne;
    }

    assert.throws(() => validateEnv({ CORS_ORIGIN: 'https://a.com' }), /MONGODB_URI/);
    assert.throws(() => validateEnv({ MONGODB_URI: 'mongodb://localhost/test', CORS_ORIGIN: '*' }), /wildcard/);
    assert.throws(() => validateEnv({ MONGODB_URI: 'mongodb://localhost/test' }), /CORS_ORIGIN/);
    assert.throws(() => validateEnv({ MONGODB_URI: 'mongodb://localhost/test', CORS_ORIGIN: 'https://a.com', PORT: '99999' }), /PORT/);
  });
});
