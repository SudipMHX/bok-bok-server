process.env.SUPPRESS_SECURITY_LOGS = 'true';

const { describe, it, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');
const { io: createClient } = require('socket.io-client');

const Room = require('../models/Room');
const Message = require('../models/Message');
const { createServerApp } = require('../app');
const { cleanupExpiredRooms } = require('../utils/cleanup');
const { purgeExpiredGhostMessages } = require('../services/messageService');
const { validateEnv } = require('../utils/env');

// ─── Isolated In-Memory Mongoose Store (never touches real/prod MongoDB) ────
const store = {
  rooms: [],
  messages: [],
};

function matchesFilter(doc, filter = {}) {
  const sanitized = mongoose.sanitizeFilter({ ...filter });
  for (const [key, cond] of Object.entries(sanitized)) {
    if (key === '$or' && Array.isArray(cond)) {
      if (!cond.some((sub) => matchesFilter(doc, sub))) return false;
      continue;
    }
    if (key.includes('.')) {
      const [arrKey, subKey] = key.split('.');
      const arr = doc[arrKey];
      if (!Array.isArray(arr) || !arr.some((item) => item && item[subKey] === cond)) {
        return false;
      }
      continue;
    }
    const val = doc[key];
    if (cond && typeof cond === 'object' && !Array.isArray(cond) && !(cond instanceof Date)) {
      if ('$eq' in cond) {
        if (val !== cond.$eq) return false;
      } else {
        if ('$ne' in cond && val === cond.$ne) return false;
        if ('$gt' in cond && !(val !== null && val !== undefined && val > cond.$gt)) return false;
        if ('$lte' in cond && !(val !== null && val !== undefined && val <= cond.$lte)) return false;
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

const ROOM_HIDDEN_FIELDS = new Set([
  'adminTokenHash',
  'passcodeHash',
  'passcodeSalt',
  'oneTimeInvites',
]);

const MESSAGE_HIDDEN_FIELDS = new Set(['reportedBy']);

function applySelect(doc, selectStr, hiddenFields = new Set()) {
  const tokens = selectStr ? selectStr.split(/\s+/).filter(Boolean) : [];
  const plusFields = new Set(tokens.filter((t) => t.startsWith('+')).map((t) => t.slice(1)));
  const excludes = tokens.filter((t) => t.startsWith('-')).map((t) => t.slice(1));
  const includes = tokens.filter((t) => !t.startsWith('-') && !t.startsWith('+'));
  let out;
  if (includes.length > 0) {
    out = {};
    for (const f of includes) out[f] = doc[f];
    for (const f of plusFields) out[f] = doc[f];
    if (!excludes.includes('_id') && doc._id !== undefined) out._id = doc._id;
  } else {
    out = { ...doc };
    for (const hf of hiddenFields) {
      if (!plusFields.has(hf)) delete out[hf];
    }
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
    return found ? applySelect(found, opts.select, ROOM_HIDDEN_FIELDS) : null;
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
    return list.map((d) => applySelect(d, opts.select, ROOM_HIDDEN_FIELDS));
  });

Room.findOneAndUpdate = (filter, update, options = {}) =>
  makeQuery((opts) => {
    const doc = store.rooms.find((r) => matchesFilter(r, filter));
    if (!doc) return null;
    const before = { ...doc };
    if (update?.$pull?.oneTimeInvites?.tokenHash) {
      const targetHash = update.$pull.oneTimeInvites.tokenHash;
      doc.oneTimeInvites = (doc.oneTimeInvites || []).filter((i) => i.tokenHash !== targetHash);
    }
    if (update?.$set) Object.assign(doc, update.$set);
    return applySelect(options.new === false ? before : doc, opts.select, ROOM_HIDDEN_FIELDS);
  });

Room.deleteMany = async (filter) => {
  const beforeLen = store.rooms.length;
  store.rooms = store.rooms.filter((r) => !matchesFilter(r, filter));
  return { deletedCount: beforeLen - store.rooms.length };
};

Room.updateOne = (filter, update) =>
  makeQuery(() => {
    const doc = store.rooms.find((r) => matchesFilter(r, filter));
    if (!doc) return { matchedCount: 0, modifiedCount: 0 };
    if (update?.$set) Object.assign(doc, update.$set);
    return { matchedCount: 1, modifiedCount: 1 };
  });

Message.create = async (data) => {
  const instance = new Message(data);
  await instance.validate();
  const doc = { ...instance.toObject(), _id: `msg_${store.messages.length + 1}` };
  store.messages.push(doc);
  return doc;
};

Message.findOne = (filter) =>
  makeQuery((opts) => {
    const found = store.messages.find((m) => matchesFilter(m, filter));
    return found ? applySelect(found, opts.select, MESSAGE_HIDDEN_FIELDS) : null;
  });

Message.updateOne = (filter, update) =>
  makeQuery(() => {
    const doc = store.messages.find((m) => matchesFilter(m, filter));
    if (!doc) return { matchedCount: 0, modifiedCount: 0 };
    if (update?.$set) Object.assign(doc, update.$set);
    return { matchedCount: 1, modifiedCount: 1 };
  });

Message.find = (filter) =>
  makeQuery((opts) => {
    let list = store.messages.filter((m) => matchesFilter(m, filter));
    if (opts.sort?.createdAt === -1) {
      list = [...list].sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
    }
    list = list.slice(opts.skip, opts.skip + opts.limit);
    return list.map((d) => applySelect(d, opts.select, MESSAGE_HIDDEN_FIELDS));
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

  it('25. Assigns distinct participantIds for duplicate nicknames and returns canonical _id in ack', async () => {
    await Room.create({
      roomName: 'Dup Name Room',
      roomId: 'dupRoom12345',
      isPrivate: false,
      expiresAt: new Date(Date.now() + 3600_000),
    });

    const s1 = connectSocket(srv.baseUrl);
    const s2 = connectSocket(srv.baseUrl);
    await Promise.all([waitForEvent(s1, 'connect'), waitForEvent(s2, 'connect')]);

    const joined1 = waitForEvent(s1, 'room_joined');
    s1.emit('join_room', { roomId: 'dupRoom12345', senderName: 'Shadow' });
    const j1 = await joined1;

    const joined2 = waitForEvent(s2, 'room_joined');
    s2.emit('join_room', { roomId: 'dupRoom12345', senderName: 'Shadow' });
    const j2 = await joined2;

    assert.ok(j1.participantId);
    assert.ok(j2.participantId);
    assert.notEqual(j1.participantId, j2.participantId);

    const s2Recv = waitForEvent(s2, 'receive_message');
    const ack = await emitWithAck(s1, 'send_message', {
      roomId: 'dupRoom12345',
      senderName: 'Shadow',
      text: 'Hello twin',
      clientMsgId: 'cmsg_1234',
    });

    assert.equal(ack.success, true);
    assert.ok(ack.data._id);
    assert.equal(ack.data.clientMsgId, 'cmsg_1234');
    const received = await s2Recv;
    assert.equal(received.participantId, j1.participantId);

    s1.disconnect();
    s2.disconnect();
  });

  it('26. Ghost Messages: hides expired ghost messages from REST history and purges + notifies via WS', async () => {
    await Room.create({
      roomName: 'Ghost Room',
      roomId: 'ghostRoom123',
      isPrivate: false,
      expiresAt: new Date(Date.now() + 3600_000),
    });

    const s1 = connectSocket(srv.baseUrl);
    await waitForEvent(s1, 'connect');
    const joined = waitForEvent(s1, 'room_joined');
    s1.emit('join_room', { roomId: 'ghostRoom123', senderName: 'Ghoster' });
    await joined;

    const ack = await emitWithAck(s1, 'send_message', {
      roomId: 'ghostRoom123',
      senderName: 'Ghoster',
      text: 'Disappearing note',
      ghostSeconds: 10,
    });
    assert.equal(ack.success, true);
    assert.ok(ack.data.burnAt);

    // Invalid ghostSeconds rejected
    const badAck = await emitWithAck(s1, 'send_message', {
      roomId: 'ghostRoom123',
      senderName: 'Ghoster',
      text: 'Bad timer',
      ghostSeconds: 999,
    });
    assert.equal(badAck.success, false);

    // Simulate expiry
    store.messages[0].burnAt = new Date(Date.now() - 1000);

    // REST GET excludes expired ghost message immediately
    const histRes = await fetch(`${srv.baseUrl}/api/messages/ghostRoom123`);
    assert.equal(histRes.status, 200);
    const histJson = await histRes.json();
    assert.equal(histJson.data.messages.length, 0);

    // Purge notifies connected socket and deletes from DB
    const expiredEvt = waitForEvent(s1, 'message_expired');
    const purgedCount = await purgeExpiredGhostMessages(srv.io);
    assert.equal(purgedCount, 1);
    const evt = await expiredEvt;
    assert.deepEqual(evt.messageIds, [String(ack.data._id)]);
    assert.equal(store.messages.length, 0);

    s1.disconnect();
  });

  it('27. Reactions: validates allowlist, toggles counts per participantId, and rejects non-members', async () => {
    await Room.create({
      roomName: 'React Room',
      roomId: 'reactRoom123',
      isPrivate: false,
      expiresAt: new Date(Date.now() + 3600_000),
    });

    const s1 = connectSocket(srv.baseUrl);
    const outsider = connectSocket(srv.baseUrl);
    await Promise.all([waitForEvent(s1, 'connect'), waitForEvent(outsider, 'connect')]);
    const joined = waitForEvent(s1, 'room_joined');
    s1.emit('join_room', { roomId: 'reactRoom123', senderName: 'Alice' });
    await joined;

    const msgAck = await emitWithAck(s1, 'send_message', {
      roomId: 'reactRoom123',
      senderName: 'Alice',
      text: 'React to me',
    });

    // Disallowed emoji rejected
    const badEmoji = await emitWithAck(s1, 'toggle_reaction', {
      roomId: 'reactRoom123',
      messageId: msgAck.data._id,
      emoji: '💩',
    });
    assert.equal(badEmoji.success, false);

    // Non-member rejected
    const outsiderAck = await emitWithAck(outsider, 'toggle_reaction', {
      roomId: 'reactRoom123',
      messageId: msgAck.data._id,
      emoji: '🔥',
    });
    assert.equal(outsiderAck.success, false);

    // Toggle on -> count 1, toggle off -> count 0
    const onAck = await emitWithAck(s1, 'toggle_reaction', {
      roomId: 'reactRoom123',
      messageId: msgAck.data._id,
      emoji: '🔥',
    });
    assert.equal(onAck.success, true);
    assert.equal(onAck.data.reactions[0].count, 1);

    const offAck = await emitWithAck(s1, 'toggle_reaction', {
      roomId: 'reactRoom123',
      messageId: msgAck.data._id,
      emoji: '🔥',
    });
    assert.equal(offAck.success, true);
    assert.equal(offAck.data.reactions.length, 0);

    s1.disconnect();
    outsider.disconnect();
  });

  it('28. Whispers: delivers receive_whisper strictly to recipient & sender without persisting to DB', async () => {
    await Room.create({
      roomName: 'Whisper Room',
      roomId: 'whispRoom123',
      isPrivate: false,
      expiresAt: new Date(Date.now() + 3600_000),
    });

    const alice = connectSocket(srv.baseUrl);
    const bob = connectSocket(srv.baseUrl);
    const eve = connectSocket(srv.baseUrl);
    await Promise.all([
      waitForEvent(alice, 'connect'),
      waitForEvent(bob, 'connect'),
      waitForEvent(eve, 'connect'),
    ]);

    const jA = waitForEvent(alice, 'room_joined');
    alice.emit('join_room', { roomId: 'whispRoom123', senderName: 'Alice' });
    await jA;

    const jB = waitForEvent(bob, 'room_joined');
    bob.emit('join_room', { roomId: 'whispRoom123', senderName: 'Bob' });
    const bobInfo = await jB;

    const jE = waitForEvent(eve, 'room_joined');
    eve.emit('join_room', { roomId: 'whispRoom123', senderName: 'Eve' });
    await jE;

    let eveSawWhisper = false;
    eve.on('receive_whisper', () => {
      eveSawWhisper = true;
    });

    const bobRecv = waitForEvent(bob, 'receive_whisper');
    const wAck = await emitWithAck(alice, 'send_whisper', {
      roomId: 'whispRoom123',
      targetParticipantId: bobInfo.participantId,
      text: 'psst secret note',
    });

    assert.equal(wAck.success, true);
    const bobMsg = await bobRecv;
    assert.equal(bobMsg.text, 'psst secret note');
    await new Promise((r) => setTimeout(r, 60));
    assert.equal(eveSawWhisper, false);
    assert.equal(store.messages.length, 0);

    alice.disconnect();
    bob.disconnect();
    eve.disconnect();
  });

  it('29. Mood & Icebreaker: validates mood enum and enforces icebreaker room cooldown', async () => {
    await Room.create({
      roomName: 'Vibe Room',
      roomId: 'vibeRoom1234',
      isPrivate: false,
      expiresAt: new Date(Date.now() + 3600_000),
    });

    const s1 = connectSocket(srv.baseUrl);
    await waitForEvent(s1, 'connect');
    const joined = waitForEvent(s1, 'room_joined');
    s1.emit('join_room', { roomId: 'vibeRoom1234', senderName: 'Alice' });
    await joined;

    const badMood = await emitWithAck(s1, 'set_room_mood', {
      roomId: 'vibeRoom1234',
      mood: 'HackedMood',
    });
    assert.equal(badMood.success, false);

    const goodMood = await emitWithAck(s1, 'set_room_mood', {
      roomId: 'vibeRoom1234',
      mood: 'Deep Talk',
    });
    assert.equal(goodMood.success, true);
    assert.equal(store.rooms[0].mood, 'Deep Talk');

    const ice1 = await emitWithAck(s1, 'trigger_icebreaker', {
      roomId: 'vibeRoom1234',
      category: 'Fun',
    });
    assert.equal(ice1.success, true);
    assert.equal(ice1.data.type, 'icebreaker');

    const ice2 = await emitWithAck(s1, 'trigger_icebreaker', {
      roomId: 'vibeRoom1234',
      category: 'Fun',
    });
    assert.equal(ice2.success, false);
    assert.match(ice2.message, /wait/i);

    s1.disconnect();
  });

  it('30. Confession Wall template masks real nicknames server-side across messages and DB', async () => {
    const isolated = await startTestServer();
    try {
      const createRes = await fetch(`${isolated.baseUrl}/api/rooms`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          roomName: 'Secret Confessions',
          expireHours: 2,
          isPrivate: false,
          template: 'confession',
        }),
      });
      assert.equal(createRes.status, 201);
      const { data: created } = await createRes.json();
      assert.equal(created.template, 'confession');

      const s1 = connectSocket(isolated.baseUrl);
      await waitForEvent(s1, 'connect');
      const joinedP = waitForEvent(s1, 'room_joined');
      s1.emit('join_room', { roomId: created.roomId, senderName: 'RealIdentityBob' });
      const joined = await joinedP;
      assert.match(joined.senderName, /^Confessor #\d+/);

      const msgAck = await emitWithAck(s1, 'send_message', {
        roomId: created.roomId,
        senderName: 'RealIdentityBob',
        text: 'Nobody knows it was me',
      });
      assert.equal(msgAck.success, true);
      assert.match(msgAck.data.senderName, /^Confessor #\d+/);
      assert.equal(store.messages[0].senderName.includes('RealIdentityBob'), false);

      s1.disconnect();
    } finally {
      await isolated.close();
    }
  });

  it('31. Decision Battles & Challenges: enforces 1 anonymous vote per participant, strips voterIds, and draws challenges', async () => {
    await Room.create({
      roomName: 'Game Night',
      roomId: 'gameRoom1234',
      isPrivate: false,
      template: 'game',
      expiresAt: new Date(Date.now() + 3600_000),
    });

    const s1 = connectSocket(srv.baseUrl);
    const s2 = connectSocket(srv.baseUrl);
    await Promise.all([waitForEvent(s1, 'connect'), waitForEvent(s2, 'connect')]);

    const j1 = waitForEvent(s1, 'room_joined');
    s1.emit('join_room', { roomId: 'gameRoom1234', senderName: 'P1' });
    await j1;

    const j2 = waitForEvent(s2, 'room_joined');
    s2.emit('join_room', { roomId: 'gameRoom1234', senderName: 'P2' });
    await j2;

    const battleAck = await emitWithAck(s1, 'create_battle', {
      roomId: 'gameRoom1234',
      question: 'Best late night snack?',
      options: ['Pizza', 'Tacos'],
      durationSeconds: 60,
    });
    assert.equal(battleAck.success, true);
    assert.equal(battleAck.data.type, 'poll');
    assert.equal(battleAck.data.meta.voterIds, undefined);

    const vote1 = await emitWithAck(s1, 'vote_battle', {
      roomId: 'gameRoom1234',
      messageId: battleAck.data._id,
      optionId: 'opt_0',
    });
    assert.equal(vote1.success, true);
    assert.equal(vote1.data.meta.options[0].votes, 1);
    assert.equal(vote1.data.meta.voterIds, undefined);

    // Double vote rejected
    const dupVote = await emitWithAck(s1, 'vote_battle', {
      roomId: 'gameRoom1234',
      messageId: battleAck.data._id,
      optionId: 'opt_1',
    });
    assert.equal(dupVote.success, false);

    // Second participant votes
    const vote2 = await emitWithAck(s2, 'vote_battle', {
      roomId: 'gameRoom1234',
      messageId: battleAck.data._id,
      optionId: 'opt_1',
    });
    assert.equal(vote2.success, true);
    assert.equal(vote2.data.meta.totalVotes, 2);

    // Challenge draw
    const chalAck = await emitWithAck(s2, 'draw_challenge', {
      roomId: 'gameRoom1234',
      kind: '60s Challenge',
    });
    assert.equal(chalAck.success, true);
    assert.equal(chalAck.data.type, 'challenge');
    assert.ok(chalAck.data.meta.expiresAt);

    s1.disconnect();
    s2.disconnect();
  });

  it('32. Q&A Stage: toggles question upvotes per participantId', async () => {
    await Room.create({
      roomName: 'AMA Room',
      roomId: 'qaRoom123456',
      isPrivate: false,
      template: 'qa',
      expiresAt: new Date(Date.now() + 3600_000),
    });

    const s1 = connectSocket(srv.baseUrl);
    await waitForEvent(s1, 'connect');
    const j1 = waitForEvent(s1, 'room_joined');
    s1.emit('join_room', { roomId: 'qaRoom123456', senderName: 'Asker' });
    await j1;

    const qAck = await emitWithAck(s1, 'send_message', {
      roomId: 'qaRoom123456',
      senderName: 'Asker',
      text: 'How does BokBok expire rooms?',
    });
    assert.equal(qAck.data.type, 'qa');

    const up1 = await emitWithAck(s1, 'upvote_question', {
      roomId: 'qaRoom123456',
      messageId: qAck.data._id,
    });
    assert.equal(up1.success, true);
    assert.equal(up1.data.meta.upvotes, 1);

    const up2 = await emitWithAck(s1, 'upvote_question', {
      roomId: 'qaRoom123456',
      messageId: qAck.data._id,
    });
    assert.equal(up2.success, true);
    assert.equal(up2.data.meta.upvotes, 0);

    s1.disconnect();
  });

  it('33. Room capacity limit rejects connections beyond maxParticipants', async () => {
    await Room.create({
      roomName: 'Tiny Room',
      roomId: 'tinyRoom1234',
      isPrivate: false,
      maxParticipants: 2,
      expiresAt: new Date(Date.now() + 3600_000),
    });

    const s1 = connectSocket(srv.baseUrl);
    const s2 = connectSocket(srv.baseUrl);
    const s3 = connectSocket(srv.baseUrl);
    await Promise.all([
      waitForEvent(s1, 'connect'),
      waitForEvent(s2, 'connect'),
      waitForEvent(s3, 'connect'),
    ]);

    const j1 = waitForEvent(s1, 'room_joined');
    s1.emit('join_room', { roomId: 'tinyRoom1234', senderName: 'U1' });
    await j1;

    const j2 = waitForEvent(s2, 'room_joined');
    s2.emit('join_room', { roomId: 'tinyRoom1234', senderName: 'U2' });
    await j2;

    const errP = waitForEvent(s3, 'error');
    s3.emit('join_room', { roomId: 'tinyRoom1234', senderName: 'U3' });
    const errEvt = await errP;
    assert.match(errEvt.message, /capacity/i);

    s1.disconnect();
    s2.disconnect();
    s3.disconnect();
  });

  it('34. Temporary Admin: verifies adminToken for lock/unlock & Burn Room Now while blocking impostors', async () => {
    const isolated = await startTestServer();
    try {
      const createRes = await fetch(`${isolated.baseUrl}/api/rooms`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ roomName: 'Host Vault', expireHours: 2, isPrivate: true }),
      });
      assert.equal(createRes.status, 201);
      const { data } = await createRes.json();
      assert.ok(data.adminToken);

      // Lookup never leaks hashes
      const getRes = await fetch(`${isolated.baseUrl}/api/rooms/${data.roomId}`);
      const getJson = await getRes.json();
      assert.equal(getJson.data.adminTokenHash, undefined);

      // Impostor lock fails (403)
      const badLock = await fetch(`${isolated.baseUrl}/api/rooms/${data.roomId}/lock`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-admin-token': 'wrong-token' },
        body: JSON.stringify({ locked: true }),
      });
      assert.equal(badLock.status, 403);

      // Host locks room (200)
      const okLock = await fetch(`${isolated.baseUrl}/api/rooms/${data.roomId}/lock`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-admin-token': data.adminToken },
        body: JSON.stringify({ locked: true }),
      });
      assert.equal(okLock.status, 200);

      // Locked room blocks new socket join
      const intruder = connectSocket(isolated.baseUrl);
      await waitForEvent(intruder, 'connect');
      const errP = waitForEvent(intruder, 'error');
      intruder.emit('join_room', { roomId: data.roomId, senderName: 'LateJoiner' });
      assert.match((await errP).message, /locked/i);
      intruder.disconnect();

      // Host burns room -> deletes room & messages immediately
      await Message.create({ roomId: data.roomId, senderName: 'Host', text: 'temp' });
      const burnRes = await fetch(`${isolated.baseUrl}/api/rooms/${data.roomId}`, {
        method: 'DELETE',
        headers: { 'x-admin-token': data.adminToken },
      });
      assert.equal(burnRes.status, 200);
      assert.equal(store.rooms.length, 0);
      assert.equal(store.messages.length, 0);
    } finally {
      await isolated.close();
    }
  });

  it('35. Passcode & One-Time Invites: blocks history/join without ticket and enforces single-use invite redemption', async () => {
    const isolated = await startTestServer();
    try {
      const createRes = await fetch(`${isolated.baseUrl}/api/rooms`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          roomName: 'Passcode Room',
          expireHours: 2,
          isPrivate: true,
          passcode: 'hunter22',
        }),
      });
      assert.equal(createRes.status, 201);
      const { data } = await createRes.json();
      assert.equal(data.hasPasscode, true);
      assert.ok(data.accessTicket);

      // GET /messages without ticket -> 401
      const unauthHist = await fetch(`${isolated.baseUrl}/api/messages/${data.roomId}`);
      assert.equal(unauthHist.status, 401);

      // Wrong passcode -> 401
      const badPass = await fetch(`${isolated.baseUrl}/api/rooms/${data.roomId}/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ passcode: 'wrongpass' }),
      });
      assert.equal(badPass.status, 401);

      // Correct passcode -> 200 + valid ticket
      const okPass = await fetch(`${isolated.baseUrl}/api/rooms/${data.roomId}/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ passcode: 'hunter22' }),
      });
      assert.equal(okPass.status, 200);
      const { data: ticketData } = await okPass.json();
      const authedHist = await fetch(`${isolated.baseUrl}/api/messages/${data.roomId}`, {
        headers: { 'x-room-ticket': ticketData.accessTicket },
      });
      assert.equal(authedHist.status, 200);

      // Host generates 1-time invite link
      const invRes = await fetch(`${isolated.baseUrl}/api/rooms/${data.roomId}/invites`, {
        method: 'POST',
        headers: { 'x-admin-token': data.adminToken },
      });
      assert.equal(invRes.status, 201);
      const { data: invData } = await invRes.json();

      // First redemption succeeds; second fails
      const firstUse = await fetch(`${isolated.baseUrl}/api/rooms/${data.roomId}/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ inviteToken: invData.inviteToken }),
      });
      assert.equal(firstUse.status, 200);

      const secondUse = await fetch(`${isolated.baseUrl}/api/rooms/${data.roomId}/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ inviteToken: invData.inviteToken }),
      });
      assert.equal(secondUse.status, 401);
    } finally {
      await isolated.close();
    }
  });

  it('36. Suspicious link detection blocks unsafe schemes/IPs/spoofs and flags shorteners', async () => {
    await Room.create({
      roomName: 'Link Safety',
      roomId: 'linkSafe1234',
      isPrivate: false,
      expiresAt: new Date(Date.now() + 3600_000),
    });

    const s1 = connectSocket(srv.baseUrl);
    const s2 = connectSocket(srv.baseUrl);
    await Promise.all([waitForEvent(s1, 'connect'), waitForEvent(s2, 'connect')]);
    const j1 = waitForEvent(s1, 'room_joined');
    s1.emit('join_room', { roomId: 'linkSafe1234', senderName: 'Checker1' });
    await j1;
    const j2 = waitForEvent(s2, 'room_joined');
    s2.emit('join_room', { roomId: 'linkSafe1234', senderName: 'Checker2' });
    await j2;

    for (const badText of [
      'Click javascript:alert(1)',
      'Login at http://192.168.1.50/admin',
    ]) {
      const ack = await emitWithAck(s1, 'send_message', {
        roomId: 'linkSafe1234',
        senderName: 'Checker1',
        text: badText,
      });
      assert.equal(ack.success, false);
    }

    for (const badText of [
      'Verify https://google.com@evil.example/login',
      'Check https://xn--pple-43d.com',
    ]) {
      const ack = await emitWithAck(s2, 'send_message', {
        roomId: 'linkSafe1234',
        senderName: 'Checker2',
        text: badText,
      });
      assert.equal(ack.success, false);
    }

    const shortAck = await emitWithAck(s1, 'send_message', {
      roomId: 'linkSafe1234',
      senderName: 'Checker1',
      text: 'See https://bit.ly/demo-link',
    });
    assert.equal(shortAck.success, true);
    assert.equal(shortAck.data.meta.linkWarning, true);

    s1.disconnect();
    s2.disconnect();
  });

  it('37. Abuse reporting deduplicates per participantId and auto-hides message on threshold', async () => {
    await Room.create({
      roomName: 'Mod Room',
      roomId: 'modRoom12345',
      isPrivate: false,
      expiresAt: new Date(Date.now() + 3600_000),
    });

    const s1 = connectSocket(srv.baseUrl);
    const s2 = connectSocket(srv.baseUrl);
    const s3 = connectSocket(srv.baseUrl);
    await Promise.all([
      waitForEvent(s1, 'connect'),
      waitForEvent(s2, 'connect'),
      waitForEvent(s3, 'connect'),
    ]);

    for (const [sock, name] of [
      [s1, 'Author'],
      [s2, 'Reporter1'],
      [s3, 'Reporter2'],
    ]) {
      const jp = waitForEvent(sock, 'room_joined');
      sock.emit('join_room', { roomId: 'modRoom12345', senderName: name });
      await jp;
    }

    const msgAck = await emitWithAck(s1, 'send_message', {
      roomId: 'modRoom12345',
      senderName: 'Author',
      text: 'Spammy message',
    });

    // Self-report blocked
    const selfRep = await emitWithAck(s1, 'report_message', {
      roomId: 'modRoom12345',
      messageId: msgAck.data._id,
    });
    assert.equal(selfRep.success, false);

    // First report does not hide yet (3 active users -> threshold 2)
    const rep1 = await emitWithAck(s2, 'report_message', {
      roomId: 'modRoom12345',
      messageId: msgAck.data._id,
    });
    assert.equal(rep1.success, true);
    assert.equal(rep1.data.hidden, false);

    // Duplicate report by same user blocked
    const dupRep = await emitWithAck(s2, 'report_message', {
      roomId: 'modRoom12345',
      messageId: msgAck.data._id,
    });
    assert.equal(dupRep.success, false);

    // Second unique reporter triggers hide + WS broadcast & REST exclusion
    const hiddenEvtP = waitForEvent(s1, 'message_hidden');
    const rep2 = await emitWithAck(s3, 'report_message', {
      roomId: 'modRoom12345',
      messageId: msgAck.data._id,
    });
    assert.equal(rep2.success, true);
    assert.equal(rep2.data.hidden, true);
    const hiddenEvt = await hiddenEvtP;
    assert.equal(hiddenEvt.messageId, String(msgAck.data._id));

    const histRes = await fetch(`${srv.baseUrl}/api/messages/modRoom12345`);
    const histJson = await histRes.json();
    assert.equal(histJson.data.messages.length, 0);

    s1.disconnect();
    s2.disconnect();
    s3.disconnect();
  });

  it('38. E2EE private rooms require IV and store opaque ciphertext without server-side profanity mutation', async () => {
    const isolated = await startTestServer();
    try {
      const createRes = await fetch(`${isolated.baseUrl}/api/rooms`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          roomName: 'Zero Knowledge',
          expireHours: 2,
          isPrivate: true,
          isE2EE: true,
        }),
      });
      assert.equal(createRes.status, 201);
      const { data } = await createRes.json();
      assert.equal(data.isE2EE, true);

      const s1 = connectSocket(isolated.baseUrl);
      await waitForEvent(s1, 'connect');
      const jp = waitForEvent(s1, 'room_joined');
      s1.emit('join_room', { roomId: data.roomId, senderName: 'CryptoUser' });
      const joined = await jp;
      assert.equal(joined.isE2EE, true);

      // Missing IV rejected
      const noIvAck = await emitWithAck(s1, 'send_message', {
        roomId: data.roomId,
        senderName: 'CryptoUser',
        text: 'ciphertextOnly',
      });
      assert.equal(noIvAck.success, false);

      // Valid ciphertext + IV stored verbatim
      const okAck = await emitWithAck(s1, 'send_message', {
        roomId: data.roomId,
        senderName: 'CryptoUser',
        text: 'SGVsbG8tdGhpcy1pcy1vcGFxdWUtY2lwaGVydGV4dA',
        iv: 'MTIzNDU2Nzg5MDEy',
      });
      assert.equal(okAck.success, true);
      assert.equal(okAck.data.iv, 'MTIzNDU2Nzg5MDEy');
      assert.equal(store.messages[0].text, 'SGVsbG8tdGhpcy1pcy1vcGFxdWUtY2lwaGVydGV4dA');

      s1.disconnect();
    } finally {
      await isolated.close();
    }
  });
});
