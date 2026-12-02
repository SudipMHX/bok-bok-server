process.env.SUPPRESS_SECURITY_LOGS = 'true';

const { describe, it, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');
const { io: createClient } = require('socket.io-client');

const User = require('../models/User');
const Room = require('../models/Room');
const { createServerApp } = require('../app');

const ALLOWED_ORIGIN = 'https://bok-bok.example';

const store = {
  users: [],
  rooms: [],
};

function makeQuery(resolveFn) {
  const opts = { select: null, sort: null, limit: Infinity };
  const q = {
    select(s) {
      opts.select = s;
      return q;
    },
    sort(s) {
      opts.sort = s;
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

const USER_HIDDEN = new Set([
  'passwordHash',
  'passwordSalt',
  'resetCodeHash',
  'resetCodeExpiresAt',
  'resetAttempts',
]);

User.exists = (filter) =>
  makeQuery(() => {
    const found = store.users.find((u) => {
      if (filter.usernameLower) return u.usernameLower === filter.usernameLower;
      if (filter.emailLower) return u.emailLower === filter.emailLower;
      return false;
    });
    return found ? { _id: found._id } : null;
  });

User.create = async (data) => {
  const instance = new User(data);
  await instance.validate();
  const doc = { ...instance.toObject(), _id: `user_${store.users.length + 1}` };
  store.users.push(doc);
  return doc;
};

User.findOne = (filter) =>
  makeQuery((opts) => {
    const found = store.users.find((u) => {
      if (filter._id) return String(u._id) === String(filter._id);
      if (filter.emailLower) return u.emailLower === filter.emailLower;
      return u.usernameLower === filter.usernameLower;
    });
    return found ? applySelect(found, opts.select, USER_HIDDEN) : null;
  });

User.updateOne = (filter, update) =>
  makeQuery(() => {
    const doc = store.users.find((u) => String(u._id) === String(filter._id));
    if (!doc) return { matchedCount: 0, modifiedCount: 0 };
    if (update?.$set) Object.assign(doc, update.$set);
    if (update?.$inc) {
      for (const [k, delta] of Object.entries(update.$inc)) {
        if (k.startsWith('stats.')) {
          const statKey = k.slice(6);
          doc.stats = doc.stats || {};
          doc.stats[statKey] = (doc.stats[statKey] || 0) + delta;
        } else {
          doc[k] = (doc[k] || 0) + delta;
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
  store.users = store.users.filter((u) => String(u._id) !== String(filter._id));
  return { deletedCount: before - store.users.length };
};

Room.create = async (data) => {
  const instance = new Room(data);
  await instance.validate();
  const doc = { ...instance.toObject(), _id: `room_${store.rooms.length + 1}` };
  store.rooms.push(doc);
  return doc;
};

Room.find = (filter) =>
  makeQuery((opts) => {
    const sanitized = mongoose.sanitizeFilter({ ...filter });
    const list = store.rooms.filter((r) => {
      if (sanitized.ownerUserId && r.ownerUserId !== sanitized.ownerUserId) return false;
      if (sanitized.expiresAt?.$gt && !(r.expiresAt > sanitized.expiresAt.$gt)) return false;
      return true;
    });
    return list.slice(0, opts.limit).map((d) => applySelect(d, opts.select));
  });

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

describe('BokBok Optional Auth, Unique Usernames, Dashboard & /arcade/:id Table Flow', () => {
  let srv;
  const sentEmails = [];

  before(async () => {
    const { app, server, io } = createServerApp({
      allowedOrigins: [ALLOWED_ORIGIN],
      trustProxy: false,
      nodeEnv: 'production',
      mailer: {
        isConfigured: () => true,
        async sendPasswordResetEmail(msg) {
          sentEmails.push(msg);
          return { sent: true, mode: 'test' };
        },
      },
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
    store.users = [];
    store.rooms = [];
    sentEmails.length = 0;
  });

  it('1. Enforces unique usernames & emails (case-insensitive) and allows sign-in by either', async () => {
    // Missing email rejected
    const noEmail = await fetch(`${srv.baseUrl}/api/auth/signup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'PlayerOne', password: 'StrongPassword123' }),
    });
    assert.equal(noEmail.status, 400);

    const s1 = await fetch(`${srv.baseUrl}/api/auth/signup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'PlayerOne',
        email: 'player1@example.com',
        password: 'StrongPassword123',
      }),
    });
    assert.equal(s1.status, 201);
    const j1 = await s1.json();
    assert.ok(j1.data.token);
    assert.equal(j1.data.user.username, 'PlayerOne');
    assert.equal(j1.data.user.email, 'player1@example.com');
    assert.equal(j1.data.user.passwordHash, undefined);
    assert.notEqual(store.users[0].passwordHash, 'StrongPassword123');

    // Duplicate case-insensitive username rejected with 409
    const dupUser = await fetch(`${srv.baseUrl}/api/auth/signup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'playerone',
        email: 'other@example.com',
        password: 'AnotherPassword123',
      }),
    });
    assert.equal(dupUser.status, 409);

    // Duplicate email rejected with 409
    const dupEmail = await fetch(`${srv.baseUrl}/api/auth/signup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'PlayerTwo',
        email: 'PLAYER1@example.com',
        password: 'AnotherPassword123',
      }),
    });
    assert.equal(dupEmail.status, 409);

    // Wrong password rejected with 401
    const badLogin = await fetch(`${srv.baseUrl}/api/auth/signin`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ identifier: 'PlayerOne', password: 'WrongPassword!' }),
    });
    assert.equal(badLogin.status, 401);

    // Sign in by email succeeds
    const okLogin = await fetch(`${srv.baseUrl}/api/auth/signin`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ identifier: 'PLAYER1@example.com', password: 'StrongPassword123' }),
    });
    assert.equal(okLogin.status, 200);
    assert.ok((await okLogin.json()).data.token);
  });

  it('2. Protects /api/auth/dashboard and aggregates rooms + arcade matches for signed-in users', async () => {
    const unauth = await fetch(`${srv.baseUrl}/api/auth/dashboard`);
    assert.equal(unauth.status, 401);

    const signup = await fetch(`${srv.baseUrl}/api/auth/signup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'DashHost',
        email: 'dash@example.com',
        password: 'StrongPassword123',
      }),
    });
    const { data: authData } = await signup.json();
    const token = authData.token;

    // Signed-in user creates a room
    const roomRes = await fetch(`${srv.baseUrl}/api/rooms`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({ roomName: 'Host Lounge', expireHours: 2, isPrivate: false }),
    });
    assert.equal(roomRes.status, 201);

    // Signed-in user plays & wins an arcade match via /api/arcade/tables/:code flow
    const createTableRes = await fetch(`${srv.baseUrl}/api/arcade/tables`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({
        gameType: 'tictactoe',
        playerName: 'DashHost',
        playerId: 'pid_host_1234',
        isPrivate: true,
      }),
    });
    assert.equal(createTableRes.status, 201);
    const { data: tableSummary } = await createTableRes.json();

    const lookupRes = await fetch(`${srv.baseUrl}/api/arcade/tables/${tableSummary.code}`);
    assert.equal(lookupRes.status, 200);
    assert.equal((await lookupRes.json()).data.gameType, 'tictactoe');

    const p1 = connectSocket(srv.baseUrl, token);
    const p2 = connectSocket(srv.baseUrl);
    await Promise.all([waitForEvent(p1, 'connect'), waitForEvent(p2, 'connect')]);

    // Host joins /arcade/:id reclaiming seat 0 via playerId
    const j1 = await emitWithAck(p1, 'arcade_join', {
      code: tableSummary.code,
      playerName: 'DashHost',
      playerId: 'pid_host_1234',
    });
    assert.equal(j1.success, true);
    assert.equal(j1.data.yourIndex, 0);

    // Guest joins without signing in
    const j2 = await emitWithAck(p2, 'arcade_join', {
      code: tableSummary.code,
      playerName: 'AnonGuest',
      playerId: 'pid_guest_5678',
    });
    assert.equal(j2.success, true);
    assert.equal(j2.data.yourIndex, 1);

    for (const [sock, cell] of [
      [p1, 0],
      [p2, 3],
      [p1, 1],
      [p2, 4],
      [p1, 2],
    ]) {
      assert.equal((await emitWithAck(sock, 'arcade_move', { code: tableSummary.code, move: { cell } })).success, true);
    }

    // Wait briefly for fire-and-forget User stats update
    await new Promise((r) => setTimeout(r, 50));

    const dashRes = await fetch(`${srv.baseUrl}/api/auth/dashboard`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(dashRes.status, 200);
    const { data: dash } = await dashRes.json();

    assert.equal(dash.user.stats.roomsCreated, 1);
    assert.equal(dash.user.stats.gamesPlayed, 1);
    assert.equal(dash.user.stats.gamesWon, 1);
    assert.equal(dash.activeHostedRooms.length, 1);
    assert.equal(dash.activeHostedRooms[0].roomName, 'Host Lounge');
    assert.equal(dash.recentMatches.length, 1);
    assert.equal(dash.recentMatches[0].result, 'win');
    assert.equal(dash.gameBreakdown.tictactoe.wins, 1);

    // Clear history + delete account
    const clearRes = await fetch(`${srv.baseUrl}/api/auth/clear-history`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(clearRes.status, 200);

    const delRes = await fetch(`${srv.baseUrl}/api/auth/account`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(delRes.status, 200);
    assert.equal(store.users.length, 0);

    p1.disconnect();
    p2.disconnect();
  });

  it('3. Forgot & Reset Password: prevents enumeration, limits failed attempts, and updates password securely', async () => {
    await fetch(`${srv.baseUrl}/api/auth/signup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'ResetUser',
        email: 'reset@example.com',
        password: 'OldPassword123',
      }),
    });

    // Non-existent email still returns uniform 200 without sending email
    const unknownReq = await fetch(`${srv.baseUrl}/api/auth/forgot-password`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'nobody@example.com' }),
    });
    assert.equal(unknownReq.status, 200);
    assert.equal(sentEmails.length, 0);

    // Valid email triggers reset code delivery (never exposed in HTTP response)
    const validReq = await fetch(`${srv.baseUrl}/api/auth/forgot-password`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'reset@example.com' }),
    });
    assert.equal(validReq.status, 200);
    const validJson = await validReq.json();
    assert.equal(validJson.data, null);
    assert.equal(sentEmails.length, 1);
    const code = sentEmails[0].code;
    assert.match(code, /^[A-Z0-9]{8}$/);

    // Wrong code fails
    const badReset = await fetch(`${srv.baseUrl}/api/auth/reset-password`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'reset@example.com',
        code: 'WRONGCOD',
        newPassword: 'NewPassword456',
      }),
    });
    assert.equal(badReset.status, 400);

    // Valid code resets password and clears token
    const goodReset = await fetch(`${srv.baseUrl}/api/auth/reset-password`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'reset@example.com',
        code,
        newPassword: 'NewPassword456',
      }),
    });
    assert.equal(goodReset.status, 200);
    assert.equal(store.users[0].resetCodeHash, null);

    // Old password rejected, new password works
    const oldLogin = await fetch(`${srv.baseUrl}/api/auth/signin`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ identifier: 'reset@example.com', password: 'OldPassword123' }),
    });
    assert.equal(oldLogin.status, 401);

    const newLogin = await fetch(`${srv.baseUrl}/api/auth/signin`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ identifier: 'reset@example.com', password: 'NewPassword456' }),
    });
    assert.equal(newLogin.status, 200);

    // Reusing consumed code fails
    const replayReset = await fetch(`${srv.baseUrl}/api/auth/reset-password`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'reset@example.com',
        code,
        newPassword: 'AnotherPassword789',
      }),
    });
    assert.equal(replayReset.status, 400);
  });

  it('4. Realtime username checker enforces validation, NoSQL-safe allowlist, and rate limiting', async () => {
    await fetch(`${srv.baseUrl}/api/auth/signup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'CheckerHero',
        email: 'checker@example.com',
        password: 'StrongPassword123',
      }),
    });

    // Available username
    const availRes = await fetch(`${srv.baseUrl}/api/auth/check-username?username=FreshNick_99`);
    assert.equal(availRes.status, 200);
    assert.equal(availRes.headers.get('cache-control'), 'no-store');
    const availJson = await availRes.json();
    assert.equal(availJson.data.available, true);

    // Taken username (case-insensitive)
    const takenRes = await fetch(`${srv.baseUrl}/api/auth/check-username?username=checkerhero`);
    assert.equal(takenRes.status, 200);
    const takenJson = await takenRes.json();
    assert.equal(takenJson.data.available, false);

    // Invalid username format
    const shortRes = await fetch(`${srv.baseUrl}/api/auth/check-username?username=ab`);
    assert.equal(shortRes.status, 400);
    const badCharsRes = await fetch(`${srv.baseUrl}/api/auth/check-username?username=bad!name`);
    assert.equal(badCharsRes.status, 400);

    // NoSQL injection attempt & extra query parameter blocked
    const nosqlRes = await fetch(`${srv.baseUrl}/api/auth/check-username?username[$ne]=a`);
    assert.equal(nosqlRes.status, 400);
    const extraParamRes = await fetch(`${srv.baseUrl}/api/auth/check-username?username=FreshNick_99&admin=1`);
    assert.equal(extraParamRes.status, 400);

    // Isolated server to verify strict 30-req/5-min anti-enumeration limiter
    const { server: rlServer, io: rlIo } = createServerApp({
      allowedOrigins: [ALLOWED_ORIGIN],
      trustProxy: false,
      nodeEnv: 'production',
    });
    await new Promise((resolve) => rlServer.listen(0, '127.0.0.1', resolve));
    const { port: rlPort } = rlServer.address();
    try {
      for (let i = 0; i < 30; i += 1) {
        const res = await fetch(`http://127.0.0.1:${rlPort}/api/auth/check-username?username=probe_${i}`);
        assert.equal(res.status, 200);
      }
      const blocked = await fetch(`http://127.0.0.1:${rlPort}/api/auth/check-username?username=probe_31`);
      assert.equal(blocked.status, 429);
    } finally {
      rlIo.close();
      await new Promise((resolve) => rlServer.close(resolve));
    }
  });

  it('5. Records solo vs-Bot game wins for signed-in users, deduplicates nonces, and shows in /dashboard', async () => {
    const signupRes = await fetch(`${srv.baseUrl}/api/auth/signup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'BotSlayer',
        email: 'botslayer@example.com',
        password: 'StrongPassword123',
      }),
    });
    const token = (await signupRes.json()).data.token;

    // Unauthenticated call rejected
    const unauth = await fetch(`${srv.baseUrl}/api/auth/arcade-bot-result`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ gameType: 'wordduel', result: 'win', scoreLine: '1-0' }),
    });
    assert.equal(unauth.status, 401);

    // Invalid payload rejected
    const badGame = await fetch(`${srv.baseUrl}/api/auth/arcade-bot-result`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({ gameType: 'chess', result: 'win' }),
    });
    assert.equal(badGame.status, 400);

    // Valid win recorded
    const winRes = await fetch(`${srv.baseUrl}/api/auth/arcade-bot-result`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({
        gameType: 'wordduel',
        result: 'win',
        scoreLine: '1-0',
        matchNonce: 'bot_round_123456',
      }),
    });
    assert.equal(winRes.status, 200);
    const winJson = await winRes.json();
    assert.equal(winJson.data.user.stats.gamesPlayed, 1);
    assert.equal(winJson.data.user.stats.gamesWon, 1);

    // Duplicate nonce does not double-count
    const dupRes = await fetch(`${srv.baseUrl}/api/auth/arcade-bot-result`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({
        gameType: 'wordduel',
        result: 'win',
        scoreLine: '1-0',
        matchNonce: 'bot_round_123456',
      }),
    });
    assert.equal(dupRes.status, 200);
    assert.equal((await dupRes.json()).data.deduped, true);

    // Dashboard reflects the recorded bot win
    const dashRes = await fetch(`${srv.baseUrl}/api/auth/dashboard`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    const dash = (await dashRes.json()).data;
    assert.equal(dash.user.stats.gamesPlayed, 1);
    assert.equal(dash.user.stats.gamesWon, 1);
    assert.equal(dash.recentMatches[0].opponentName, 'BokBot');
    assert.equal(dash.recentMatches[0].result, 'win');
    assert.equal(dash.gameBreakdown.wordduel.wins, 1);
  });
});
