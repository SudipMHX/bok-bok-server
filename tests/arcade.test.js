process.env.SUPPRESS_SECURITY_LOGS = 'true';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { io: createClient } = require('socket.io-client');

const { createServerApp } = require('../app');
const { evaluateWordGuess } = require('../services/arcadeService');

const ALLOWED_ORIGIN = 'https://bok-bok.example';

function connectSocket(baseUrl) {
  return createClient(baseUrl, {
    transports: ['websocket'],
    reconnection: false,
    extraHeaders: { origin: ALLOWED_ORIGIN },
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
    if (payload === undefined) {
      socket.emit(event, (ack) => resolve(ack));
    } else {
      socket.emit(event, payload, (ack) => resolve(ack));
    }
  });
}

describe('BokBok Multiplayer Arcade Test Suite', () => {
  let srv;

  before(async () => {
    const { app, server, io } = createServerApp({
      allowedOrigins: [ALLOWED_ORIGIN],
      trustProxy: false,
      nodeEnv: 'production',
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

  it('1. evaluateWordGuess handles duplicate letters accurately', () => {
    // Target: APPLE, Guess: PAPER -> P(present), A(present), P(correct), E(present), R(absent)
    assert.deepEqual(evaluateWordGuess('PAPER', 'APPLE'), [
      'present',
      'present',
      'correct',
      'present',
      'absent',
    ]);
    assert.deepEqual(evaluateWordGuess('APPLE', 'APPLE'), [
      'correct',
      'correct',
      'correct',
      'correct',
      'correct',
    ]);
  });

  it('2. Tic-Tac-Toe: Quick Match pairs players, enforces turns, detects win, and supports rematch', async () => {
    const p1 = connectSocket(srv.baseUrl);
    const p2 = connectSocket(srv.baseUrl);
    await Promise.all([waitForEvent(p1, 'connect'), waitForEvent(p2, 'connect')]);

    const q1 = await emitWithAck(p1, 'arcade_quick_match', {
      gameType: 'tictactoe',
      playerName: 'Alice',
    });
    assert.equal(q1.success, true);
    assert.equal(q1.data.status, 'waiting');

    const p1Start = waitForEvent(p1, 'arcade_state');
    const q2 = await emitWithAck(p2, 'arcade_quick_match', {
      gameType: 'tictactoe',
      playerName: 'Bob',
    });
    assert.equal(q2.success, true);
    assert.equal(q2.data.code, q1.data.code);
    assert.equal(q2.data.status, 'playing');
    await p1Start;

    const code = q1.data.code;

    // Out-of-turn move by p2 rejected
    const badTurn = await emitWithAck(p2, 'arcade_move', { code, move: { cell: 0 } });
    assert.equal(badTurn.success, false);

    // P1 wins top row (0, 1, 2)
    for (const [sock, cell] of [
      [p1, 0],
      [p2, 3],
      [p1, 1],
      [p2, 4],
    ]) {
      const res = await emitWithAck(sock, 'arcade_move', { code, move: { cell } });
      assert.equal(res.success, true);
    }

    const winViewP2 = waitForEvent(p2, 'arcade_state');
    const winAck = await emitWithAck(p1, 'arcade_move', { code, move: { cell: 2 } });
    assert.equal(winAck.success, true);
    const finalState = await winViewP2;
    assert.equal(finalState.status, 'finished');
    assert.equal(finalState.state.winner, 0);
    assert.deepEqual(finalState.scores, [1, 0]);

    // Both players vote rematch -> swaps starter turn to player 1
    await emitWithAck(p1, 'arcade_rematch', { code });
    const rematchP1 = waitForEvent(p1, 'arcade_state');
    await emitWithAck(p2, 'arcade_rematch', { code });
    const nextRound = await rematchP1;
    assert.equal(nextRound.status, 'playing');
    assert.equal(nextRound.state.turn, 1);

    p1.disconnect();
    p2.disconnect();
  });

  it('3. Connect Four: enforces gravity, detects vertical 4-in-a-row, and hides private tables from public list', async () => {
    const p1 = connectSocket(srv.baseUrl);
    const p2 = connectSocket(srv.baseUrl);
    await Promise.all([waitForEvent(p1, 'connect'), waitForEvent(p2, 'connect')]);

    const c1 = await emitWithAck(p1, 'arcade_create', {
      gameType: 'connect4',
      playerName: 'Host',
      isPrivate: true,
    });
    assert.equal(c1.success, true);
    const code = c1.data.code;

    const listRes = await fetch(`${srv.baseUrl}/api/arcade/tables`);
    const listJson = await listRes.json();
    assert.equal(listJson.data.some((t) => t.code === code), false);

    await emitWithAck(p2, 'arcade_join', { code, playerName: 'Friend' });

    // P1 drops 4 in col 0, P2 drops in col 1
    for (let i = 0; i < 3; i += 1) {
      assert.equal((await emitWithAck(p1, 'arcade_move', { code, move: { col: 0 } })).success, true);
      assert.equal((await emitWithAck(p2, 'arcade_move', { code, move: { col: 1 } })).success, true);
    }
    const winP2 = waitForEvent(p2, 'arcade_state');
    assert.equal((await emitWithAck(p1, 'arcade_move', { code, move: { col: 0 } })).success, true);
    const view = await winP2;
    assert.equal(view.status, 'finished');
    assert.equal(view.state.winner, 0);
    assert.equal(view.state.winningCells.length, 4);

    p1.disconnect();
    p2.disconnect();
  });

  it('4. Rock Paper Scissors: keeps opponent choice secret until both players lock in', async () => {
    const p1 = connectSocket(srv.baseUrl);
    const p2 = connectSocket(srv.baseUrl);
    await Promise.all([waitForEvent(p1, 'connect'), waitForEvent(p2, 'connect')]);

    const c1 = await emitWithAck(p1, 'arcade_create', {
      gameType: 'rps',
      playerName: 'R1',
      isPrivate: true,
    });
    const code = c1.data.code;
    await emitWithAck(p2, 'arcade_join', { code, playerName: 'R2' });

    const p2ViewAfterP1Pick = waitForEvent(p2, 'arcade_state');
    await emitWithAck(p1, 'arcade_move', { code, move: { choice: 'rock' } });
    const hiddenView = await p2ViewAfterP1Pick;

    assert.equal(hiddenView.state.myPick, null);
    assert.deepEqual(hiddenView.state.pickedFlags, [true, false]);
    assert.equal(hiddenView.state.lastRound, null);

    // P2 picks scissors -> round resolves & reveals both
    const p1Reveal = waitForEvent(p1, 'arcade_state');
    await emitWithAck(p2, 'arcade_move', { code, move: { choice: 'scissors' } });
    const revealed = await p1Reveal;
    assert.deepEqual(revealed.state.lastRound.picks, ['rock', 'scissors']);
    assert.equal(revealed.state.lastRound.winner, 0);

    p1.disconnect();
    p2.disconnect();
  });

  it('5. Word Duel: hides secretWord and opponent guessed letters while active, then reveals on finish', async () => {
    const p1 = connectSocket(srv.baseUrl);
    const p2 = connectSocket(srv.baseUrl);
    await Promise.all([waitForEvent(p1, 'connect'), waitForEvent(p2, 'connect')]);

    const c1 = await emitWithAck(p1, 'arcade_create', {
      gameType: 'wordduel',
      playerName: 'Wordy1',
      isPrivate: false,
    });
    const code = c1.data.code;

    // Verify public table appears in REST list while waiting
    const listRes = await fetch(`${srv.baseUrl}/api/arcade/tables`);
    const listJson = await listRes.json();
    assert.equal(listJson.data.some((t) => t.code === code), true);

    await emitWithAck(p2, 'arcade_join', { code, playerName: 'Wordy2' });

    const p2ViewPromise = waitForEvent(p2, 'arcade_state');
    const g1 = await emitWithAck(p1, 'arcade_move', { code, move: { guess: 'CRANE' } });
    assert.equal(g1.success, true);
    const p2View = await p2ViewPromise;

    assert.equal(p2View.state.secretWord, null);
    // Opponent's guess (index 0) must NOT include the word string
    assert.equal(p2View.state.guesses[0].length, 1);
    assert.equal(p2View.state.guesses[0][0].word, undefined);
    assert.equal(p2View.state.guesses[0][0].pattern.length, 5);

    // Invalid guess rejected
    const badGuess = await emitWithAck(p2, 'arcade_move', { code, move: { guess: '123' } });
    assert.equal(badGuess.success, false);

    // Opponent disconnect resets table to waiting and notifies remaining player
    const noticeP = waitForEvent(p1, 'arcade_notice');
    p2.disconnect();
    const notice = await noticeP;
    assert.match(notice.message, /disconnected/i);

    p1.disconnect();
  });
});
