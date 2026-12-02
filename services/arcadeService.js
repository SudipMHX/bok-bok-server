const crypto = require('crypto');

const ARCADE_GAMES = ['tictactoe', 'connect4', 'rps', 'wordduel'];
const MAX_ARCADE_TABLES = 500;
const TABLE_TTL_MS = 30 * 60 * 1000;

const WORD_BANK = [
  'APPLE', 'BEACH', 'BRAIN', 'BREAD', 'BRICK', 'CHAIR', 'CHESS', 'CLOUD',
  'COAST', 'CRANE', 'CROWN', 'DANCE', 'DREAM', 'DRIFT', 'EAGLE', 'EARTH',
  'FLAME', 'FLASH', 'FLOCK', 'FROST', 'GHOST', 'GIANT', 'GLASS', 'GRAPE',
  'HEART', 'HONEY', 'HOUSE', 'JELLY', 'JUICE', 'KNIGHT', 'LEMON', 'LIGHT',
  'LUCKY', 'MAGIC', 'MANGO', 'MAPLE', 'MUSIC', 'NIGHT', 'NOBLE', 'OCEAN',
  'OLIVE', 'PAINT', 'PANDA', 'PEARL', 'PIANO', 'PILOT', 'PIZZA', 'PLANT',
  'PLUMB', 'PRIDE', 'PULSE', 'QUEEN', 'QUEST', 'QUICK', 'RADIO', 'RIVER',
  'ROAST', 'ROBOT', 'ROYAL', 'SCALE', 'SHARK', 'SHINE', 'SMILE', 'SMOKE',
  'SNAKE', 'SOLAR', 'SPACE', 'SPARK', 'SPICE', 'STAGE', 'STEAM', 'STONE',
  'STORM', 'SUGAR', 'SWEET', 'TABLE', 'TIGER', 'TOAST', 'TOUCH', 'TOWER',
  'TRACE', 'TRAIN', 'TRICK', 'TULIP', 'VIVID', 'VOICE', 'WATCH', 'WATER',
  'WHALE', 'WHEAT', 'WORLD', 'ZEBRA',
].filter((w) => w.length === 5);

const TTT_LINES = [
  [0, 1, 2], [3, 4, 5], [6, 7, 8],
  [0, 3, 6], [1, 4, 7], [2, 5, 8],
  [0, 4, 8], [2, 4, 6],
];

function evaluateWordGuess(guess, target) {
  const result = Array(5).fill('absent');
  const remaining = {};

  for (let i = 0; i < 5; i += 1) {
    if (guess[i] === target[i]) {
      result[i] = 'correct';
    } else {
      remaining[target[i]] = (remaining[target[i]] || 0) + 1;
    }
  }

  for (let i = 0; i < 5; i += 1) {
    if (result[i] === 'correct') continue;
    const ch = guess[i];
    if (remaining[ch] > 0) {
      result[i] = 'present';
      remaining[ch] -= 1;
    }
  }

  return result;
}

function checkConnect4Win(board) {
  const rows = 6;
  const cols = 7;
  const dirs = [
    [0, 1],
    [1, 0],
    [1, 1],
    [-1, 1],
  ];

  for (let r = 0; r < rows; r += 1) {
    for (let c = 0; c < cols; c += 1) {
      const player = board[r][c];
      if (player === null) continue;
      for (const [dr, dc] of dirs) {
        const cells = [[r, c]];
        for (let step = 1; step < 4; step += 1) {
          const nr = r + dr * step;
          const nc = c + dc * step;
          if (nr < 0 || nr >= rows || nc < 0 || nc >= cols || board[nr][nc] !== player) {
            break;
          }
          cells.push([nr, nc]);
        }
        if (cells.length === 4) {
          return { winner: player, winningCells: cells };
        }
      }
    }
  }
  return null;
}

function createInitialGameState(gameType, startingTurn = 0) {
  switch (gameType) {
    case 'tictactoe':
      return {
        board: Array(9).fill(null),
        turn: startingTurn,
        winner: null,
        isDraw: false,
        winningLine: null,
      };
    case 'connect4':
      return {
        board: Array.from({ length: 6 }, () => Array(7).fill(null)),
        turn: startingTurn,
        winner: null,
        isDraw: false,
        winningCells: null,
      };
    case 'rps':
      return {
        round: 1,
        targetWins: 3,
        roundScores: [0, 0],
        picks: [null, null],
        lastRound: null,
        winner: null,
      };
    case 'wordduel': {
      const secretWord = WORD_BANK[Math.floor(Math.random() * WORD_BANK.length)];
      return {
        secretWord,
        maxAttempts: 6,
        guesses: [[], []],
        finishedPlayers: [false, false],
        winner: null,
        isDraw: false,
      };
    }
    default:
      throw new Error(`Unsupported gameType: ${gameType}`);
  }
}

function createArcadeManager() {
  const tables = new Map();

  function generateCode() {
    const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    for (let attempt = 0; attempt < 20; attempt += 1) {
      const bytes = crypto.randomBytes(6);
      let code = '';
      for (let i = 0; i < 6; i += 1) {
        code += alphabet[bytes[i] % alphabet.length];
      }
      if (!tables.has(code)) return code;
    }
    return crypto.randomBytes(4).toString('hex').toUpperCase();
  }

  function purgeExpiredTables() {
    const cutoff = Date.now() - TABLE_TTL_MS;
    for (const [code, table] of tables.entries()) {
      if (table.updatedAt < cutoff) {
        tables.delete(code);
      }
    }
  }

  function getTable(code) {
    purgeExpiredTables();
    return tables.get(code) || null;
  }

  function getTableSummary(code) {
    const table = getTable(code);
    if (!table) return null;
    return {
      code: table.code,
      gameType: table.gameType,
      status: table.status,
      isPrivate: table.isPrivate,
      playerCount: table.players.length,
      hostName: table.players[0]?.name || 'Player 1',
      createdAt: table.createdAt,
    };
  }

  function listPublicTables() {
    purgeExpiredTables();
    const out = [];
    for (const table of tables.values()) {
      if (!table.isPrivate && table.status === 'waiting' && table.players.length < 2) {
        out.push({
          code: table.code,
          gameType: table.gameType,
          hostName: table.players[0]?.name || 'Player 1',
          createdAt: table.createdAt,
        });
      }
    }
    return out.sort((a, b) => b.createdAt - a.createdAt).slice(0, 40);
  }

  function createTable({
    gameType,
    socketId = null,
    playerId = null,
    userId = null,
    playerName,
    isPrivate = false,
  }) {
    purgeExpiredTables();
    if (!ARCADE_GAMES.includes(gameType)) {
      return { ok: false, message: 'Unsupported game type.' };
    }
    if (tables.size >= MAX_ARCADE_TABLES) {
      return { ok: false, message: 'Arcade is at capacity right now. Try again shortly.' };
    }

    const code = generateCode();
    const now = Date.now();
    const table = {
      code,
      gameType,
      isPrivate: Boolean(isPrivate),
      status: 'waiting', // waiting | playing | finished
      players: [{ socketId, playerId, userId, name: playerName }],
      scores: [0, 0],
      starterIndex: 0,
      rematchVotes: new Set(),
      state: createInitialGameState(gameType, 0),
      createdAt: now,
      updatedAt: now,
      roundStartedAt: null,
    };
    tables.set(code, table);
    return { ok: true, table };
  }

  function joinTable({
    code,
    socketId = null,
    playerId = null,
    userId = null,
    playerName,
  }) {
    const table = tables.get(code);
    if (!table) {
      return { ok: false, message: 'Game table not found or expired.' };
    }
    const existingIdx = table.players.findIndex(
      (p) =>
        (socketId && p.socketId === socketId) ||
        (playerId && p.playerId && p.playerId === playerId)
    );
    if (existingIdx !== -1) {
      table.players[existingIdx].socketId = socketId;
      table.players[existingIdx].name = playerName;
      if (userId) table.players[existingIdx].userId = userId;
      table.updatedAt = Date.now();
      return { ok: true, table };
    }
    if (table.players.length >= 2) {
      return { ok: false, message: 'This game table is already full.' };
    }
    table.players.push({ socketId, playerId, userId, name: playerName });
    table.status = 'playing';
    table.updatedAt = Date.now();
    table.roundStartedAt = Date.now();
    return { ok: true, table };
  }

  function quickMatch({
    gameType,
    socketId = null,
    playerId = null,
    userId = null,
    playerName,
  }) {
    purgeExpiredTables();
    if (!ARCADE_GAMES.includes(gameType)) {
      return { ok: false, message: 'Unsupported game type.' };
    }
    for (const table of tables.values()) {
      if (
        !table.isPrivate &&
        table.status === 'waiting' &&
        table.gameType === gameType &&
        table.players.length === 1 &&
        !(socketId && table.players[0].socketId === socketId) &&
        !(playerId && table.players[0].playerId === playerId)
      ) {
        return joinTable({ code: table.code, socketId, playerId, userId, playerName });
      }
    }
    return createTable({ gameType, socketId, playerId, userId, playerName, isPrivate: false });
  }

  function applyMove({ code, socketId, move }) {
    const table = tables.get(code);
    if (!table) return { ok: false, message: 'Game table not found.' };
    if (table.status !== 'playing') {
      return { ok: false, message: 'Game is not currently active.' };
    }
    const playerIdx = table.players.findIndex((p) => p.socketId === socketId);
    if (playerIdx === -1) {
      return { ok: false, message: 'You are not a player at this table.' };
    }
    if (!move || typeof move !== 'object') {
      return { ok: false, message: 'Invalid move payload.' };
    }

    const { gameType, state } = table;
    table.updatedAt = Date.now();

    if (gameType === 'tictactoe') {
      if (state.turn !== playerIdx) {
        return { ok: false, message: 'Wait for your turn.' };
      }
      const cell = move.cell;
      if (!Number.isInteger(cell) || cell < 0 || cell > 8) {
        return { ok: false, message: 'Invalid cell index.' };
      }
      if (state.board[cell] !== null) {
        return { ok: false, message: 'Cell is already taken.' };
      }
      state.board[cell] = playerIdx;

      for (const line of TTT_LINES) {
        const [a, b, c] = line;
        if (
          state.board[a] !== null &&
          state.board[a] === state.board[b] &&
          state.board[a] === state.board[c]
        ) {
          state.winner = playerIdx;
          state.winningLine = line;
          table.status = 'finished';
          table.scores[playerIdx] += 1;
          return { ok: true, table };
        }
      }

      if (state.board.every((v) => v !== null)) {
        state.isDraw = true;
        table.status = 'finished';
        return { ok: true, table };
      }

      state.turn = playerIdx === 0 ? 1 : 0;
      return { ok: true, table };
    }

    if (gameType === 'connect4') {
      if (state.turn !== playerIdx) {
        return { ok: false, message: 'Wait for your turn.' };
      }
      const col = move.col;
      if (!Number.isInteger(col) || col < 0 || col > 6) {
        return { ok: false, message: 'Invalid column.' };
      }
      let targetRow = -1;
      for (let r = 5; r >= 0; r -= 1) {
        if (state.board[r][col] === null) {
          targetRow = r;
          break;
        }
      }
      if (targetRow === -1) {
        return { ok: false, message: 'Column is full.' };
      }
      state.board[targetRow][col] = playerIdx;

      const win = checkConnect4Win(state.board);
      if (win) {
        state.winner = win.winner;
        state.winningCells = win.winningCells;
        table.status = 'finished';
        table.scores[win.winner] += 1;
        return { ok: true, table };
      }

      if (state.board[0].every((v) => v !== null)) {
        state.isDraw = true;
        table.status = 'finished';
        return { ok: true, table };
      }

      state.turn = playerIdx === 0 ? 1 : 0;
      return { ok: true, table };
    }

    if (gameType === 'rps') {
      const choice = move.choice;
      if (!['rock', 'paper', 'scissors'].includes(choice)) {
        return { ok: false, message: 'Invalid choice.' };
      }
      if (state.picks[playerIdx] !== null) {
        return { ok: false, message: 'You already locked in for this round.' };
      }
      state.picks[playerIdx] = choice;

      if (state.picks[0] !== null && state.picks[1] !== null) {
        const [p0, p1] = state.picks;
        let roundWinner = null; // null = tie
        if (
          (p0 === 'rock' && p1 === 'scissors') ||
          (p0 === 'paper' && p1 === 'rock') ||
          (p0 === 'scissors' && p1 === 'paper')
        ) {
          roundWinner = 0;
          state.roundScores[0] += 1;
        } else if (p0 !== p1) {
          roundWinner = 1;
          state.roundScores[1] += 1;
        }

        state.lastRound = {
          round: state.round,
          picks: [p0, p1],
          winner: roundWinner,
        };
        state.picks = [null, null];

        if (state.roundScores[0] >= state.targetWins) {
          state.winner = 0;
          table.status = 'finished';
          table.scores[0] += 1;
        } else if (state.roundScores[1] >= state.targetWins) {
          state.winner = 1;
          table.status = 'finished';
          table.scores[1] += 1;
        } else {
          state.round += 1;
        }
      }
      return { ok: true, table };
    }

    if (gameType === 'wordduel') {
      if (state.finishedPlayers[playerIdx]) {
        return { ok: false, message: 'You have already finished this round.' };
      }
      const rawGuess = typeof move.guess === 'string' ? move.guess.trim().toUpperCase() : '';
      if (!/^[A-Z]{5}$/.test(rawGuess)) {
        return { ok: false, message: 'Guess must be exactly 5 letters (A–Z).' };
      }
      if (state.guesses[playerIdx].length >= state.maxAttempts) {
        return { ok: false, message: 'No guesses remaining.' };
      }

      const pattern = evaluateWordGuess(rawGuess, state.secretWord);
      state.guesses[playerIdx].push({ word: rawGuess, pattern });

      if (rawGuess === state.secretWord) {
        state.winner = playerIdx;
        state.finishedPlayers[0] = true;
        state.finishedPlayers[1] = true;
        table.status = 'finished';
        table.scores[playerIdx] += 1;
        return { ok: true, table };
      }

      if (state.guesses[playerIdx].length >= state.maxAttempts) {
        state.finishedPlayers[playerIdx] = true;
      }

      if (state.finishedPlayers[0] && state.finishedPlayers[1]) {
        state.isDraw = true;
        table.status = 'finished';
      }

      return { ok: true, table };
    }

    return { ok: false, message: 'Unsupported game type.' };
  }

  function requestRematch({ code, socketId }) {
    const table = tables.get(code);
    if (!table) return { ok: false, message: 'Game table not found.' };
    const playerIdx = table.players.findIndex((p) => p.socketId === socketId);
    if (playerIdx === -1) {
      return { ok: false, message: 'You are not a player at this table.' };
    }
    if (table.status !== 'finished') {
      return { ok: false, message: 'Current round is not finished yet.' };
    }
    if (table.players.length < 2) {
      return { ok: false, message: 'Waiting for an opponent.' };
    }

    table.rematchVotes.add(socketId);
    table.updatedAt = Date.now();

    if (table.rematchVotes.size >= 2) {
      table.rematchVotes.clear();
      table.starterIndex = table.starterIndex === 0 ? 1 : 0;
      table.state = createInitialGameState(table.gameType, table.starterIndex);
      table.status = 'playing';
      table.roundStartedAt = Date.now();
    }

    return { ok: true, table };
  }

  function removeSocket(socketId) {
    const affected = [];
    for (const [code, table] of tables.entries()) {
      const idx = table.players.findIndex((p) => p.socketId === socketId);
      if (idx === -1) continue;
      const [removed] = table.players.splice(idx, 1);
      table.rematchVotes.clear();
      if (table.players.length === 0) {
        tables.delete(code);
      } else {
        table.status = 'waiting';
        table.scores = [0, 0];
        table.starterIndex = 0;
        table.state = createInitialGameState(table.gameType, 0);
        table.updatedAt = Date.now();
        affected.push({ code, leftName: removed.name, table });
      }
    }
    return affected;
  }

  function leaveTable({ code, socketId }) {
    const table = tables.get(code);
    if (!table) return null;
    const idx = table.players.findIndex((p) => p.socketId === socketId);
    if (idx === -1) return null;
    const [removed] = table.players.splice(idx, 1);
    table.rematchVotes.clear();
    if (table.players.length === 0) {
      tables.delete(code);
      return { code, deleted: true, leftName: removed.name };
    }
    table.status = 'waiting';
    table.scores = [0, 0];
    table.starterIndex = 0;
    table.state = createInitialGameState(table.gameType, 0);
    table.updatedAt = Date.now();
    return { code, deleted: false, leftName: removed.name, table };
  }

  /**
   * Projects sanitized per-player view so hidden RPS choices and Word Duel secret
   * words/opponent letters are never leaked over the wire while a round is active.
   */
  function getClientView(table, viewerSocketId) {
    const yourIndex = table.players.findIndex((p) => p.socketId === viewerSocketId);
    const players = table.players.map((p, idx) => ({
      index: idx,
      name: p.name,
      isYou: idx === yourIndex,
    }));

    let publicState = table.state;
    if (table.gameType === 'rps') {
      publicState = {
        round: table.state.round,
        targetWins: table.state.targetWins,
        roundScores: [...table.state.roundScores],
        pickedFlags: [table.state.picks[0] !== null, table.state.picks[1] !== null],
        myPick: yourIndex !== -1 ? table.state.picks[yourIndex] : null,
        lastRound: table.state.lastRound,
        winner: table.state.winner,
      };
    } else if (table.gameType === 'wordduel') {
      const revealSecret = table.status === 'finished';
      publicState = {
        maxAttempts: table.state.maxAttempts,
        finishedPlayers: [...table.state.finishedPlayers],
        winner: table.state.winner,
        isDraw: table.state.isDraw,
        secretWord: revealSecret ? table.state.secretWord : null,
        guesses: table.state.guesses.map((list, idx) =>
          idx === yourIndex || revealSecret
            ? list
            : list.map((g) => ({ pattern: g.pattern }))
        ),
      };
    }

    return {
      code: table.code,
      gameType: table.gameType,
      isPrivate: table.isPrivate,
      status: table.status,
      players,
      yourIndex,
      scores: [...table.scores],
      rematchCount: table.rematchVotes.size,
      youVotedRematch: table.rematchVotes.has(viewerSocketId),
      state: publicState,
    };
  }

  function listAllTables() {
    purgeExpiredTables();
    const out = [];
    for (const table of tables.values()) {
      out.push({
        code: table.code,
        gameType: table.gameType,
        status: table.status,
        isPrivate: table.isPrivate,
        players: table.players.map((p, idx) => ({
          index: idx,
          name: p.name,
          userId: p.userId || null,
          isGuest: !p.userId,
        })),
        scores: [...table.scores],
        createdAt: table.createdAt,
        updatedAt: table.updatedAt,
      });
    }
    return out.sort((a, b) => b.updatedAt - a.updatedAt);
  }

  function forceCloseTable(code) {
    const table = tables.get(code);
    if (!table) return null;
    tables.delete(code);
    return table;
  }

  return {
    listPublicTables,
    listAllTables,
    forceCloseTable,
    getTable,
    getTableSummary,
    createTable,
    joinTable,
    quickMatch,
    applyMove,
    requestRematch,
    removeSocket,
    leaveTable,
    getClientView,
    purgeExpiredTables,
    _tables: tables,
  };
}

module.exports = {
  ARCADE_GAMES,
  WORD_BANK,
  evaluateWordGuess,
  createArcadeManager,
};
