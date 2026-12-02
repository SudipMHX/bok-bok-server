require('dotenv').config();
const mongoose = require('mongoose');
const { validateEnv } = require('./utils/env');
const { createServerApp } = require('./app');
const { startCleanupJob } = require('./utils/cleanup');
const { logSecurityEvent } = require('./utils/securityLogger');
const { ensureSeedAdmin } = require('./utils/seedAdmin');

let config;
try {
  config = validateEnv(process.env);
} catch (err) {
  logSecurityEvent({
    level: 'error',
    category: 'startup',
    event: 'ENV_VALIDATION_FAILED',
    detail: err.message,
  });
  process.exit(1);
}

// Defense-in-depth against MongoDB operator injection in query filters
mongoose.set('sanitizeFilter', true);

const { server, io } = createServerApp(config);
let cleanupHandle = null;

// Global Error Guards
process.on('unhandledRejection', (reason) => {
  logSecurityEvent({
    level: 'error',
    category: 'process',
    event: 'UNHANDLED_REJECTION',
    detail: reason instanceof Error ? reason.message : String(reason),
  });
});

process.on('uncaughtException', (err) => {
  logSecurityEvent({
    level: 'error',
    category: 'process',
    event: 'UNCAUGHT_EXCEPTION',
    detail: err.message,
  });
  if (err.code === 'ERR_USE_AFTER_CLOSE' || err.code === 'ECONNRESET') return;
  process.exit(1);
});

async function shutdown(signal) {
  logSecurityEvent({
    level: 'info',
    category: 'lifecycle',
    event: 'GRACEFUL_SHUTDOWN',
    detail: signal,
  });
  if (cleanupHandle?.stop) cleanupHandle.stop();
  io.close();
  server.close(async () => {
    try {
      await mongoose.connection.close();
    } catch {
      // ignore close errors during shutdown
    }
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 5000).unref();
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

mongoose
  .connect(config.mongoUri, {
    maxPoolSize: 20,
    minPoolSize: 2,
    serverSelectionTimeoutMS: 5000,
    socketTimeoutMS: 20_000,
  })
  .then(async () => {
    logSecurityEvent({
      level: 'info',
      category: 'database',
      event: 'MONGODB_CONNECTED',
    });
    await ensureSeedAdmin({ seedAnalytics: false }).catch((err) => {
      logSecurityEvent({
        level: 'warn',
        category: 'startup',
        event: 'ADMIN_SEED_WARNING',
        detail: err?.message || 'Unable to verify seed admin',
      });
    });
    cleanupHandle = await startCleanupJob(60_000, io);
    server.listen(config.port, '0.0.0.0', () => {
      logSecurityEvent({
        level: 'info',
        category: 'startup',
        event: 'SERVER_LISTENING',
        detail: `port ${config.port}`,
      });
    });
  })
  .catch((err) => {
    logSecurityEvent({
      level: 'error',
      category: 'database',
      event: 'MONGODB_CONNECTION_FAILED',
      detail: err.message,
    });
    process.exit(1);
  });
