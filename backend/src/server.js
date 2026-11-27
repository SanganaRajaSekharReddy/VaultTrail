import './config/env.js';
import app from './app.js';
import { closePool } from './config/db.js';

const PORT = Number(process.env.PORT) || 5000;

const server = app.listen(PORT, () => {
  console.log(`[VaultTrail API] Server listening on http://localhost:${PORT}`);
});

async function shutdown(signal) {
  console.log(`[VaultTrail API] Received ${signal}. Shutting down gracefully...`);
  server.close(async () => {
    try {
      await closePool();
    } finally {
      process.exit(0);
    }
  });
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
