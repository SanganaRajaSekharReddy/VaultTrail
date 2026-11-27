import { Router } from 'express';
import { testDatabaseConnection } from '../config/db.js';

/**
 * Creates health-check routes for API and database availability.
 */
export function createHealthRouter({ checkDbConnection = testDatabaseConnection } = {}) {
  const router = Router();

  // Phase 1 API health-check endpoint (non-sensitive operational metadata only)
  router.get('/', (_req, res) => {
    res.status(200).json({
      status: 'ok',
      service: 'VaultTrail API',
      version: '0.1.0',
      environment: process.env.NODE_ENV || 'development',
      timestamp: new Date().toISOString(),
      uptimeSeconds: Math.floor(process.uptime()),
    });
  });

  // Phase 2A database connectivity check using `SELECT 1`
  router.get('/db', async (_req, res) => {
    const timestamp = new Date().toISOString();

    try {
      const result = await checkDbConnection();
      return res.status(200).json({
        status: 'ok',
        database: 'connected',
        latencyMs: typeof result?.latencyMs === 'number' ? result.latencyMs : undefined,
        timestamp,
      });
    } catch (err) {
      // Log only a generic error code server-side; never expose raw DB errors or credentials.
      const safeCode = err?.code || 'DB_UNAVAILABLE';
      console.error(`[VaultTrail DB] Health check failed (${safeCode})`);

      return res.status(503).json({
        status: 'error',
        database: 'unavailable',
        message: 'Database connection unavailable',
        timestamp,
      });
    }
  });

  return router;
}
