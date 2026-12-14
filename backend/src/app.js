import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import { config } from './config.js';
import { errorHandler } from './middleware/errorHandler.js';
import { createRateLimiter } from './middleware/rateLimiter.js';
import { createAuthRouter } from './routes/auth.js';
import { createDashboardRouter } from './routes/dashboard.js';
import { createEventsRouter } from './routes/events.js';
import { createIpsRouter } from './routes/ips.js';
import { createAlertsRouter } from './routes/alerts.js';
import { createBlockchainRouter } from './routes/blockchain.js';
import { createAdminRouter } from './routes/admin.js';
import { createDevicesRouter } from './routes/devices.js';
import { createZeroTrustRouter } from './routes/zerotrust.js';
import { createUploadsRouter } from './routes/uploads.js';
import { createCloudRouter } from './routes/cloud.js';
import { createStreamRouter } from './routes/stream.js';

export function createApp(db, blockchainService, options = {}) {
  const app = express();

  if (config.trustProxy) {
    app.set('trust proxy', 1);
  }

  app.use(
    helmet({
      contentSecurityPolicy: false,
    })
  );
  app.use(cors());
  app.use(express.json({ limit: '4mb' }));

  // Serve frontend static assets & SPA routes without API rate limiting
  const serveStatic = options.serveStatic !== false;
  if (serveStatic && fs.existsSync(config.frontendDistDir)) {
    app.use(express.static(config.frontendDistDir));
  }

  // Apply tiered rate limiting strictly to /api routes
  app.use('/api', createRateLimiter(db, options.rateLimit));

  app.get('/api/health', async (_req, res) => {
    let chain = null;
    try {
      chain = await blockchainService.getStatus();
    } catch {
      chain = { contractName: 'SecureXAuditLog', error: 'Not initialized' };
    }
    res.json({
      status: 'ok',
      service: 'AI & Blockchain-Enabled Adaptive Security Framework for Secure Cloud Applications',
      timestamp: new Date().toISOString(),
      storage: db.getMeta(),
      blockchain: chain,
    });
  });

  app.use('/api/auth', createAuthRouter(db, blockchainService));
  app.use('/api/dashboard', createDashboardRouter(db, blockchainService));
  app.use('/api/events', createEventsRouter(db, blockchainService));
  app.use('/api/ips', createIpsRouter(db));
  app.use('/api/devices', createDevicesRouter(db));
  app.use('/api/zerotrust', createZeroTrustRouter(db, blockchainService));
  app.use('/api/uploads', createUploadsRouter(db, blockchainService));
  app.use('/api/cloud', createCloudRouter(db, blockchainService));
  app.use('/api/alerts', createAlertsRouter(db));
  app.use('/api/blockchain', createBlockchainRouter(db, blockchainService));
  app.use('/api/admin', createAdminRouter(db, blockchainService));
  app.use('/api/stream', createStreamRouter());

  if (serveStatic && fs.existsSync(config.frontendDistDir)) {
    app.get(/^(?!\/api).*/, (_req, res) => {
      res.sendFile(path.join(config.frontendDistDir, 'index.html'));
    });
  }

  app.use(errorHandler);
  return app;
}
