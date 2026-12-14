import express from 'express';
import jwt from 'jsonwebtoken';
import { config } from '../config.js';
import { normalizeRole } from '../middleware/auth.js';
import { realtimeBus } from '../services/realtimeBus.js';

export function createStreamRouter() {
  const router = express.Router();

  router.get('/', (req, res) => {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ')
      ? header.slice(7).trim()
      : String(req.query.token || '').trim();

    if (!token) {
      return res.status(401).json({ error: 'Authentication token required for real-time stream' });
    }

    let payload;
    try {
      payload = jwt.verify(token, config.jwtSecret);
    } catch {
      return res.status(401).json({ error: 'Invalid or expired stream token' });
    }

    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();

    res.write(`event: connected\ndata: ${JSON.stringify({ status: 'live', timestamp: new Date().toISOString() })}\n\n`);
    realtimeBus.addClient(res, {
      id: payload.sub,
      email: payload.email,
      role: normalizeRole(payload.role),
    });
  });

  return router;
}
