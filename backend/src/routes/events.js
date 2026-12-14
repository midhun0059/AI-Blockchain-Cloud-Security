import express from 'express';
import { authenticate, isAdminUser, isOwnedByUser } from '../middleware/auth.js';
import { ingestSecurityEvent } from '../services/adaptiveEngine.js';

export function createEventsRouter(db, blockchainService) {
  const router = express.Router();

  router.get('/', authenticate, async (req, res, next) => {
    try {
      const { severity, classification, ip, verified, search, limit } = req.query;
      const requestedLimit = limit ? Math.min(Number(limit), 300) : 150;
      const events = await db.listEvents({
        severity,
        classification,
        ip,
        verified,
        search,
        limit: isAdminUser(req.user) ? requestedLimit : 300,
      });
      const scoped = isAdminUser(req.user)
        ? events
        : events.filter((ev) => isOwnedByUser(ev, req.user)).slice(0, requestedLimit);
      res.json({ events: scoped });
    } catch (err) {
      next(err);
    }
  });

  router.get('/:id', authenticate, async (req, res, next) => {
    try {
      const event = await db.findEventById(req.params.id);
      if (!event) {
        return res.status(404).json({ error: 'Security event not found' });
      }
      if (!isAdminUser(req.user) && !isOwnedByUser(event, req.user)) {
        return res.status(403).json({ error: 'Insufficient permissions to access this security event' });
      }
      const [alert, ipRecord] = await Promise.all([
        event.alertId ? db.findAlertById(event.alertId) : null,
        db.findIp(event.sourceIp),
      ]);
      return res.json({ event, alert, ipRecord });
    } catch (err) {
      return next(err);
    }
  });

  router.post('/ingest', authenticate, async (req, res, next) => {
    try {
      const payload = { ...(req.body || {}) };
      if (!isAdminUser(req.user)) {
        const targetEmail = String(payload.username || '').trim().toLowerCase();
        const myEmail = String(req.user.email || '').trim().toLowerCase();
        if (targetEmail && targetEmail !== myEmail) {
          return res.status(403).json({
            error: 'Normal users may only run AI analysis for their own account',
          });
        }
        if (payload.userId && payload.userId !== req.user.id) {
          return res.status(403).json({
            error: 'Normal users may only run AI analysis for their own account',
          });
        }
        payload.userId = req.user.id;
        payload.username = req.user.email;
      }

      const sourceIp = String(payload.sourceIp || payload.source_ip || '').trim();
      if (sourceIp) {
        const ipRec = await db.findIp(sourceIp);
        if (ipRec?.blocked && !payload.ignoreBlockForSimulation) {
          return res.status(403).json({
            error: `Source IP ${sourceIp} is currently blocked at application level (${ipRec.blockReason || 'admin block'})`,
            blocked: true,
          });
        }
      }

      const result = await ingestSecurityEvent(db, blockchainService, payload);
      return res.status(201).json(result);
    } catch (err) {
      return next(err);
    }
  });

  return router;
}
