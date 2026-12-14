import express from 'express';
import { authenticate, isAdminUser, isOwnedByUser } from '../middleware/auth.js';
import { realtimeBus } from '../services/realtimeBus.js';

export function createAlertsRouter(db) {
  const router = express.Router();

  router.get('/', authenticate, async (req, res, next) => {
    try {
      const { severity, status, limit } = req.query;
      const requestedLimit = limit ? Math.min(Number(limit), 250) : 150;
      const alerts = await db.listAlerts({
        severity,
        status,
        limit: isAdminUser(req.user) ? requestedLimit : 250,
      });
      const scoped = isAdminUser(req.user)
        ? alerts
        : alerts.filter((a) => isOwnedByUser(a, req.user)).slice(0, requestedLimit);
      res.json({ alerts: scoped });
    } catch (err) {
      next(err);
    }
  });

  router.patch('/:id/acknowledge', authenticate, async (req, res, next) => {
    try {
      const existing = await db.findAlertById(req.params.id);
      if (!existing) {
        return res.status(404).json({ error: 'Alert not found' });
      }
      if (!isAdminUser(req.user) && !isOwnedByUser(existing, req.user)) {
        return res.status(403).json({ error: 'Insufficient permissions to modify this alert' });
      }
      const updated = await db.updateAlert(existing.id, {
        status: 'ACKNOWLEDGED',
        acknowledgedBy: req.user.email,
      });
      realtimeBus.broadcast('security_update', {
        kind: 'alert_acknowledged',
        alertId: existing.id,
        username: existing.username || null,
      });
      return res.json({ alert: updated });
    } catch (err) {
      return next(err);
    }
  });

  router.patch('/:id/resolve', authenticate, async (req, res, next) => {
    try {
      const existing = await db.findAlertById(req.params.id);
      if (!existing) {
        return res.status(404).json({ error: 'Alert not found' });
      }
      if (!isAdminUser(req.user) && !isOwnedByUser(existing, req.user)) {
        return res.status(403).json({ error: 'Insufficient permissions to modify this alert' });
      }
      const updated = await db.updateAlert(existing.id, {
        status: 'RESOLVED',
        acknowledgedBy: existing.acknowledgedBy || req.user.email,
        resolvedBy: req.user.email,
      });
      realtimeBus.broadcast('security_update', {
        kind: 'alert_resolved',
        alertId: existing.id,
        username: existing.username || null,
      });
      return res.json({ alert: updated });
    } catch (err) {
      return next(err);
    }
  });

  return router;
}
