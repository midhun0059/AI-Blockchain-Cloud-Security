import crypto from 'node:crypto';
import express from 'express';
import { authenticate, isAdminUser, requireRole } from '../middleware/auth.js';
import { realtimeBus } from '../services/realtimeBus.js';

export function createDevicesRouter(db) {
  const router = express.Router();

  router.get('/', authenticate, async (req, res, next) => {
    try {
      const { reputation, search } = req.query;
      const devices = await db.listDevices({
        userId: isAdminUser(req.user) ? undefined : req.user.id,
        reputation,
        search,
      });
      res.json({ devices });
    } catch (err) {
      next(err);
    }
  });

  router.get('/:deviceId', authenticate, async (req, res, next) => {
    try {
      const device = await db.findDevice(req.params.deviceId);
      if (!device) {
        return res.status(404).json({ error: 'Device not found' });
      }
      if (!isAdminUser(req.user) && device.userId !== req.user.id) {
        return res.status(403).json({ error: 'Insufficient permissions to view this device' });
      }
      const events = await db.listEvents({ deviceId: device.deviceId, limit: 100 });
      const scopedEvents = isAdminUser(req.user)
        ? events
        : events.filter(
            (ev) =>
              ev.userId === req.user.id ||
              String(ev.username || '').toLowerCase() === String(req.user.email || '').toLowerCase()
          );
      return res.json({ device, events: scopedEvents });
    } catch (err) {
      return next(err);
    }
  });

  router.post('/:deviceId/trust', authenticate, requireRole('admin'), async (req, res, next) => {
    try {
      const existing = await db.findDevice(req.params.deviceId);
      if (!existing) {
        return res.status(404).json({ error: 'Device not found' });
      }
      const updated = await db.upsertDevice({
        ...existing,
        recognized: true,
        reputation: 'TRUSTED',
      });
      await db.createAdminAuditLog({
        id: `adm_${crypto.randomUUID().slice(0, 8)}`,
        adminId: req.user.id,
        adminEmail: req.user.email,
        action: 'TRUST_DEVICE',
        target: existing.deviceId,
        details: `Marked device ${existing.label} as TRUSTED`,
        createdAt: new Date().toISOString(),
      });
      realtimeBus.broadcast('security_update', {
        kind: 'device_trusted',
        deviceId: existing.deviceId,
        userId: existing.userId || null,
      });
      return res.json({ device: updated });
    } catch (err) {
      return next(err);
    }
  });

  return router;
}
