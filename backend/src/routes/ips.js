import crypto from 'node:crypto';
import express from 'express';
import { authenticate, isAdminUser, isOwnedByUser, requireRole } from '../middleware/auth.js';
import { realtimeBus } from '../services/realtimeBus.js';

export function createIpsRouter(db) {
  const router = express.Router();

  router.get('/', authenticate, async (req, res, next) => {
    try {
      await db.expireOutdatedResponses();
      const { search, reputation, blocked } = req.query;
      const ips = await db.listIps({ search, reputation, blocked });
      if (isAdminUser(req.user)) {
        return res.json({ ips });
      }
      const userEvents = (await db.listEvents({ limit: 300 })).filter((e) => isOwnedByUser(e, req.user));
      const userIpSet = new Set(userEvents.map((e) => e.sourceIp).filter(Boolean));
      return res.json({ ips: ips.filter((item) => userIpSet.has(item.ip)) });
    } catch (err) {
      return next(err);
    }
  });

  router.get('/:ip', authenticate, async (req, res, next) => {
    try {
      await db.expireOutdatedResponses();
      const ip = decodeURIComponent(req.params.ip);
      const [record, events] = await Promise.all([
        db.findIp(ip),
        db.listEvents({ ip, limit: 100 }),
      ]);
      if (!record) {
        return res.status(404).json({ error: 'IP address record not found' });
      }
      if (isAdminUser(req.user)) {
        return res.json({ ipRecord: record, events });
      }
      const userEvents = events.filter((e) => isOwnedByUser(e, req.user));
      if (userEvents.length === 0) {
        return res.status(403).json({ error: 'Insufficient permissions to inspect this IP address' });
      }
      return res.json({ ipRecord: record, events: userEvents });
    } catch (err) {
      return next(err);
    }
  });

  router.post('/:ip/block', authenticate, requireRole('admin'), async (req, res, next) => {
    try {
      const ip = decodeURIComponent(req.params.ip);
      const { reason } = req.body || {};
      const existing = await db.findIp(ip);
      const updated = await db.upsertIp({
        ip,
        eventCount: existing?.eventCount || 0,
        suspiciousCount: existing?.suspiciousCount || 0,
        maxRiskScore: existing?.maxRiskScore || 0,
        lastRiskScore: existing?.lastRiskScore || 0,
        reputation: 'MALICIOUS',
        blocked: true,
        temporaryRestrictedUntil: existing?.temporaryRestrictedUntil || null,
        blockReason: reason || `Blocked by admin ${req.user.email}`,
        lastSeen: existing?.lastSeen || new Date().toISOString(),
      });

      await db.createAdminAuditLog({
        id: `adm_${crypto.randomUUID().slice(0, 8)}`,
        adminId: req.user.id,
        adminEmail: req.user.email,
        action: 'BLOCK_IP',
        target: ip,
        details: updated.blockReason,
        createdAt: new Date().toISOString(),
      });
      realtimeBus.broadcast('security_update', { kind: 'ip_blocked', ip });

      return res.json({ ipRecord: updated });
    } catch (err) {
      return next(err);
    }
  });

  router.post('/:ip/unblock', authenticate, requireRole('admin'), async (req, res, next) => {
    try {
      const ip = decodeURIComponent(req.params.ip);
      const existing = await db.findIp(ip);
      if (!existing) {
        return res.status(404).json({ error: 'IP address record not found' });
      }
      const nextRep = existing.suspiciousCount > 0 ? 'SUSPICIOUS' : 'NEUTRAL';
      const updated = await db.upsertIp({
        ...existing,
        blocked: false,
        temporaryRestrictedUntil: null,
        reputation: nextRep,
        blockReason: `Unblocked by admin ${req.user.email}`,
      });

      await db.createAdminAuditLog({
        id: `adm_${crypto.randomUUID().slice(0, 8)}`,
        adminId: req.user.id,
        adminEmail: req.user.email,
        action: 'UNBLOCK_IP',
        target: ip,
        details: `Cleared IP restriction for ${ip}`,
        createdAt: new Date().toISOString(),
      });
      realtimeBus.broadcast('security_update', { kind: 'ip_unblocked', ip });

      return res.json({ ipRecord: updated });
    } catch (err) {
      return next(err);
    }
  });

  return router;
}
