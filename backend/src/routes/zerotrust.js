import express from 'express';
import { authenticate, isAdminUser, isOwnedByUser } from '../middleware/auth.js';
import { ingestSecurityEvent } from '../services/adaptiveEngine.js';

export function createZeroTrustRouter(db, blockchainService) {
  const router = express.Router();

  router.get('/decisions', authenticate, async (req, res, next) => {
    try {
      const { decision, limit } = req.query;
      const requestedLimit = limit ? Math.min(Number(limit), 200) : 100;
      const decisions = await db.listZeroTrustDecisions({
        decision,
        limit: isAdminUser(req.user) ? requestedLimit : 200,
      });
      const scoped = isAdminUser(req.user)
        ? decisions
        : decisions.filter((d) => isOwnedByUser(d, req.user)).slice(0, requestedLimit);
      res.json({ decisions: scoped });
    } catch (err) {
      next(err);
    }
  });

  router.post('/evaluate', authenticate, async (req, res, next) => {
    try {
      await db.expireOutdatedResponses();
      const payload = { ...(req.body || {}) };
      const admin = isAdminUser(req.user);

      if (!admin) {
        const requestedEmail = String(payload.username || '').trim().toLowerCase();
        const ownEmail = String(req.user.email || '').trim().toLowerCase();
        if (requestedEmail && requestedEmail !== ownEmail) {
          return res.status(403).json({
            error: 'Normal users may only evaluate Zero Trust access for their own account',
          });
        }
        if (payload.userId && payload.userId !== req.user.id) {
          return res.status(403).json({
            error: 'Normal users may only evaluate Zero Trust access for their own account',
          });
        }
      }

      const targetUsername = admin ? payload.username || req.user.email : req.user.email;
      const isSelfAdminEval =
        admin &&
        String(targetUsername).trim().toLowerCase() === String(req.user.email).trim().toLowerCase() &&
        !payload.enforceSelfRestrict;

      const result = await ingestSecurityEvent(db, blockchainService, {
        ...payload,
        userId: admin ? payload.userId || (payload.username ? null : req.user.id) : req.user.id,
        username: targetUsername,
        authenticated: true,
        selfSimulation: isSelfAdminEval,
        eventType: payload.eventType || 'SUSPICIOUS_ACCESS_PATTERN',
      });
      res.status(201).json({
        decision: result.zeroTrust,
        event: result.event,
        device: result.device,
        alert: result.alert,
      });
    } catch (err) {
      next(err);
    }
  });

  return router;
}
