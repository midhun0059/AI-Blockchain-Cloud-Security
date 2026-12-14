import express from 'express';
import { authenticate, isAdminUser, isOwnedByUser } from '../middleware/auth.js';
import { computeEventSha256 } from '../services/blockchainService.js';

export function createBlockchainRouter(db, blockchainService) {
  const router = express.Router();

  router.get('/status', authenticate, async (_req, res, next) => {
    try {
      const status = await blockchainService.getStatus();
      res.json({ status });
    } catch (err) {
      next(err);
    }
  });

  router.get('/records', authenticate, async (req, res, next) => {
    try {
      const admin = isAdminUser(req.user);
      const [status, allEvents, allAlerts, allZtDecisions] = await Promise.all([
        blockchainService.getStatus(),
        db.listEvents({ limit: 150 }),
        db.listAlerts({ limit: 150 }),
        db.listZeroTrustDecisions({ limit: 150 }),
      ]);

      const events = admin ? allEvents : allEvents.filter((e) => isOwnedByUser(e, req.user));
      const alerts = admin ? allAlerts : allAlerts.filter((a) => isOwnedByUser(a, req.user));
      const ztDecisions = admin
        ? allZtDecisions
        : allZtDecisions.filter((z) => isOwnedByUser(z, req.user));

      const onChainRecords = [
        ...events
          .filter((e) => e.txHash)
          .map((e) => ({
            recordType: 'SECURITY_EVENT',
            recordId: e.id,
            summary: `${e.threatClassification} (${e.severity}, risk ${e.riskScore})`,
            hash: e.eventHash,
            txHash: e.txHash,
            blockNumber: e.blockNumber,
            verified: e.blockchainVerified,
            status: e.blockchainStatus,
            timestamp: e.timestamp,
          })),
        ...alerts
          .filter((a) => a.txHash)
          .map((a) => ({
            recordType: 'CRITICAL_ALERT',
            recordId: a.id,
            summary: a.title,
            hash: null,
            txHash: a.txHash,
            blockNumber: a.blockNumber,
            verified: true,
            status: 'VERIFIED_ON_CHAIN',
            timestamp: a.createdAt,
          })),
        ...ztDecisions
          .filter((z) => z.txHash)
          .map((z) => ({
            recordType: 'ZERO_TRUST_DECISION',
            recordId: z.id,
            summary: `${z.decision}: ${z.sourceIp} (${z.username || 'anonymous'})`,
            hash: null,
            txHash: z.txHash,
            blockNumber: z.blockNumber,
            verified: true,
            status: 'VERIFIED_ON_CHAIN',
            timestamp: z.createdAt,
          })),
      ].sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));

      res.json({ status, records: onChainRecords });
    } catch (err) {
      next(err);
    }
  });

  router.post('/verify/:eventId', authenticate, async (req, res, next) => {
    try {
      const ev = await db.findEventById(req.params.eventId);
      if (!ev) {
        return res.status(404).json({ error: 'Security event not found' });
      }
      if (!isAdminUser(req.user) && !isOwnedByUser(ev, req.user)) {
        return res.status(403).json({ error: 'Insufficient permissions to verify this security event' });
      }

      const { simulatedTamperRiskScore } = req.body || {};
      if (simulatedTamperRiskScore !== undefined) {
        const tamperedView = { ...ev, riskScore: Number(simulatedTamperRiskScore) };
        const result = await blockchainService.verifyEvent(tamperedView);
        return res.json({ verification: result, simulatedTamperTest: true });
      }

      const verification = await blockchainService.verifyEvent(ev);
      const updatedEvent = await db.updateEventVerification(ev.id, {
        blockchainVerified: verification.verified,
        blockchainStatus: verification.verified
          ? 'VERIFIED_ON_CHAIN'
          : verification.exists
          ? 'TAMPER_DETECTED'
          : 'NOT_ON_CHAIN',
      });

      return res.json({
        verification,
        event: updatedEvent,
        recomputedLocalHash: computeEventSha256(ev),
      });
    } catch (err) {
      return next(err);
    }
  });

  return router;
}
