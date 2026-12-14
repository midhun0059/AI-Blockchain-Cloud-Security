import crypto from 'node:crypto';
import express from 'express';
import { authenticate, requireRole } from '../middleware/auth.js';
import { CLOUD_SAMPLES, normalizeCloudEvent } from '../services/cloudAdapters.js';
import { ingestSecurityEvent } from '../services/adaptiveEngine.js';

export function createCloudRouter(db, blockchainService) {
  const router = express.Router();

  router.get('/integrations', authenticate, async (_req, res, next) => {
    try {
      const integrations = await db.listCloudIntegrations();
      res.json({ integrations });
    } catch (err) {
      next(err);
    }
  });

  router.get('/samples', authenticate, (_req, res) => {
    res.json({ samples: CLOUD_SAMPLES });
  });

  router.patch('/integrations/:provider', authenticate, requireRole('admin'), async (req, res, next) => {
    try {
      const existing = await db.findCloudIntegration(req.params.provider);
      if (!existing) {
        return res.status(404).json({ error: 'Cloud integration adapter not found' });
      }
      const { enabled, accountOrProjectId } = req.body || {};
      const updated = await db.upsertCloudIntegration({
        ...existing,
        enabled: enabled !== undefined ? Boolean(enabled) : existing.enabled,
        accountOrProjectId: accountOrProjectId
          ? String(accountOrProjectId).trim()
          : existing.accountOrProjectId,
      });

      await db.createAdminAuditLog({
        id: `adm_${crypto.randomUUID().slice(0, 8)}`,
        adminId: req.user.id,
        adminEmail: req.user.email,
        action: 'UPDATE_CLOUD_INTEGRATION',
        target: existing.provider,
        details: `Set enabled=${updated.enabled}, account=${updated.accountOrProjectId}`,
        createdAt: new Date().toISOString(),
      });

      return res.json({ integration: updated });
    } catch (err) {
      return next(err);
    }
  });

  router.post('/ingest/:provider', authenticate, requireRole('admin'), async (req, res, next) => {
    try {
      const provider = req.params.provider;
      const integration = await db.findCloudIntegration(provider);
      if (!integration) {
        return res.status(404).json({ error: `Unknown cloud provider adapter: ${provider}` });
      }
      if (!integration.enabled) {
        return res.status(403).json({ error: `Cloud integration '${provider}' is currently disabled` });
      }

      const normalized = normalizeCloudEvent(provider, req.body);
      const result = await ingestSecurityEvent(db, blockchainService, normalized);

      await db.upsertCloudIntegration({
        ...integration,
        ingestedCount: (integration.ingestedCount || 0) + 1,
        lastIngestedAt: new Date().toISOString(),
      });

      return res.status(201).json({
        provider,
        normalizedEvent: result.event,
        alert: result.alert,
        zeroTrust: result.zeroTrust,
      });
    } catch (err) {
      if (err.message.includes('requires') || err.message.includes('Unsupported')) {
        return res.status(400).json({ error: err.message });
      }
      return next(err);
    }
  });

  return router;
}
