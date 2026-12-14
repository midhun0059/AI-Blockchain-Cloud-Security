import crypto from 'node:crypto';
import express from 'express';
import { authenticate, normalizeRole, requireRole } from '../middleware/auth.js';
import { getModelMetricsWithPython, retrainModelWithPython } from '../services/aiService.js';
import { realtimeBus } from '../services/realtimeBus.js';
import { clearAccountRestriction } from '../services/recoveryService.js';

function sanitizeUser(u) {
  return {
    id: u.id,
    name: u.name,
    email: u.email,
    role: normalizeRole(u.role),
    status: u.status,
    flagged: u.flagged,
    restrictedAt: u.restrictedAt || null,
    restrictedUntil: u.restrictedUntil || null,
    restrictionReason: u.restrictionReason || null,
    restrictionRiskScore: u.restrictionRiskScore ?? null,
    restrictionSourceIp: u.restrictionSourceIp || null,
    failedLoginCount: u.failedLoginCount ?? 0,
    createdAt: u.createdAt,
  };
}

export function createAdminRouter(db, blockchainService) {
  const router = express.Router();

  router.use(authenticate, requireRole('admin'));

  router.get('/users', async (_req, res, next) => {
    try {
      await db.expireOutdatedResponses();
      const users = await db.listUsers();
      res.json({ users: users.map(sanitizeUser) });
    } catch (err) {
      next(err);
    }
  });

  router.get('/restricted-accounts', async (_req, res, next) => {
    try {
      await db.expireOutdatedResponses();
      const [users, ips, events, responses] = await Promise.all([
        db.listUsers(),
        db.listIps(),
        db.listEvents({ limit: 250 }),
        db.listSecurityResponses({ limit: 250 }),
      ]);

      const ipMap = new Map(ips.map((ip) => [ip.ip, ip]));
      const now = new Date();

      const restrictedAccounts = users
        .filter((u) => u.status === 'restricted' || u.flagged)
        .map((u) => {
          const matchingEvent = events.find(
            (ev) =>
              (ev.userId === u.id ||
                String(ev.username || '').toLowerCase() === u.email.toLowerCase()) &&
              (ev.severity === 'CRITICAL' || ev.severity === 'HIGH' || ev.adaptiveAction !== 'ALLOW_AND_MONITOR')
          );
          const matchingResponse = responses.find(
            (r) =>
              (r.targetType === 'USER' &&
                String(r.targetValue || '').toLowerCase() === u.email.toLowerCase()) ||
              (r.targetType === 'USER_AND_IP' &&
                String(r.targetValue || '').toLowerCase().includes(u.email.toLowerCase()))
          );

          const sourceIp = u.restrictionSourceIp || matchingEvent?.sourceIp || null;
          const ipRec = sourceIp ? ipMap.get(sourceIp) : null;
          const ipTempActive =
            Boolean(ipRec?.temporaryRestrictedUntil) &&
            new Date(ipRec.temporaryRestrictedUntil) > now;

          let ipRestrictionStatus = 'N/A';
          if (ipRec) {
            if (ipRec.blocked) ipRestrictionStatus = 'ADMIN_BLOCKED';
            else if (ipTempActive) ipRestrictionStatus = 'TEMP_RESTRICTED';
            else ipRestrictionStatus = 'NONE';
          }

          const accountRestrictionStatus =
            u.status === 'restricted'
              ? u.restrictedUntil
                ? 'TEMP_RESTRICTED'
                : 'RESTRICTED'
              : 'FLAGGED';

          return {
            id: u.id,
            name: u.name,
            email: u.email,
            role: u.role,
            status: u.status,
            flagged: u.flagged,
            restrictionReason:
              u.restrictionReason ||
              matchingResponse?.details ||
              (matchingEvent
                ? `${matchingEvent.severity}: ${matchingEvent.threatClassification} (AI risk ${matchingEvent.riskScore})`
                : u.status === 'restricted'
                ? 'Restricted by adaptive security policy'
                : 'Account flagged for security review'),
            riskScore: u.restrictionRiskScore ?? matchingEvent?.riskScore ?? null,
            restrictedAt:
              u.restrictedAt || matchingResponse?.createdAt || matchingEvent?.timestamp || null,
            restrictedUntil: u.restrictedUntil || null,
            accountRestrictionStatus,
            sourceIp,
            ipRestrictionStatus,
            ipBlocked: Boolean(ipRec?.blocked),
            ipTemporaryRestrictedUntil: ipTempActive ? ipRec.temporaryRestrictedUntil : null,
            failedLoginCount: u.failedLoginCount ?? 0,
          };
        });

      res.json({ restrictedAccounts });
    } catch (err) {
      next(err);
    }
  });

  router.post('/users/:id/restore', async (req, res, next) => {
    try {
      await db.expireOutdatedResponses();
      const existing = await db.findUserById(req.params.id);
      if (!existing) {
        return res.status(404).json({ error: 'User not found' });
      }

      const result = await clearAccountRestriction(db, existing, {
        releasedBy: req.user.email,
        auditAction: 'RESTORE_USER_ACCESS',
        auditDetails: `Restored account access for ${existing.email} (previous status=${existing.status}, flagged=${existing.flagged}, reason="${existing.restrictionReason || 'none'}"). Independent IP restrictions preserved.`,
      });

      realtimeBus.broadcast('security_update', {
        kind: 'user_restored',
        userId: result.restoredUser.id,
        username: result.restoredUser.email,
      });

      return res.json({
        user: result.restoredUser,
        independentIpRestriction: result.independentIpRestriction,
        message: result.independentIpRestriction
          ? `Account access restored for ${result.restoredUser.email}. Independent IP restriction on ${result.independentIpRestriction.ip} remains active.`
          : `Account access restored for ${result.restoredUser.email}.`,
      });
    } catch (err) {
      return next(err);
    }
  });

  router.patch('/users/:id', async (req, res, next) => {
    try {
      const existing = await db.findUserById(req.params.id);
      if (!existing) {
        return res.status(404).json({ error: 'User not found' });
      }
      const { role, status, flagged } = req.body || {};
      const patch = {};
      if (role && ['admin', 'user'].includes(role)) patch.role = role;
      if (status && ['active', 'restricted'].includes(status)) patch.status = status;
      if (flagged !== undefined) patch.flagged = Boolean(flagged);

      if (patch.status === 'active') {
        patch.restrictedAt = null;
        patch.restrictedUntil = null;
        patch.restrictionReason = null;
        patch.restrictionRiskScore = null;
        patch.restrictionSourceIp = null;
        patch.failedLoginCount = 0;
        patch.lastFailedLoginAt = null;
        if (flagged === undefined) {
          patch.flagged = false;
        }
      }

      const updated = await db.updateUser(existing.id, patch);
      await db.createAdminAuditLog({
        id: `adm_${crypto.randomUUID().slice(0, 8)}`,
        adminId: req.user.id,
        adminEmail: req.user.email,
        action: 'UPDATE_USER',
        target: updated.email,
        details: `Updated user role=${updated.role}, status=${updated.status}, flagged=${updated.flagged}`,
        createdAt: new Date().toISOString(),
      });
      realtimeBus.broadcast('security_update', {
        kind: 'user_updated',
        userId: updated.id,
        username: updated.email,
      });
      return res.json({ user: sanitizeUser(updated) });
    } catch (err) {
      return next(err);
    }
  });

  router.get('/policies', async (_req, res, next) => {
    try {
      const policyConfig = (await db.getPolicyConfig()) || (await db.savePolicyConfig({}));
      res.json({ policyConfig });
    } catch (err) {
      next(err);
    }
  });

  router.patch('/policies', async (req, res, next) => {
    try {
      const {
        lowMax,
        mediumMax,
        highMax,
        rateLimitRpm,
        tempBlockMinutes,
        tempAccountBlockMinutes,
        maxFailedLoginAttempts,
        failedLoginWindowMinutes,
        autoBlockchainAnchor,
      } = req.body || {};
      const updated = await db.savePolicyConfig({
        lowMax: lowMax !== undefined ? Number(lowMax) : undefined,
        mediumMax: mediumMax !== undefined ? Number(mediumMax) : undefined,
        highMax: highMax !== undefined ? Number(highMax) : undefined,
        rateLimitRpm: rateLimitRpm !== undefined ? Number(rateLimitRpm) : undefined,
        tempBlockMinutes: tempBlockMinutes !== undefined ? Math.max(1, Number(tempBlockMinutes)) : undefined,
        tempAccountBlockMinutes:
          tempAccountBlockMinutes !== undefined
            ? Math.max(1, Number(tempAccountBlockMinutes))
            : undefined,
        maxFailedLoginAttempts:
          maxFailedLoginAttempts !== undefined
            ? Math.max(2, Number(maxFailedLoginAttempts))
            : undefined,
        failedLoginWindowMinutes:
          failedLoginWindowMinutes !== undefined
            ? Math.max(1, Number(failedLoginWindowMinutes))
            : undefined,
        autoBlockchainAnchor,
      });
      await db.createAdminAuditLog({
        id: `adm_${crypto.randomUUID().slice(0, 8)}`,
        adminId: req.user.id,
        adminEmail: req.user.email,
        action: 'UPDATE_POLICY_THRESHOLDS',
        target: 'policy_thresholds',
        details: `lowMax=${updated.lowMax}, mediumMax=${updated.mediumMax}, highMax=${updated.highMax}, rateLimitRpm=${updated.rateLimitRpm}, tempBlockMinutes=${updated.tempBlockMinutes}, tempAccountBlockMinutes=${updated.tempAccountBlockMinutes}, maxFailedLoginAttempts=${updated.maxFailedLoginAttempts}`,
        createdAt: new Date().toISOString(),
      });
      res.json({ policyConfig: updated });
    } catch (err) {
      next(err);
    }
  });

  router.get('/responses', async (req, res, next) => {
    try {
      await db.expireOutdatedResponses();
      const responses = await db.listSecurityResponses({ status: req.query.status || 'ALL', limit: 150 });
      res.json({ responses });
    } catch (err) {
      next(err);
    }
  });

  router.post('/responses/:id/release', async (req, res, next) => {
    try {
      const updated = await db.updateSecurityResponse(req.params.id, {
        status: 'RELEASED',
        releasedBy: req.user.email,
      });
      if (!updated) {
        return res.status(404).json({ error: 'Security response record not found' });
      }
      // Release only the scope targeted by this security response
      if (updated.targetType === 'USER') {
        const u = await db.findUserByEmail(String(updated.targetValue || '').trim());
        if (u) {
          await db.updateUser(u.id, {
            status: 'active',
            flagged: false,
            restrictedAt: null,
            restrictedUntil: null,
            restrictionReason: null,
            restrictionRiskScore: null,
            restrictionSourceIp: null,
            failedLoginCount: 0,
            lastFailedLoginAt: null,
          });
        }
      } else if (updated.targetType === 'IP') {
        const ip = await db.findIp(String(updated.targetValue || '').trim());
        if (ip) {
          await db.upsertIp({
            ...ip,
            blocked: false,
            temporaryRestrictedUntil: null,
            blockReason: `Released by admin ${req.user.email}`,
          });
        }
      } else {
        const targets = String(updated.targetValue || '').split('/').map((s) => s.trim());
        for (const t of targets) {
          if (t.includes('@')) {
            const u = await db.findUserByEmail(t);
            if (u) {
              await db.updateUser(u.id, {
                status: 'active',
                flagged: false,
                restrictedAt: null,
                restrictedUntil: null,
                restrictionReason: null,
                restrictionRiskScore: null,
                restrictionSourceIp: null,
                failedLoginCount: 0,
                lastFailedLoginAt: null,
              });
            }
          } else if (t) {
            const ip = await db.findIp(t);
            if (ip) {
              await db.upsertIp({
                ...ip,
                blocked: false,
                temporaryRestrictedUntil: null,
                blockReason: `Released by admin ${req.user.email}`,
              });
            }
          }
        }
      }

      await db.createAdminAuditLog({
        id: `adm_${crypto.randomUUID().slice(0, 8)}`,
        adminId: req.user.id,
        adminEmail: req.user.email,
        action: 'RELEASE_RESTRICTION',
        target: updated.targetValue,
        details: `Manually released adaptive restriction ${updated.id}`,
        createdAt: new Date().toISOString(),
      });
      realtimeBus.broadcast('security_update', { kind: 'restriction_released', responseId: updated.id });
      return res.json({ response: updated });
    } catch (err) {
      return next(err);
    }
  });

  router.get('/audit-logs', async (_req, res, next) => {
    try {
      const logs = await db.listAdminAuditLogs(150);
      res.json({ logs });
    } catch (err) {
      next(err);
    }
  });

  router.get('/metrics', async (_req, res, next) => {
    try {
      const [modelInfo, chainStatus, events, alerts, ips, devices] = await Promise.all([
        getModelMetricsWithPython(),
        blockchainService.getStatus(),
        db.listEvents({ limit: 300 }),
        db.listAlerts({ limit: 300 }),
        db.listIps(),
        db.listDevices(),
      ]);
      res.json({
        model: modelInfo,
        systemStatus: {
          api: 'ONLINE',
          pythonAiEngine: 'READY',
          storage: db.getMeta(),
          blockchain: chainStatus,
          counts: {
            events: events.length,
            alerts: alerts.length,
            trackedIps: ips.length,
            trackedDevices: devices.length,
          },
        },
      });
    } catch (err) {
      next(err);
    }
  });

  router.post('/retrain', async (req, res, next) => {
    try {
      const artifact = await retrainModelWithPython();
      await db.createAdminAuditLog({
        id: `adm_${crypto.randomUUID().slice(0, 8)}`,
        adminId: req.user.id,
        adminEmail: req.user.email,
        action: 'RETRAIN_ML_MODEL',
        target: 'ai-engine/model_artifact.json',
        details: `Accuracy ${(artifact.metrics.accuracy * 100).toFixed(1)}%, F1 ${(artifact.metrics.f1_score * 100).toFixed(1)}%`,
        createdAt: new Date().toISOString(),
      });
      res.json({
        model_name: artifact.model_name,
        trained_at: artifact.trained_at,
        metrics: artifact.metrics,
      });
    } catch (err) {
      next(err);
    }
  });

  return router;
}
