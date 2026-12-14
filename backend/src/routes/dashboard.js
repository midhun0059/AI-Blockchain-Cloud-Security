import express from 'express';
import { authenticate, isAdminUser, isOwnedByUser } from '../middleware/auth.js';

export function createDashboardRouter(db, blockchainService) {
  const router = express.Router();

  router.get('/overview', authenticate, async (req, res, next) => {
    try {
      await db.expireOutdatedResponses();
      const admin = isAdminUser(req.user);

      const [allEvents, allAlerts, allIps, users, allDevices, allResponses, allZtDecisions, chainStatus] =
        await Promise.all([
          db.listEvents({ limit: 250 }),
          db.listAlerts({ limit: 250 }),
          db.listIps(),
          admin ? db.listUsers() : db.findUserById(req.user.id).then((u) => (u ? [u] : [])),
          admin ? db.listDevices() : db.listDevices({ userId: req.user.id }),
          db.listSecurityResponses({ status: 'ACTIVE', limit: 100 }),
          db.listZeroTrustDecisions({ limit: 200 }),
          blockchainService.getStatus(),
        ]);

      const events = admin ? allEvents : allEvents.filter((e) => isOwnedByUser(e, req.user));
      const alerts = admin ? allAlerts : allAlerts.filter((a) => isOwnedByUser(a, req.user));
      const userIpSet = admin ? null : new Set(events.map((e) => e.sourceIp).filter(Boolean));
      const ips = admin ? allIps : allIps.filter((ip) => userIpSet.has(ip.ip));
      const devices = allDevices;
      const ztDecisions = admin
        ? allZtDecisions
        : allZtDecisions.filter((z) => isOwnedByUser(z, req.user));
      const responses = admin
        ? allResponses
        : allResponses.filter(
            (r) =>
              r.targetType === 'USER' &&
              String(r.targetValue || '').trim().toLowerCase() ===
                String(req.user.email || '').trim().toLowerCase()
          );

      const detectedThreats = events.filter((e) => e.severity !== 'LOW').length;
      const activeAlerts = alerts.filter((a) => a.status !== 'RESOLVED');
      const criticalAlerts = activeAlerts.filter((a) => a.severity === 'CRITICAL').length;
      const suspiciousIps = ips.filter(
        (ip) => ip.reputation === 'SUSPICIOUS' || ip.reputation === 'MALICIOUS' || ip.blocked
      ).length;

      const now = new Date();
      const blockedIps = admin
        ? ips.filter(
            (ip) =>
              ip.blocked ||
              (ip.temporaryRestrictedUntil && new Date(ip.temporaryRestrictedUntil) > now)
          )
        : [];
      const restrictedAccounts = users
        .filter((u) => u.status === 'restricted' || u.flagged)
        .map((u) => ({
          id: u.id,
          name: u.name,
          email: u.email,
          role: u.role,
          status: u.status,
          flagged: u.flagged,
          restrictedUntil: u.restrictedUntil || null,
          restrictionReason: u.restrictionReason || null,
        }));

      const blockedSessions = [
        ...blockedIps.map((ip) => ({
          type: 'IP_RESTRICTION',
          target: ip.ip,
          reason: ip.blockReason || 'Adaptive IP restriction',
          mode: ip.blocked ? 'ADMIN_BLOCKED' : 'TEMP_RESTRICTED',
          until: ip.temporaryRestrictedUntil || null,
          maxRiskScore: ip.maxRiskScore,
        })),
        ...restrictedAccounts.map((u) => ({
          type: 'ACCOUNT_SESSION',
          target: u.email,
          reason:
            u.restrictionReason ||
            (u.status === 'restricted'
              ? 'Session restricted by critical adaptive policy'
              : 'Account flagged for security review'),
          mode: u.status === 'restricted' ? 'SESSION_RESTRICTED' : 'FLAGGED',
          until: u.restrictedUntil || null,
          userId: u.id,
        })),
      ];

      const avgRiskScore =
        events.length > 0
          ? Number(
              (
                events.reduce((sum, ev) => sum + Number(ev.riskScore || 0), 0) /
                events.length
              ).toFixed(1)
            )
          : 0;

      const riskDistributionMap = { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 };
      const categoryCounts = {};
      let successfulLogins = 0;
      let failedLogins = 0;

      for (const ev of events) {
        if (riskDistributionMap[ev.severity] !== undefined) {
          riskDistributionMap[ev.severity] += 1;
        }
        categoryCounts[ev.threatClassification] =
          (categoryCounts[ev.threatClassification] || 0) + 1;
        if (ev.eventType === 'SUCCESSFUL_LOGIN') successfulLogins += 1;
        if (ev.eventType === 'FAILED_LOGIN') failedLogins += 1;
      }

      const ztCounts = { ALLOW: 0, CHALLENGE: 0, DENY: 0 };
      for (const z of ztDecisions) {
        if (ztCounts[z.decision] !== undefined) ztCounts[z.decision] += 1;
      }

      const riskDistribution = Object.entries(riskDistributionMap).map(([severity, count]) => ({
        severity,
        count,
      }));

      const threatCategories = Object.entries(categoryCounts)
        .map(([category, count]) => ({ category, count }))
        .sort((a, b) => b.count - a.count);

      const riskTrend = [...events]
        .slice(0, 20)
        .reverse()
        .map((ev, idx) => ({
          label: `#${idx + 1} ${ev.sourceIp.split('.').slice(-2).join('.')}`,
          riskScore: ev.riskScore,
          confidencePct: Math.round((ev.confidence || 0) * 100),
          severity: ev.severity,
          classification: ev.threatClassification,
          timestamp: ev.timestamp,
        }));

      res.json({
        kpis: {
          totalEvents: events.length,
          detectedThreats,
          criticalAlerts,
          suspiciousIps,
          avgRiskScore,
          openAlerts: activeAlerts.length,
          activeRestrictions: responses.length,
          blockedSessionsCount: blockedSessions.length,
          trackedDevices: devices.length,
          unfamiliarDevices: devices.filter((d) => !d.recognized || d.reputation === 'UNFAMILIAR').length,
          verifiedOnChain: events.filter((e) => e.blockchainVerified).length,
          totalOnChainEvents: admin ? chainStatus.totalOnChainEvents : events.filter((e) => e.txHash).length,
          successfulLogins,
          failedLogins,
        },
        zeroTrustStats: ztCounts,
        riskDistribution,
        threatCategories,
        riskTrend,
        recentActivity: events.slice(0, 10),
        activeAlerts: activeAlerts.slice(0, 6),
        blockedSessions,
        activeResponses: responses.slice(0, 8),
        blockchainStatus: chainStatus,
        storage: db.getMeta(),
      });
    } catch (err) {
      next(err);
    }
  });

  return router;
}
