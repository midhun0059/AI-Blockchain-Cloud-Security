import crypto from 'node:crypto';
import express from 'express';
import bcrypt from 'bcryptjs';
import { authenticate, normalizeRole, signToken } from '../middleware/auth.js';
import { getClientIp } from '../middleware/rateLimiter.js';
import { ingestSecurityEvent } from '../services/adaptiveEngine.js';

export function createAuthRouter(db, blockchainService) {
  const router = express.Router();

  router.post('/register', async (req, res, next) => {
    try {
      const { name, email, password } = req.body || {};
      if (!name || !email || !password) {
        return res.status(400).json({ error: 'Name, email, and password are required' });
      }
      if (String(password).length < 6) {
        return res.status(400).json({ error: 'Password must be at least 6 characters' });
      }

      const existing = await db.findUserByEmail(String(email).trim());
      if (existing) {
        return res.status(409).json({ error: 'An account with this email already exists' });
      }

      const passwordHash = await bcrypt.hash(String(password), 10);
      const user = await db.createUser({
        id: `usr_${crypto.randomUUID().slice(0, 8)}`,
        name: String(name).trim(),
        email: String(email).trim().toLowerCase(),
        passwordHash,
        role: 'user',
        status: 'active',
        flagged: false,
        createdAt: new Date().toISOString(),
      });

      const token = signToken(user);
      return res.status(201).json({
        token,
        user: {
          id: user.id,
          name: user.name,
          email: user.email,
          role: normalizeRole(user.role),
          status: user.status,
          flagged: user.flagged,
        },
      });
    } catch (err) {
      return next(err);
    }
  });

  router.post('/login', async (req, res, next) => {
    try {
      await db.expireOutdatedResponses();
      const { email, password, deviceSignal } = req.body || {};
      if (!email || !password) {
        return res.status(400).json({ error: 'Email and password are required' });
      }

      const clientIp = req.body?.sourceIp || getClientIp(req);

      const ipRec = await db.findIp(clientIp);
      if (ipRec?.blocked) {
        return res.status(403).json({
          error: `Source IP ${clientIp} is blocked at application level (${ipRec.blockReason || 'admin policy'})`,
        });
      }
      if (ipRec?.temporaryRestrictedUntil && new Date(ipRec.temporaryRestrictedUntil) > new Date()) {
        return res.status(403).json({
          error: `Source IP ${clientIp} is temporarily restricted until ${ipRec.temporaryRestrictedUntil}`,
        });
      }

      const normalizedEmail = String(email).trim().toLowerCase();
      const user = await db.findUserByEmail(normalizedEmail);

      const devSig = deviceSignal || {
        userAgent: req.headers['user-agent'] || 'SecureX-Browser',
        platform: req.headers['sec-ch-ua-platform'] || 'web',
        language: req.headers['accept-language'] || 'en-US',
        deviceToken: req.headers['x-device-id'] || '',
      };

      if (!user) {
        await ingestSecurityEvent(db, blockchainService, {
          username: normalizedEmail,
          sourceIp: clientIp,
          authenticated: false,
          eventType: 'FAILED_LOGIN',
          scenario: 'Failed Login Attempt (Unknown User)',
          deviceSignal: devSig,
          requestInfo: { method: 'POST', path: '/api/auth/login', userAgent: devSig.userAgent },
          failed_login_attempts: 1,
          login_frequency_per_min: 3,
          unknown_device_risk: 0.15,
        });
        return res.status(401).json({ error: 'Invalid email or password' });
      }

      if (user.status === 'restricted') {
        const untilNote = user.restrictedUntil ? ` until ${user.restrictedUntil}` : '';
        return res.status(403).json({
          error: `Account is temporarily restricted${untilNote} by adaptive security policy. Contact an administrator.`,
          restrictedUntil: user.restrictedUntil || null,
          restrictionReason: user.restrictionReason || null,
        });
      }

      const policyCfg = (await db.getPolicyConfig()) || (await db.savePolicyConfig({}));
      const valid = await bcrypt.compare(String(password), user.passwordHash);
      if (!valid) {
        const now = new Date();
        const nowIso = now.toISOString();
        const windowMs = Number(policyCfg.failedLoginWindowMinutes ?? 15) * 60 * 1000;
        const maxFailed = Number(policyCfg.maxFailedLoginAttempts ?? 5);
        const withinWindow =
          Boolean(user.lastFailedLoginAt) &&
          now.getTime() - new Date(user.lastFailedLoginAt).getTime() <= windowMs;
        const nextFailedCount = withinWindow ? Number(user.failedLoginCount || 0) + 1 : 1;

        await db.updateUser(user.id, {
          failedLoginCount: nextFailedCount,
          lastFailedLoginAt: nowIso,
        });

        const recentEvents = await db.listEvents({ ip: clientIp, limit: 30 });
        const oneMinuteAgo = now.getTime() - 60 * 1000;
        const recentCount =
          recentEvents.filter(
            (ev) => ev.eventType === 'FAILED_LOGIN' && new Date(ev.timestamp).getTime() >= oneMinuteAgo
          ).length + 1;
        const thresholdReached = nextFailedCount >= maxFailed;

        const outcome = await ingestSecurityEvent(db, blockchainService, {
          userId: user.id,
          username: user.email,
          sourceIp: clientIp,
          authenticated: false,
          eventType: 'FAILED_LOGIN',
          scenario: thresholdReached
            ? 'Brute-Force Failed Login Threshold Exceeded'
            : 'Failed Login Attempt',
          deviceSignal: devSig,
          forceUnknownDevice: Boolean(req.body?.forceUnknownDevice),
          requestInfo: { method: 'POST', path: '/api/auth/login', userAgent: devSig.userAgent },
          failed_login_attempts: nextFailedCount,
          login_frequency_per_min: Math.max(2, recentCount * 2, nextFailedCount * 3),
          unknown_device_risk:
            thresholdReached || req.body?.forceUnknownDevice || ipRec?.reputation === 'MALICIOUS'
              ? undefined
              : 0.20,
          enforceAccountTempRestrict: thresholdReached,
          accountRestrictionReason: thresholdReached
            ? `Exceeded failed-login threshold (${nextFailedCount}/${maxFailed} attempts within ${policyCfg.failedLoginWindowMinutes ?? 15} min)`
            : undefined,
        });

        if (thresholdReached || outcome.affectedUser?.status === 'restricted') {
          return res.status(403).json({
            error: `Account is temporarily restricted until ${outcome.affectedUser?.restrictedUntil || 'policy expiry'} by adaptive security policy after ${nextFailedCount} failed login attempts. Contact an administrator.`,
            restrictedUntil: outcome.affectedUser?.restrictedUntil || null,
            failedLoginCount: nextFailedCount,
          });
        }

        return res.status(401).json({ error: 'Invalid email or password' });
      }

      // Successful credential check connected to device fingerprinting, Zero Trust, AI, and blockchain audit
      const eventOutcome = await ingestSecurityEvent(db, blockchainService, {
        userId: user.id,
        username: user.email,
        sourceIp: clientIp,
        authenticated: true,
        eventType: 'SUCCESSFUL_LOGIN',
        scenario: 'Successful Login',
        deviceSignal: devSig,
        forceUnknownDevice: Boolean(req.body?.forceUnknownDevice),
        unusual_hour_or_geo_score:
          req.body?.unusual_hour_or_geo_score !== undefined
            ? Math.max(0.05, Math.min(1, Number(req.body.unusual_hour_or_geo_score)))
            : undefined,
        requestInfo: { method: 'POST', path: '/api/auth/login', userAgent: devSig.userAgent },
        failed_login_attempts: 0,
        login_frequency_per_min: 2,
        unique_ips_for_user: 1,
        endpoint_access_rate: 12,
        unique_endpoints_accessed: 3,
      });

      if (
        eventOutcome.zeroTrust.decision === 'DENY' ||
        eventOutcome.affectedUser?.status === 'restricted'
      ) {
        return res.status(403).json({
          error:
            eventOutcome.zeroTrust.reason ||
            'Login denied by adaptive Zero Trust security policy.',
          zeroTrustDecision: eventOutcome.zeroTrust.decision,
          restrictedUntil: eventOutcome.affectedUser?.restrictedUntil || null,
        });
      }

      if (user.failedLoginCount > 0 || user.lastFailedLoginAt) {
        await db.updateUser(user.id, { failedLoginCount: 0, lastFailedLoginAt: null });
      }
      const latestUser = (await db.findUserById(user.id)) || user;

      const token = signToken(latestUser);
      return res.json({
        token,
        user: {
          id: latestUser.id,
          name: latestUser.name,
          email: latestUser.email,
          role: normalizeRole(latestUser.role),
          status: latestUser.status,
          flagged: latestUser.flagged,
        },
        zeroTrustDecision: eventOutcome.zeroTrust.decision,
        deviceId: eventOutcome.device.deviceId,
      });
    } catch (err) {
      return next(err);
    }
  });

  router.post('/change-password', authenticate, async (req, res, next) => {
    try {
      await db.expireOutdatedResponses();
      const user = await db.findUserById(req.user.id);
      if (!user) {
        return res.status(404).json({ error: 'User not found' });
      }
      if (user.flagged || user.status === 'restricted') {
        return res.status(403).json({
          error: 'Zero Trust CHALLENGE: Password changes are restricted for flagged accounts pending administrator security review.',
          zeroTrustDecision: 'CHALLENGE',
        });
      }

      const { currentPassword, newPassword } = req.body || {};
      if (!currentPassword || !newPassword || String(newPassword).length < 6) {
        return res.status(400).json({ error: 'Current password and new password (min 6 chars) are required' });
      }

      const valid = await bcrypt.compare(String(currentPassword), user.passwordHash);
      if (!valid) {
        return res.status(401).json({ error: 'Current password is incorrect' });
      }

      const newHash = await bcrypt.hash(String(newPassword), 10);
      await db.updateUserPassword(user.id, newHash);

      const clientIp = getClientIp(req);

      const eventOutcome = await ingestSecurityEvent(db, blockchainService, {
        userId: user.id,
        username: user.email,
        sourceIp: clientIp,
        authenticated: true,
        eventType: 'PASSWORD_CHANGE',
        scenario: 'User Password Change',
        requestInfo: { method: 'POST', path: '/api/auth/change-password', userAgent: req.headers['user-agent'] || '' },
        failed_login_attempts: 0,
        login_frequency_per_min: 2,
        unknown_device_risk: 0.08,
      });

      return res.json({
        message: 'Password updated and recorded in security audit history.',
        event: eventOutcome.event,
      });
    } catch (err) {
      return next(err);
    }
  });

  router.get('/me', authenticate, async (req, res, next) => {
    try {
      await db.expireOutdatedResponses();
      const user = await db.findUserById(req.user.id);
      if (!user) {
        return res.status(404).json({ error: 'User not found' });
      }
      return res.json({
        user: {
          id: user.id,
          name: user.name,
          email: user.email,
          role: normalizeRole(user.role),
          status: user.status,
          flagged: user.flagged,
          restrictedAt: user.restrictedAt || null,
          restrictedUntil: user.restrictedUntil || null,
          restrictionReason: user.restrictionReason || null,
          createdAt: user.createdAt,
        },
        storage: db.getMeta(),
      });
    } catch (err) {
      return next(err);
    }
  });

  return router;
}
