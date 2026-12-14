import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';

/**
 * Restore account-level access for a user without removing independent IP-level restrictions,
 * security events, alerts, or blockchain audit records.
 */
export async function clearAccountRestriction(db, user, { releasedBy, auditAction, auditDetails }) {
  const previousState = {
    status: user.status,
    flagged: user.flagged,
    restrictedAt: user.restrictedAt || null,
    restrictedUntil: user.restrictedUntil || null,
    restrictionReason: user.restrictionReason || null,
    restrictionSourceIp: user.restrictionSourceIp || null,
  };

  const restoredUser = await db.updateUser(user.id, {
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

  // Release only USER-scoped active security responses for this email; never touch IP-scoped responses
  const activeResponses = await db.listSecurityResponses({ status: 'ACTIVE', limit: 200 });
  for (const resp of activeResponses) {
    if (
      resp.targetType === 'USER' &&
      String(resp.targetValue || '').trim().toLowerCase() === user.email.toLowerCase()
    ) {
      await db.updateSecurityResponse(resp.id, {
        status: 'RELEASED',
        releasedBy,
      });
    }
  }

  // Normalize devices owned by the restored account if they were escalated during the incident
  // so the restored user is not immediately re-locked by their own browser device.
  const ownedDevices = await db.listDevices({ userId: user.id });
  for (const dev of ownedDevices) {
    if (dev.reputation === 'MALICIOUS' || dev.reputation === 'SUSPICIOUS') {
      await db.upsertDevice({
        ...dev,
        recognized: true,
        suspiciousCount: 0,
        maxRiskScore: Math.min(Number(dev.maxRiskScore || 0), 25),
        reputation: 'KNOWN',
      });
    }
  }

  let independentIpRestriction = null;
  if (previousState.restrictionSourceIp) {
    const ipRec = await db.findIp(previousState.restrictionSourceIp);
    const now = new Date();
    const tempActive =
      Boolean(ipRec?.temporaryRestrictedUntil) &&
      new Date(ipRec.temporaryRestrictedUntil) > now;
    if (ipRec && (ipRec.blocked || tempActive)) {
      independentIpRestriction = {
        ip: ipRec.ip,
        blocked: ipRec.blocked,
        temporaryRestrictedUntil: tempActive ? ipRec.temporaryRestrictedUntil : null,
        blockReason: ipRec.blockReason || null,
      };
    }
  }

  await db.createAdminAuditLog({
    id: `adm_${crypto.randomUUID().slice(0, 8)}`,
    adminId: user.id,
    adminEmail: releasedBy,
    action: auditAction,
    target: user.email,
    details: auditDetails,
    createdAt: new Date().toISOString(),
  });

  return {
    restoredUser: {
      id: restoredUser.id,
      name: restoredUser.name,
      email: restoredUser.email,
      role: restoredUser.role,
      status: restoredUser.status,
      flagged: restoredUser.flagged,
      createdAt: restoredUser.createdAt,
    },
    previousState,
    independentIpRestriction,
  };
}

/**
 * Local-only administrator recovery verification.
 * Requires direct access to the database/host, verifies `role === 'admin'` and the real
 * bcrypt password hash, never uses hardcoded bypasses, and clears only account-level locks.
 */
export async function recoverAdminLocally(
  db,
  { email, password, clearLocalhostIp = true, clearLocalhostBlock = false }
) {
  const normalizedEmail = String(email || '').trim().toLowerCase();
  if (!normalizedEmail || !password) {
    const err = new Error('Administrator email and password are required');
    err.status = 400;
    throw err;
  }

  await db.expireOutdatedResponses();
  const user = await db.findUserByEmail(normalizedEmail);
  if (!user) {
    const err = new Error('Administrator account not found');
    err.status = 404;
    throw err;
  }

  if (user.role !== 'admin') {
    await db.createAdminAuditLog({
      id: `adm_${crypto.randomUUID().slice(0, 8)}`,
      adminId: user.id,
      adminEmail: 'local-recovery-cli',
      action: 'ADMIN_LOCAL_RECOVERY_DENIED',
      target: user.email,
      details: `Rejected local admin recovery attempt for non-admin role (${user.role}).`,
      createdAt: new Date().toISOString(),
    });
    const err = new Error('Recovery denied: only administrator accounts are authorized for local admin recovery');
    err.status = 403;
    throw err;
  }

  const valid = await bcrypt.compare(String(password), user.passwordHash);
  if (!valid) {
    await db.createAdminAuditLog({
      id: `adm_${crypto.randomUUID().slice(0, 8)}`,
      adminId: user.id,
      adminEmail: 'local-recovery-cli',
      action: 'ADMIN_LOCAL_RECOVERY_FAILED',
      target: user.email,
      details: 'Failed local admin recovery attempt due to invalid credentials.',
      createdAt: new Date().toISOString(),
    });
    const err = new Error('Invalid administrator credentials');
    err.status = 401;
    throw err;
  }

  const clearedLocalhostIps = [];
  if (clearLocalhostIp) {
    for (const loopIp of ['127.0.0.1', '::1']) {
      const ipRec = await db.findIp(loopIp);
      if (!ipRec) continue;
      const tempActive =
        Boolean(ipRec.temporaryRestrictedUntil) &&
        new Date(ipRec.temporaryRestrictedUntil) > new Date();
      const shouldClear =
        tempActive ||
        ipRec.reputation === 'MALICIOUS' ||
        (clearLocalhostBlock && ipRec.blocked);
      if (shouldClear) {
        await db.upsertIp({
          ...ipRec,
          blocked: clearLocalhostBlock ? false : ipRec.blocked,
          temporaryRestrictedUntil: null,
          lastRiskScore: 0,
          reputation: ipRec.blocked && !clearLocalhostBlock ? 'MALICIOUS' : 'NEUTRAL',
          blockReason:
            ipRec.blocked && !clearLocalhostBlock
              ? ipRec.blockReason
              : `Localhost adaptive restriction cleared by local admin recovery (${user.email})`,
        });
        clearedLocalhostIps.push(loopIp);
      }
    }

    if (clearedLocalhostIps.length > 0) {
      const activeResponses = await db.listSecurityResponses({ status: 'ACTIVE', limit: 200 });
      for (const resp of activeResponses) {
        if (
          resp.targetType === 'IP' &&
          clearedLocalhostIps.includes(String(resp.targetValue || '').trim())
        ) {
          await db.updateSecurityResponse(resp.id, {
            status: 'RELEASED',
            releasedBy: `${user.email} (local-recovery-cli)`,
          });
        }
      }
    }
  }

  const recoveryResult = await clearAccountRestriction(db, user, {
    releasedBy: `${user.email} (local-recovery-cli)`,
    auditAction: 'ADMIN_LOCAL_RECOVERY',
    auditDetails: `Recovered administrator account ${user.email} via trusted local CLI verification (previous status=${user.status}, flagged=${user.flagged}).${
      clearedLocalhostIps.length > 0
        ? ` Cleared localhost adaptive IP restriction (${clearedLocalhostIps.join(', ')}).`
        : ' Independent IP restrictions preserved.'
    }`,
  });

  return {
    ...recoveryResult,
    clearedLocalhostIps,
  };
}
