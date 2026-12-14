import crypto from 'node:crypto';
import { sha256, toUtf8Bytes } from 'ethers';

export function evaluateZeroTrustAccess({
  user,
  authenticated = false,
  ipRecord,
  deviceEval,
  riskScore = 0,
  policyCfg,
  eventType = 'ACCESS_REQUEST',
}) {
  const lowMax = policyCfg?.lowMax ?? 29.9;
  const highMax = policyCfg?.highMax ?? 84.9;

  const ipBlocked = Boolean(ipRecord?.blocked);
  const ipTempRestricted =
    Boolean(ipRecord?.temporaryRestrictedUntil) &&
    new Date(ipRecord.temporaryRestrictedUntil) > new Date();
  const userRestricted = user?.status === 'restricted';
  const userFlagged = Boolean(user?.flagged);
  const unfamiliarDevice = Boolean(deviceEval?.isUnfamiliar);
  const deviceRep = deviceEval?.existing?.reputation || 'UNFAMILIAR';
  const ipRep = ipRecord?.reputation || 'NEUTRAL';

  const factors = {
    authenticated,
    userStatus: user?.status || 'anonymous',
    userFlagged,
    ipReputation: ipRep,
    ipBlocked: ipBlocked || ipTempRestricted,
    deviceReputation: deviceRep,
    unfamiliarDevice,
    aiRiskScore: riskScore,
    eventType,
  };

  // DENY conditions
  if (ipBlocked || ipTempRestricted || userRestricted || riskScore > highMax || deviceRep === 'MALICIOUS') {
    const reasons = [];
    if (ipBlocked || ipTempRestricted) reasons.push('source IP is blocked or temporarily restricted');
    if (userRestricted) reasons.push('account session is restricted');
    if (riskScore > highMax) reasons.push(`AI risk score ${riskScore} exceeds critical threshold (${highMax})`);
    if (deviceRep === 'MALICIOUS') reasons.push('device reputation is MALICIOUS');
    return {
      decision: 'DENY',
      reason: `Zero Trust DENY: ${reasons.join('; ')}.`,
      factors,
    };
  }

  // CHALLENGE conditions (restrict sensitive operations, require admin security review — NO MFA/OTP)
  if (riskScore > lowMax || userFlagged || unfamiliarDevice || ipRep === 'SUSPICIOUS' || deviceRep === 'SUSPICIOUS') {
    const reasons = [];
    if (riskScore > lowMax) reasons.push(`elevated AI risk score (${riskScore})`);
    if (userFlagged) reasons.push('account flagged for security review');
    if (unfamiliarDevice) reasons.push('unfamiliar device fingerprint');
    if (ipRep === 'SUSPICIOUS') reasons.push('suspicious IP history');
    if (deviceRep === 'SUSPICIOUS') reasons.push('suspicious device history');
    return {
      decision: 'CHALLENGE',
      reason: `Zero Trust CHALLENGE: Sensitive operations restricted pending security review (${reasons.join('; ')}).`,
      factors,
    };
  }

  return {
    decision: 'ALLOW',
    reason: 'Zero Trust ALLOW: Verified identity, trusted/known device, clean IP reputation, and low AI risk.',
    factors,
  };
}

export async function recordZeroTrustAudit(db, blockchainService, { eventId, user, sourceIp, deviceId, evaluation, riskScore, timestamp }) {
  const id = `zt_${crypto.randomUUID().slice(0, 8)}`;
  let txHash = null;
  let blockNumber = null;

  if (evaluation.decision !== 'ALLOW' && blockchainService) {
    try {
      const canonical = JSON.stringify({
        id,
        eventId,
        userId: user?.id || null,
        sourceIp,
        deviceId,
        decision: evaluation.decision,
        riskScore,
        timestamp,
      });
      const ztHash = sha256(toUtf8Bytes(canonical));
      const receipt = await blockchainService.recordSecurityEvent(id, ztHash);
      txHash = receipt.txHash;
      blockNumber = receipt.blockNumber;
    } catch {
      // Keep DB record even if on-chain anchor skipped
    }
  }

  return db.createZeroTrustDecision({
    id,
    eventId,
    userId: user?.id || null,
    username: user?.email || null,
    sourceIp,
    deviceId,
    decision: evaluation.decision,
    riskScore,
    factors: evaluation.factors,
    reason: evaluation.reason,
    txHash,
    blockNumber,
    createdAt: timestamp,
  });
}
