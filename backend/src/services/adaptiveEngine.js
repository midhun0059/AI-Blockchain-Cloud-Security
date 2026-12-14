import crypto from 'node:crypto';
import { sha256, toUtf8Bytes } from 'ethers';
import { analyzeEventWithPython } from './aiService.js';
import { computeEventSha256 } from './blockchainService.js';
import { evaluateDevice, recordDeviceActivity } from './deviceService.js';
import { evaluateZeroTrustAccess, recordZeroTrustAudit } from './zeroTrustService.js';
import { realtimeBus } from './realtimeBus.js';

export function isLoopbackIp(ip = '') {
  const v = String(ip).trim().toLowerCase();
  return v === '127.0.0.1' || v === '::1' || v === '::ffff:127.0.0.1' || v === 'localhost';
}

function computeReputation(maxRisk, suspiciousCount, blocked, { loopback = false, lastRisk = 0 } = {}) {
  if (blocked) return 'MALICIOUS';
  if (loopback) {
    // On shared loopback development traffic, derive reputation from recent risk rather than lifetime max
    if (lastRisk >= 85) return 'SUSPICIOUS';
    if (lastRisk >= 45) return 'SUSPICIOUS';
    if (lastRisk < 20) return 'TRUSTED';
    return 'NEUTRAL';
  }
  if (maxRisk >= 85 || suspiciousCount >= 3) return 'MALICIOUS';
  if (maxRisk >= 45 || suspiciousCount >= 1) return 'SUSPICIOUS';
  if (maxRisk < 20) return 'TRUSTED';
  return 'NEUTRAL';
}

function determineSeverity(riskScore, policyCfg) {
  const lowMax = policyCfg?.lowMax ?? 29.9;
  const mediumMax = policyCfg?.mediumMax ?? 59.9;
  const highMax = policyCfg?.highMax ?? 84.9;
  if (riskScore > highMax) return 'CRITICAL';
  if (riskScore > mediumMax) return 'HIGH';
  if (riskScore > lowMax) return 'MEDIUM';
  return 'LOW';
}

function buildAdaptiveResponse(severity, policyCfg, sourceIp, username, options = {}) {
  const rateLimit = policyCfg?.rateLimitRpm ?? 30;
  const blockMins = policyCfg?.tempBlockMinutes ?? 15;
  const accountMins = policyCfg?.tempAccountBlockMinutes ?? blockMins;

  if (options.enforceAccountTempRestrict && severity !== 'CRITICAL') {
    return {
      action: 'BRUTE_FORCE_ACCOUNT_TEMP_RESTRICT',
      details: `Applied ${accountMins}-minute temporary account-level restriction for ${username || 'account'} after exceeding failed-login threshold (source IP ${sourceIp}).`,
    };
  }

  switch (severity) {
    case 'CRITICAL':
      return {
        action: 'CRITICAL_ALERT_AND_RESTRICT',
        details: `Generated critical alert and applied ${blockMins}-minute temporary IP restriction for ${sourceIp}${username && !options.selfSimulation ? ` and ${accountMins}-minute temporary account restriction for ${username}` : ''}.`,
      };
    case 'HIGH':
      return {
        action: 'ALERT_AND_FLAG_ACCOUNT',
        details: `Generated high-priority alert, restricted sensitive operations, flagged account${username ? ` (${username})` : ''}, and applied enhanced session controls.`,
      };
    case 'MEDIUM':
      return {
        action: 'WARN_AND_RATE_LIMIT',
        details: `Generated warning alert, applied controlled rate limiting (${rateLimit} req/min) for ${sourceIp}, and increased monitoring.`,
      };
    default:
      return {
        action: 'ALLOW_AND_MONITOR',
        details: 'Allowed access; passive activity monitoring active.',
      };
  }
}

export async function ingestSecurityEvent(db, blockchainService, input) {
  await db.expireOutdatedResponses();

  const policyCfg = (await db.getPolicyConfig()) || (await db.savePolicyConfig({}));
  const eventId = input.id || `evt_${crypto.randomUUID().slice(0, 10)}`;
  const timestamp = input.timestamp || new Date().toISOString();
  const sourceIp = String(input.sourceIp || input.source_ip || '198.51.100.42').trim();
  const username = input.username ? String(input.username).trim() : 'anonymous@client';
  const eventType = String(input.eventType || input.event_type || 'SECURITY_EVENT').trim();
  const scenario = input.scenario ? String(input.scenario) : eventType;

  const user =
    (input.userId ? await db.findUserById(input.userId) : null) ||
    (username.includes('@') ? await db.findUserByEmail(username) : null);

  // 1. Device Fingerprinting & Unfamiliarity Evaluation
  const deviceSignal = input.deviceSignal || {
    userAgent: input.requestInfo?.userAgent || input.userAgent || 'SecureX-Client/1.0',
    platform: input.platform || 'cloud-client',
    timezone: input.timezone || 'UTC',
    language: input.language || 'en-US',
    deviceToken: input.deviceId || '',
  };
  const deviceEval = await evaluateDevice(db, {
    userId: user?.id || null,
    deviceSignal,
    forceUnknownDevice: Boolean(input.forceUnknownDevice || eventType === 'UNKNOWN_DEVICE_ACCESS'),
  });

  // 2. Prior IP posture for AI feature enrichment
  const prevIp = await db.findIp(sourceIp);
  const loopback = isLoopbackIp(sourceIp);
  let ipRiskPrior = Number(input.ip_reputation_risk ?? 0.05);
  if (prevIp) {
    if (prevIp.blocked) {
      ipRiskPrior = Math.max(Number(input.ip_reputation_risk || 0), 0.95);
    } else if (loopback) {
      const recentLoopRisk = (prevIp.lastRiskScore || 0) / 100;
      const isCleanSuccessfulLogin =
        eventType === 'SUCCESSFUL_LOGIN' &&
        Number(input.failed_login_attempts || 0) === 0 &&
        !input.forceUnknownDevice;
      ipRiskPrior = Math.max(
        Number(input.ip_reputation_risk || 0),
        isCleanSuccessfulLogin ? Math.min(0.15, recentLoopRisk) : recentLoopRisk
      );
    } else {
      ipRiskPrior = Math.max(Number(input.ip_reputation_risk || 0), prevIp.maxRiskScore / 100);
    }
  }

  let effectiveUnknownDeviceRisk =
    input.unknown_device_risk !== undefined
      ? Number(input.unknown_device_risk)
      : deviceEval.unknownDeviceRisk;
  // On a shared loopback IP, a valid authenticated user's own non-malicious device shouldn't escalate solely from prior IP noise
  if (
    loopback &&
    eventType === 'SUCCESSFUL_LOGIN' &&
    !input.forceUnknownDevice &&
    !prevIp?.blocked &&
    deviceEval.existing &&
    user &&
    deviceEval.existing.userId === user.id &&
    deviceEval.existing.reputation !== 'MALICIOUS'
  ) {
    effectiveUnknownDeviceRisk = Math.min(effectiveUnknownDeviceRisk, 0.2);
  }

  const aiInput = {
    ...input,
    ip_reputation_risk: ipRiskPrior,
    unknown_device_risk: effectiveUnknownDeviceRisk,
  };

  // 3. Python ML Threat Detection & Explanation
  const aiResult = await analyzeEventWithPython(aiInput);
  const severity = determineSeverity(aiResult.risk_score, policyCfg);
  const selfSimulation = Boolean(input.selfSimulation);
  const enforceAccountTempRestrict = Boolean(input.enforceAccountTempRestrict) && !selfSimulation;
  const response = buildAdaptiveResponse(severity, policyCfg, sourceIp, username, {
    enforceAccountTempRestrict,
    selfSimulation,
  });

  // 4. Zero Trust Access Control Evaluation
  const zeroTrustEval = evaluateZeroTrustAccess({
    user,
    authenticated: Boolean(input.authenticated ?? Boolean(user)),
    ipRecord: prevIp,
    deviceEval,
    riskScore: aiResult.risk_score,
    policyCfg,
    eventType,
  });

  const ztDecision = await recordZeroTrustAudit(db, blockchainService, {
    eventId,
    user,
    sourceIp,
    deviceId: deviceEval.deviceId,
    evaluation: zeroTrustEval,
    riskScore: aiResult.risk_score,
    timestamp,
  });

  // 5. Update IP Monitoring & Temporary IP-Level Restrictions (independent from account restrictions)
  const isSuspicious = severity !== 'LOW' || enforceAccountTempRestrict;
  const nextEventCount = (prevIp?.eventCount || 0) + 1;
  const nextSuspiciousCount = (prevIp?.suspiciousCount || 0) + (isSuspicious ? 1 : 0);
  const nextMaxRisk = Math.max(prevIp?.maxRiskScore || 0, aiResult.risk_score);
  const ipTempMinutes = Number(policyCfg.tempBlockMinutes || 15);
  const accountTempMinutes = Number(policyCfg.tempAccountBlockMinutes || policyCfg.tempBlockMinutes || 15);
  // Protect shared localhost development traffic from blanket IP auto-lockouts while still enforcing
  // account-level restrictions, per-IP rate limiting, and explicit admin IP blocks.
  const shouldTempRestrictIp = severity === 'CRITICAL' && !loopback;
  const ipTempExpiresAt = shouldTempRestrictIp
    ? new Date(Date.now() + ipTempMinutes * 60 * 1000).toISOString()
    : null;
  const accountTempExpiresAt = new Date(Date.now() + accountTempMinutes * 60 * 1000).toISOString();
  const tempUntil = ipTempExpiresAt || (loopback ? null : prevIp?.temporaryRestrictedUntil || null);

  const updatedIp = await db.upsertIp({
    ip: sourceIp,
    eventCount: nextEventCount,
    suspiciousCount: nextSuspiciousCount,
    maxRiskScore: nextMaxRisk,
    lastRiskScore: aiResult.risk_score,
    reputation: computeReputation(nextMaxRisk, nextSuspiciousCount, prevIp?.blocked || false, {
      loopback,
      lastRisk: aiResult.risk_score,
    }),
    blocked: prevIp?.blocked || false,
    temporaryRestrictedUntil: tempUntil,
    blockReason:
      shouldTempRestrictIp
        ? `Temporary restriction after ${aiResult.threat_classification} (risk ${aiResult.risk_score})`
        : loopback && prevIp?.temporaryRestrictedUntil && !prevIp?.blocked
        ? null
        : prevIp?.blockReason || null,
    lastSeen: timestamp,
  });

  // 6. Record Device Activity
  const deviceSuspicious =
    loopback && eventType === 'SUCCESSFUL_LOGIN' && !input.forceUnknownDevice
      ? severity === 'CRITICAL' || severity === 'HIGH'
      : isSuspicious;
  const updatedDevice = await recordDeviceActivity(db, deviceEval, {
    userId: user?.id || null,
    riskScore: aiResult.risk_score,
    suspicious: deviceSuspicious,
    timestamp,
  });

  // 7. Apply Account-Level Adaptive Controls (Configurable Temporary Expiry, No MFA/OTP)
  let affectedUser = null;
  if (user && !selfSimulation) {
    const shouldTempRestrictAccount = severity === 'CRITICAL' || enforceAccountTempRestrict;
    if (shouldTempRestrictAccount) {
      const restrictionReason =
        input.accountRestrictionReason ||
        (severity === 'CRITICAL'
          ? `CRITICAL: ${aiResult.threat_classification} (AI risk ${aiResult.risk_score})`
          : `Brute-force protection: exceeded ${policyCfg.maxFailedLoginAttempts ?? 5} failed login attempts (AI risk ${aiResult.risk_score})`);
      affectedUser = await db.updateUser(user.id, {
        flagged: true,
        status: 'restricted',
        restrictedAt: timestamp,
        restrictedUntil: accountTempExpiresAt,
        restrictionReason,
        restrictionRiskScore: aiResult.risk_score,
        restrictionSourceIp: sourceIp,
      });
    } else if (severity === 'HIGH') {
      affectedUser = await db.updateUser(user.id, {
        flagged: true,
        restrictedAt: user.restrictedAt || timestamp,
        restrictionReason:
          user.restrictionReason || `HIGH: ${aiResult.threat_classification} (AI risk ${aiResult.risk_score})`,
        restrictionRiskScore: aiResult.risk_score,
        restrictionSourceIp: sourceIp,
      });
    }
  } else if (user && selfSimulation && (severity === 'CRITICAL' || severity === 'HIGH')) {
    affectedUser = await db.updateUser(user.id, {
      flagged: true,
      restrictedAt: user.restrictedAt || timestamp,
      restrictionReason:
        user.restrictionReason || `Self-evaluation alert (${severity}): ${aiResult.threat_classification} (AI risk ${aiResult.risk_score})`,
      restrictionRiskScore: aiResult.risk_score,
      restrictionSourceIp: sourceIp,
    });
  }

  // 8. Record Separate Account-Level & IP-Level Adaptive Security Responses
  const securityResponses = [];
  if (affectedUser?.status === 'restricted') {
    const userResp = await db.createSecurityResponse({
      id: `rsp_${crypto.randomUUID().slice(0, 8)}`,
      eventId,
      targetType: 'USER',
      targetValue: user.email,
      severity: severity === 'CRITICAL' ? 'CRITICAL' : 'HIGH',
      action: severity === 'CRITICAL' ? 'TEMPORARY_ACCOUNT_RESTRICT' : response.action,
      details: `Applied ${accountTempMinutes}-minute temporary account restriction for ${user.email}: ${affectedUser.restrictionReason}.`,
      status: 'ACTIVE',
      expiresAt: accountTempExpiresAt,
      createdAt: timestamp,
      updatedAt: timestamp,
    });
    securityResponses.push(userResp);
  }

  if (shouldTempRestrictIp || !affectedUser || affectedUser.status !== 'restricted') {
    const ipResp = await db.createSecurityResponse({
      id: `rsp_${crypto.randomUUID().slice(0, 8)}`,
      eventId,
      targetType: 'IP',
      targetValue: sourceIp,
      severity: loopback && severity === 'CRITICAL' ? 'HIGH' : severity,
      action: loopback && severity === 'CRITICAL' ? 'WARN_AND_RATE_LIMIT' : response.action,
      details:
        loopback && severity === 'CRITICAL'
          ? `Applied adaptive rate limiting (${policyCfg?.rateLimitRpm ?? 30} req/min) on shared loopback ${sourceIp} without cross-user IP lockout.`
          : response.details,
      status: severity === 'LOW' ? 'RELEASED' : 'ACTIVE',
      expiresAt: ipTempExpiresAt,
      createdAt: timestamp,
      updatedAt: timestamp,
    });
    securityResponses.push(ipResp);
  }

  const securityResponse = securityResponses[0];

  // 9. Generate Security Alert (MEDIUM / HIGH / CRITICAL or Brute-Force) + Anchor Critical Alerts on EVM
  let alert = null;
  const alertSeverity =
    severity !== 'LOW' ? severity : enforceAccountTempRestrict ? 'HIGH' : 'LOW';
  if (alertSeverity !== 'LOW') {
    const alertId = `alt_${crypto.randomUUID().slice(0, 8)}`;
    let alertTxHash = null;
    let alertBlockNum = null;

    if (alertSeverity === 'CRITICAL' && policyCfg.autoBlockchainAnchor !== false) {
      const alertHash = sha256(
        toUtf8Bytes(
          JSON.stringify({
            id: alertId,
            eventId,
            severity: alertSeverity,
            sourceIp,
            riskScore: aiResult.risk_score,
            timestamp,
          })
        )
      );
      const alertReceipt = await blockchainService.recordSecurityEvent(alertId, alertHash);
      alertTxHash = alertReceipt.txHash;
      alertBlockNum = alertReceipt.blockNumber;
    }

    alert = await db.createAlert({
      id: alertId,
      eventId,
      sourceIp,
      username,
      threatClassification: aiResult.threat_classification,
      severity: alertSeverity,
      riskScore: aiResult.risk_score,
      title: `${alertSeverity}: ${aiResult.threat_classification} from ${sourceIp}`,
      description: `${aiResult.explanation.summary} Zero Trust: ${zeroTrustEval.decision}. Adaptive response: ${response.details}`,
      status: 'OPEN',
      txHash: alertTxHash,
      blockNumber: alertBlockNum,
      createdAt: timestamp,
      updatedAt: timestamp,
    });
  }

  // 10. Compute Canonical SHA-256 Event Hash & Anchor on SecureXAuditLog EVM
  const baseEvent = {
    id: eventId,
    userId: user?.id || null,
    eventType,
    timestamp,
    username,
    sourceIp,
    deviceId: updatedDevice.deviceId,
    requestInfo: input.requestInfo || {
      method: input.method || 'POST',
      path: input.path || '/api/events/ingest',
      userAgent: deviceSignal.userAgent,
      sample: input.request_sample ? String(input.request_sample).slice(0, 140) : undefined,
    },
    scenario,
    threatClassification: aiResult.threat_classification,
    riskScore: aiResult.risk_score,
    confidence: aiResult.confidence,
    severity,
    features: aiResult.features,
    explanation: aiResult.explanation,
    zeroTrustDecision: zeroTrustEval.decision,
    zeroTrustReason: zeroTrustEval.reason,
    adaptiveAction: response.action,
    adaptiveDetails: response.details,
    alertId: alert?.id || null,
    cloudProvider: input.cloudProvider || null,
  };

  const eventHash = computeEventSha256(baseEvent);
  let txMeta = {
    txHash: null,
    blockNumber: null,
    contractAddress: null,
    blockchainVerified: false,
    blockchainStatus: 'NOT_RECORDED',
  };

  if (policyCfg.autoBlockchainAnchor !== false) {
    const receipt = await blockchainService.recordSecurityEvent(eventId, eventHash);
    txMeta = {
      txHash: receipt.txHash,
      blockNumber: receipt.blockNumber,
      contractAddress: receipt.contractAddress,
      blockchainVerified: true,
      blockchainStatus: 'VERIFIED_ON_CHAIN',
    };
  }

  const savedEvent = await db.createEvent({
    ...baseEvent,
    eventHash,
    ...txMeta,
  });

  // 11. Broadcast real-time update over SSE
  realtimeBus.broadcast('security_update', {
    eventId: savedEvent.id,
    userId: savedEvent.userId || null,
    username: savedEvent.username || null,
    eventType: savedEvent.eventType,
    severity: savedEvent.severity,
    riskScore: savedEvent.riskScore,
    zeroTrustDecision: savedEvent.zeroTrustDecision,
    alertId: alert?.id || null,
    sourceIp: savedEvent.sourceIp,
  });

  return {
    event: savedEvent,
    alert,
    ipRecord: updatedIp,
    device: updatedDevice,
    zeroTrust: ztDecision,
    securityResponse,
    securityResponses,
    affectedUser: affectedUser
      ? {
          id: affectedUser.id,
          email: affectedUser.email,
          flagged: affectedUser.flagged,
          status: affectedUser.status,
          restrictedAt: affectedUser.restrictedAt,
          restrictedUntil: affectedUser.restrictedUntil,
          restrictionReason: affectedUser.restrictionReason,
        }
      : null,
  };
}
