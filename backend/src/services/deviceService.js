import crypto from 'node:crypto';

function summarizeUserAgent(ua = '') {
  const s = String(ua);
  if (!s) return 'API Client';
  let os = 'Unknown OS';
  if (/Android/i.test(s)) os = 'Android';
  else if (/Linux/i.test(s)) os = 'Linux';
  else if (/Windows/i.test(s)) os = 'Windows';
  else if (/Mac OS|Macintosh/i.test(s)) os = 'macOS';
  else if (/curl/i.test(s)) os = 'CLI/curl';

  let client = 'Browser';
  if (/Edg\//i.test(s)) client = 'Edge';
  else if (/Chrome\//i.test(s)) client = 'Chrome';
  else if (/Firefox\//i.test(s)) client = 'Firefox';
  else if (/Safari\//i.test(s)) client = 'Safari';
  else if (/node|fetch|undici/i.test(s)) client = 'Node HTTP';

  return `${os} • ${client}`;
}

export function deriveDeviceFingerprint({ userAgent = '', platform = '', timezone = '', language = '', deviceToken = '' }) {
  const normalized = [
    String(deviceToken || '').trim(),
    String(userAgent).slice(0, 180),
    String(platform).slice(0, 60),
    String(timezone).slice(0, 60),
    String(language).slice(0, 32),
  ].join('|');

  const fingerprintHash = crypto.createHash('sha256').update(normalized).digest('hex');
  const deviceId = deviceToken && /^dev_[a-zA-Z0-9_-]{6,40}$/.test(deviceToken)
    ? deviceToken
    : `dev_${fingerprintHash.slice(0, 12)}`;
  const label = summarizeUserAgent(userAgent || platform);

  return { deviceId, fingerprintHash, label };
}

function computeDeviceReputation(eventCount, suspiciousCount, maxRisk, recognized) {
  if (maxRisk >= 85 || suspiciousCount >= 3) return 'MALICIOUS';
  if (maxRisk >= 55 || suspiciousCount >= 1) return 'SUSPICIOUS';
  if (!recognized || eventCount <= 1) return 'UNFAMILIAR';
  if (eventCount >= 3 && maxRisk < 30) return 'TRUSTED';
  return 'KNOWN';
}

export async function evaluateDevice(db, { userId = null, deviceSignal = {}, forceUnknownDevice = false }) {
  const { deviceId, fingerprintHash, label } = deriveDeviceFingerprint(deviceSignal);
  const existing = await db.findDevice(deviceId);
  const isUnfamiliar = forceUnknownDevice || !existing || (userId && existing.userId && existing.userId !== userId);

  let unknownDeviceRisk = 0.05;
  if (isUnfamiliar) {
    unknownDeviceRisk = 0.78;
  } else if (existing.reputation === 'MALICIOUS') {
    unknownDeviceRisk = 0.95;
  } else if (existing.reputation === 'SUSPICIOUS') {
    unknownDeviceRisk = 0.62;
  } else if (existing.reputation === 'UNFAMILIAR') {
    unknownDeviceRisk = 0.45;
  } else if (existing.reputation === 'TRUSTED') {
    unknownDeviceRisk = 0.04;
  }

  return {
    deviceId,
    fingerprintHash,
    label,
    existing,
    isUnfamiliar,
    unknownDeviceRisk,
  };
}

export async function recordDeviceActivity(db, evaluation, { userId = null, riskScore = 0, suspicious = false, timestamp }) {
  const prev = evaluation.existing;
  const eventCount = (prev?.eventCount || 0) + 1;
  const suspiciousCount = (prev?.suspiciousCount || 0) + (suspicious ? 1 : 0);
  const maxRiskScore = Math.max(prev?.maxRiskScore || 0, riskScore);
  const recognized = !suspicious && eventCount >= 2;
  const reputation = computeDeviceReputation(eventCount, suspiciousCount, maxRiskScore, recognized);

  return db.upsertDevice({
    deviceId: evaluation.deviceId,
    userId: userId || prev?.userId || null,
    label: prev?.label || evaluation.label,
    fingerprintHash: evaluation.fingerprintHash,
    recognized,
    eventCount,
    suspiciousCount,
    maxRiskScore,
    reputation,
    firstSeen: prev?.firstSeen || timestamp,
    lastSeen: timestamp,
  });
}
