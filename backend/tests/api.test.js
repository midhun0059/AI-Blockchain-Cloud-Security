import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createDatabase } from '../src/db/index.js';
import { seedInitialData } from '../src/db/seed.js';
import { BlockchainAuditService } from '../src/services/blockchainService.js';
import { recoverAdminLocally } from '../src/services/recoveryService.js';
import { createApp } from '../src/app.js';
import { config } from '../src/config.js';
import jwt from 'jsonwebtoken';

async function startTestEnv() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'securex-api-'));
  const db = await createDatabase({ driver: 'sqlite', sqlitePath: path.join(tmpDir, 'test.db') });
  const blockchainService = new BlockchainAuditService({
    journalPath: path.join(tmpDir, 'evm_journal.json'),
    metaPath: path.join(tmpDir, 'evm_meta.json'),
    rpcUrl: '',
  });
  await seedInitialData(db, blockchainService);
  const app = createApp(db, blockchainService, { serveStatic: false });
  const server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const { port } = server.address();
  return { db, blockchainService, server, baseUrl: `http://127.0.0.1:${port}`, tmpDir };
}

test('AI & Blockchain-Enabled Adaptive Security Framework complete workflow: Events, Devices, Zero Trust, Uploads, Cloud, Adaptive, SSE, EVM', async (t) => {
  const env = await startTestEnv();
  t.after(async () => {
    await new Promise((resolve) => env.server.close(resolve));
    await env.db.close();
    fs.rmSync(env.tmpDir, { recursive: true, force: true });
  });

  // 1. Health & Auth guard
  const health = await (await fetch(`${env.baseUrl}/api/health`)).json();
  assert.equal(health.status, 'ok');
  assert.equal(health.blockchain.contractName, 'SecureXAuditLog');
  assert.ok(health.blockchain.contractAddress.startsWith('0x'));

  const unauth = await fetch(`${env.baseUrl}/api/dashboard/overview`);
  assert.equal(unauth.status, 401);

  // 2. Register user & verify RBAC (default role 'user', even if another role is sent)
  const regRes = await fetch(`${env.baseUrl}/api/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      name: 'SOC User Two',
      email: 'soc2@securex.ai',
      password: 'Password123!',
      role: 'admin',
    }),
  });
  assert.equal(regRes.status, 201);
  const regJson = await regRes.json();
  assert.equal(regJson.user.role, 'user');

  const userAdminRes = await fetch(`${env.baseUrl}/api/admin/users`, {
    headers: { Authorization: `Bearer ${regJson.token}` },
  });
  assert.equal(userAdminRes.status, 403);

  // 3. Failed login & Successful login monitoring (using distinct source IPs)
  const badLogin = await fetch(`${env.baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'soc2@securex.ai',
      password: 'wrongpassword',
      sourceIp: '198.51.100.12',
    }),
  });
  assert.equal(badLogin.status, 401);

  const loginRes = await fetch(`${env.baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'User-Agent': 'SecureX-Test-Browser/1.0 Linux',
      'x-device-id': 'dev_admin_known_01',
    },
    body: JSON.stringify({
      email: 'admin@securex.ai',
      password: 'SecureX@2026',
      sourceIp: '10.24.8.50',
    }),
  });
  assert.equal(loginRes.status, 200);
  const loginJson = await loginRes.json();
  const headers = {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${loginJson.token}`,
    'User-Agent': 'SecureX-Test-Browser/1.0 Linux',
    'x-device-id': 'dev_admin_known_01',
  };
  assert.ok(loginJson.deviceId);
  assert.ok(['ALLOW', 'CHALLENGE', 'DENY'].includes(loginJson.zeroTrustDecision));

  // 4. Real-time SSE stream connection check
  const sseController = new AbortController();
  const sseRes = await fetch(`${env.baseUrl}/api/stream?token=${encodeURIComponent(loginJson.token)}`, {
    signal: sseController.signal,
  });
  assert.equal(sseRes.status, 200);
  assert.ok(sseRes.headers.get('content-type').includes('text/event-stream'));
  sseController.abort();

  // 5. Unknown Device + Zero Trust CHALLENGE/DENY Evaluation
  const ztRes = await fetch(`${env.baseUrl}/api/zerotrust/evaluate`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      username: 'soc2@securex.ai',
      sourceIp: '198.51.100.77',
      eventType: 'UNKNOWN_DEVICE_ACCESS',
      forceUnknownDevice: true,
      failed_login_attempts: 4,
      login_frequency_per_min: 14,
      unusual_hour_or_geo_score: 0.72,
    }),
  });
  assert.equal(ztRes.status, 201);
  const ztJson = await ztRes.json();
  assert.ok(['CHALLENGE', 'DENY'].includes(ztJson.decision.decision));
  assert.ok(ztJson.device.deviceId);

  // 6. File Upload Security Monitoring (safe + dangerous blocked upload)
  const safeUpRes = await fetch(`${env.baseUrl}/api/uploads`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      filename: 'audit-report.txt',
      mimeType: 'text/plain',
      contentText: 'Quarterly cloud posture report: all nominal.',
    }),
  });
  assert.equal(safeUpRes.status, 201);
  const safeUp = await safeUpRes.json();
  assert.equal(safeUp.upload.uploadStatus, 'ALLOWED');
  assert.equal(safeUp.upload.sha256Hash.length, 64);

  const dangerousUpRes = await fetch(`${env.baseUrl}/api/uploads`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      filename: '../../payload.pdf.exe',
      mimeType: 'application/x-msdownload',
      contentBase64: Buffer.from('MZfake-pe-header').toString('base64'),
    }),
  });
  assert.equal(dangerousUpRes.status, 422);
  const badUp = await dangerousUpRes.json();
  assert.equal(badUp.upload.uploadStatus, 'BLOCKED');
  assert.ok(badUp.event.riskScore >= 60);

  // 7. Cloud Application Integration Adapters (AWS, Azure, GCP sample ingestion)
  const samplesRes = await fetch(`${env.baseUrl}/api/cloud/samples`, { headers });
  const { samples } = await samplesRes.json();
  const awsIngest = await fetch(`${env.baseUrl}/api/cloud/ingest/aws_cloudtrail`, {
    method: 'POST',
    headers,
    body: JSON.stringify(samples.aws_cloudtrail),
  });
  assert.equal(awsIngest.status, 201);
  const awsJson = await awsIngest.json();
  assert.equal(awsJson.provider, 'aws_cloudtrail');
  assert.equal(awsJson.normalizedEvent.cloudProvider, 'aws_cloudtrail');
  assert.ok(awsJson.normalizedEvent.txHash.startsWith('0x'));

  // 8. Critical Brute-Force Ingestion -> Temporary Restriction -> Blockchain Verify -> Tamper Detection
  const ingestRes = await fetch(`${env.baseUrl}/api/events/ingest`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      username: 'soc2@securex.ai',
      sourceIp: '203.0.113.99',
      eventType: 'FAILED_LOGIN',
      scenario: 'Brute-Force Login Attempts',
      failed_login_attempts: 38,
      login_frequency_per_min: 52,
      unique_ips_for_user: 3,
      ip_reputation_risk: 0.78,
      unusual_hour_or_geo_score: 0.65,
      endpoint_access_rate: 60,
      unique_endpoints_accessed: 4,
    }),
  });
  assert.equal(ingestRes.status, 201);
  const ingested = await ingestRes.json();
  assert.equal(ingested.event.severity, 'CRITICAL');
  assert.equal(ingested.event.zeroTrustDecision, 'DENY');
  assert.equal(ingested.event.adaptiveAction, 'CRITICAL_ALERT_AND_RESTRICT');
  assert.ok(ingested.alert.txHash.startsWith('0x'));
  assert.equal(ingested.securityResponse.status, 'ACTIVE');
  assert.equal(ingested.affectedUser.status, 'restricted');

  // Verify on-chain hash
  const verifyRes = await fetch(`${env.baseUrl}/api/blockchain/verify/${ingested.event.id}`, {
    method: 'POST',
    headers,
    body: JSON.stringify({}),
  });
  const verified = await verifyRes.json();
  assert.equal(verified.verification.verified, true);

  // Tamper detection
  const tamperRes = await fetch(`${env.baseUrl}/api/blockchain/verify/${ingested.event.id}`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ simulatedTamperRiskScore: 5.0 }),
  });
  assert.equal((await tamperRes.json()).verification.verified, false);

  // Automatic restriction expiry test
  await env.db.expireOutdatedResponses('2099-01-01T00:00:00.000Z');
  const expiredRespList = await (
    await fetch(`${env.baseUrl}/api/admin/responses?status=EXPIRED`, { headers })
  ).json();
  assert.ok(expiredRespList.responses.some((r) => r.id === ingested.securityResponse.id));

  // 9. Admin release & user recovery + admin audit logs
  const recoverRes = await fetch(`${env.baseUrl}/api/admin/users/${ingested.affectedUser.id}`, {
    method: 'PATCH',
    headers,
    body: JSON.stringify({ status: 'active', flagged: false }),
  });
  assert.equal((await recoverRes.json()).user.status, 'active');

  const auditLogsRes = await (await fetch(`${env.baseUrl}/api/admin/audit-logs`, { headers })).json();
  assert.ok(auditLogsRes.logs.length >= 1);

  // 10. Password Change monitoring
  const pwRes = await fetch(`${env.baseUrl}/api/auth/change-password`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${regJson.token}`,
    },
    body: JSON.stringify({ currentPassword: 'Password123!', newPassword: 'NewPassword456!' }),
  });
  assert.equal(pwRes.status, 200);
  const pwJson = await pwRes.json();
  assert.equal(pwJson.event.eventType, 'PASSWORD_CHANGE');
});

test('Consecutive backend startups replay EVM journal without nonce mismatch or duplicate transactions', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'securex-restart-'));
  const sqlitePath = path.join(tmpDir, 'test.db');
  const journalPath = path.join(tmpDir, 'evm_journal.json');
  const metaPath = path.join(tmpDir, 'evm_meta.json');
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

  const boot = async () => {
    const db = await createDatabase({ driver: 'sqlite', sqlitePath });
    const blockchainService = new BlockchainAuditService({ journalPath, metaPath, rpcUrl: '' });
    await seedInitialData(db, blockchainService);
    const app = createApp(db, blockchainService, { serveStatic: false });
    const server = await new Promise((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    const { port } = server.address();
    return { db, blockchainService, server, baseUrl: `http://127.0.0.1:${port}` };
  };

  const shutdown = async (inst) => {
    await new Promise((resolve) => inst.server.close(resolve));
    await inst.db.close();
  };

  // Startup #1
  const inst1 = await boot();
  const status1 = await inst1.blockchainService.getStatus();
  const journalCount1 = JSON.parse(fs.readFileSync(journalPath, 'utf8')).length;
  assert.ok(status1.totalOnChainEvents >= 4);
  await shutdown(inst1);

  // Startup #2 (replays persisted journal & DB)
  const inst2 = await boot();
  const status2 = await inst2.blockchainService.getStatus();
  const journalCount2 = JSON.parse(fs.readFileSync(journalPath, 'utf8')).length;
  assert.equal(status2.contractAddress, status1.contractAddress);
  assert.equal(status2.totalOnChainEvents, status1.totalOnChainEvents);
  assert.equal(journalCount2, journalCount1);

  const loginRes = await fetch(`${inst2.baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'admin@securex.ai', password: 'SecureX@2026', sourceIp: '10.24.8.50' }),
  });
  assert.equal(loginRes.status, 200);
  const { token } = await loginRes.json();

  const ingest2 = await fetch(`${inst2.baseUrl}/api/events/ingest`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({
      username: 'analyst@securex.ai',
      sourceIp: '10.24.8.99',
      eventType: 'SUCCESSFUL_LOGIN',
      failed_login_attempts: 0,
      login_frequency_per_min: 2,
    }),
  });
  assert.equal(ingest2.status, 201);
  const ingested2 = await ingest2.json();
  assert.ok(ingested2.event.txHash.startsWith('0x'));
  const statusAfter2 = await inst2.blockchainService.getStatus();
  await shutdown(inst2);

  // Startup #3 (second consecutive restart; verifies all prior records & appends cleanly)
  const inst3 = await boot();
  const status3 = await inst3.blockchainService.getStatus();
  assert.equal(status3.contractAddress, status1.contractAddress);
  assert.equal(status3.totalOnChainEvents, statusAfter2.totalOnChainEvents);

  const verifyRes = await fetch(`${inst3.baseUrl}/api/blockchain/verify/${ingested2.event.id}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({}),
  });
  assert.equal(verifyRes.status, 200);
  assert.equal((await verifyRes.json()).verification.verified, true);
  await shutdown(inst3);
});

test('Rate limiter exempts static frontend, allows dashboard polling under medium IP risk, enforces strict auth limits, and ignores spoofed X-Forwarded-For', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'securex-ratelimit-'));
  const db = await createDatabase({ driver: 'sqlite', sqlitePath: path.join(tmpDir, 'test.db') });
  const blockchainService = new BlockchainAuditService({
    journalPath: path.join(tmpDir, 'evm_journal.json'),
    metaPath: path.join(tmpDir, 'evm_meta.json'),
    rpcUrl: '',
  });
  await seedInitialData(db, blockchainService);

  // Simulate medium-risk history on 127.0.0.1 (the exact scenario that previously triggered 30 req/min lockout)
  await db.upsertIp({
    ip: '127.0.0.1',
    eventCount: 5,
    suspiciousCount: 1,
    maxRiskScore: 46.1,
    lastRiskScore: 46.1,
    reputation: 'SUSPICIOUS',
    blocked: false,
    temporaryRestrictedUntil: null,
    blockReason: null,
    lastSeen: new Date().toISOString(),
  });

  const app = createApp(db, blockchainService, {
    serveStatic: true,
    rateLimit: { maxAuth: 4, maxSensitive: 10, maxRead: 300 },
  });
  const server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    await db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // 1. Login succeeds and returns JWT
  const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'admin@securex.ai', password: 'SecureX@2026' }),
  });
  assert.equal(loginRes.status, 200);
  const { token } = await loginRes.json();
  const authHeaders = { Authorization: `Bearer ${token}` };

  // 2. Frontend static homepage & favicon must never be rate-limited (45 rapid requests)
  for (let i = 0; i < 45; i++) {
    const homeRes = await fetch(`${baseUrl}/`);
    assert.equal(homeRes.status, 200);
    assert.equal(homeRes.headers.get('x-ratelimit-limit'), null);
  }

  // 3. Dashboard polling & navigation reads must succeed past 30 req/min even with medium IP risk (46.1)
  for (let i = 0; i < 40; i++) {
    const ovRes = await fetch(`${baseUrl}/api/dashboard/overview`, { headers: authHeaders });
    assert.equal(ovRes.status, 200);
  }

  // 4. Auth bucket enforces strict rate limit (maxAuth=4, 1 already used above) and ignores spoofed X-Forwarded-For
  for (let i = 0; i < 3; i++) {
    const r = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Forwarded-For': `203.0.113.${i + 10}`,
      },
      body: JSON.stringify({ email: 'admin@securex.ai', password: 'wrong' }),
    });
    assert.equal(r.status, 401);
  }

  const throttledRes = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Forwarded-For': '198.51.100.250',
    },
    body: JSON.stringify({ email: 'admin@securex.ai', password: 'SecureX@2026' }),
  });
  assert.equal(throttledRes.status, 429);
  const throttledJson = await throttledRes.json();
  assert.equal(throttledJson.bucket, 'auth');
  assert.ok(throttledRes.headers.get('retry-after'));

  // 5. Read endpoints remain usable in their own bucket even while auth bucket is throttled
  const eventsRes = await fetch(`${baseUrl}/api/events?limit=10`, { headers: authHeaders });
  assert.equal(eventsRes.status, 200);
});

test('Administrator lockout recovery, brute-force protection, temporary account expiry, restricted accounts restoration, IP separation, RBAC, and blockchain preservation', async (t) => {
  const env = await startTestEnv();
  t.after(async () => {
    await new Promise((resolve) => env.server.close(resolve));
    await env.db.close();
    fs.rmSync(env.tmpDir, { recursive: true, force: true });
  });

  // 1. Existing administrator login succeeds cleanly
  const adminLoginRes = await fetch(`${env.baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'admin@securex.ai',
      password: 'SecureX@2026',
      sourceIp: '10.24.8.50',
    }),
  });
  assert.equal(adminLoginRes.status, 200);
  const adminLogin = await adminLoginRes.json();
  assert.equal(adminLogin.user.role, 'admin');
  const adminHeaders = {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${adminLogin.token}`,
  };

  // 2. Ordinary failed-login attempts (2 wrong attempts < maxFailedLoginAttempts=5) do NOT lock admin
  for (let i = 0; i < 2; i++) {
    const r = await fetch(`${env.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'admin@securex.ai',
        password: 'WrongPassword!',
        sourceIp: '10.24.8.51',
      }),
    });
    assert.equal(r.status, 401);
  }
  const adminAfterFailed = await env.db.findUserByEmail('admin@securex.ai');
  assert.equal(adminAfterFailed.status, 'active');
  assert.equal(adminAfterFailed.failedLoginCount, 2);

  // Subsequent valid admin login succeeds and resets failedLoginCount
  const adminReloginRes = await fetch(`${env.baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'admin@securex.ai',
      password: 'SecureX@2026',
      sourceIp: '10.24.8.51',
    }),
  });
  assert.equal(adminReloginRes.status, 200);
  assert.equal((await env.db.findUserByEmail('admin@securex.ai')).failedLoginCount, 0);

  // 3. Configure failed-login & temporary account restriction thresholds via Admin Panel API
  const policyPatch = await fetch(`${env.baseUrl}/api/admin/policies`, {
    method: 'PATCH',
    headers: adminHeaders,
    body: JSON.stringify({
      maxFailedLoginAttempts: 3,
      failedLoginWindowMinutes: 15,
      tempAccountBlockMinutes: 10,
      tempBlockMinutes: 10,
    }),
  });
  assert.equal(policyPatch.status, 200);
  const { policyConfig } = await policyPatch.json();
  assert.equal(policyConfig.maxFailedLoginAttempts, 3);
  assert.equal(policyConfig.tempAccountBlockMinutes, 10);

  // 4. Suspicious / brute-force login against admin triggers temporary restriction (not permanent, not immune)
  for (let i = 0; i < 2; i++) {
    const r = await fetch(`${env.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'admin@securex.ai',
        password: 'BadPasswordAttempt',
        sourceIp: '10.24.8.55',
      }),
    });
    assert.equal(r.status, 401);
  }
  const adminLockoutAttempt = await fetch(`${env.baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'admin@securex.ai',
      password: 'BadPasswordAttempt',
      sourceIp: '10.24.8.55',
    }),
  });
  assert.equal(adminLockoutAttempt.status, 403);
  const lockedAdmin = await env.db.findUserByEmail('admin@securex.ai');
  assert.equal(lockedAdmin.status, 'restricted');
  assert.ok(lockedAdmin.restrictedUntil);

  // Even valid password fails while restricted
  const lockedLoginTry = await fetch(`${env.baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'admin@securex.ai',
      password: 'SecureX@2026',
      sourceIp: '10.24.8.55',
    }),
  });
  assert.equal(lockedLoginTry.status, 403);

  // 5. Secure local administrator recovery checks
  // 5a. Analyst cannot perform local admin recovery
  await assert.rejects(
    () => recoverAdminLocally(env.db, { email: 'analyst@securex.ai', password: 'Analyst@2026' }),
    /only administrator accounts/i
  );
  // 5b. Wrong admin password is rejected (no hardcoded bypass)
  await assert.rejects(
    () => recoverAdminLocally(env.db, { email: 'admin@securex.ai', password: 'WrongPassword' }),
    /Invalid administrator credentials/i
  );
  // 5c. Valid admin credentials recover access & record audit log while preserving events/chain
  const recoveryResult = await recoverAdminLocally(env.db, {
    email: 'admin@securex.ai',
    password: 'SecureX@2026',
  });
  assert.equal(recoveryResult.restoredUser.status, 'active');
  assert.equal(recoveryResult.restoredUser.flagged, false);

  const recoveredAdminLogin = await fetch(`${env.baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'admin@securex.ai',
      password: 'SecureX@2026',
      sourceIp: '10.24.8.50',
    }),
  });
  assert.equal(recoveredAdminLogin.status, 200);

  // 6. Legitimate analyst brute-forced + independent IP block, vs suspicious user who remains restricted
  const legitReg = await fetch(`${env.baseUrl}/api/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      name: 'Legit User',
      email: 'legit.user@securex.ai',
      password: 'LegitPassword!23',
    }),
  });
  assert.equal(legitReg.status, 201);
  const legitJson = await legitReg.json();

  // RBAC: analyst cannot access /api/admin/restricted-accounts or /restore
  const analystRestrictedList = await fetch(`${env.baseUrl}/api/admin/restricted-accounts`, {
    headers: { Authorization: `Bearer ${legitJson.token}` },
  });
  assert.equal(analystRestrictedList.status, 403);
  const analystRestoreTry = await fetch(
    `${env.baseUrl}/api/admin/users/${legitJson.user.id}/restore`,
    {
      method: 'POST',
      headers: { Authorization: `Bearer ${legitJson.token}` },
    }
  );
  assert.equal(analystRestoreTry.status, 403);

  // Trigger critical event restricting legit.user@securex.ai & IP 203.0.113.200
  const legitCritRes = await fetch(`${env.baseUrl}/api/events/ingest`, {
    method: 'POST',
    headers: adminHeaders,
    body: JSON.stringify({
      username: 'legit.user@securex.ai',
      sourceIp: '203.0.113.200',
      eventType: 'FAILED_LOGIN',
      scenario: 'Brute-Force Login Attempts',
      failed_login_attempts: 35,
      login_frequency_per_min: 45,
      ip_reputation_risk: 0.75,
      unusual_hour_or_geo_score: 0.65,
    }),
  });
  assert.equal(legitCritRes.status, 201);
  const legitCrit = await legitCritRes.json();
  assert.equal(legitCrit.affectedUser.status, 'restricted');

  // Restricted legitimate user login is blocked (403)
  const blockedUserLogin = await fetch(`${env.baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'legit.user@securex.ai',
      password: 'LegitPassword!23',
      sourceIp: '10.24.8.60',
    }),
  });
  assert.equal(blockedUserLogin.status, 403);

  // Verify Restricted Accounts endpoint lists legit.user@securex.ai & cloud.ops@securex.ai (suspicious user)
  const raRes = await fetch(`${env.baseUrl}/api/admin/restricted-accounts`, {
    headers: adminHeaders,
  });
  assert.equal(raRes.status, 200);
  const raJson = await raRes.json();
  const legitEntry = raJson.restrictedAccounts.find((r) => r.email === 'legit.user@securex.ai');
  assert.ok(legitEntry);
  assert.equal(legitEntry.role, 'user');
  assert.equal(legitEntry.accountRestrictionStatus, 'TEMP_RESTRICTED');
  assert.equal(legitEntry.ipRestrictionStatus, 'TEMP_RESTRICTED');
  assert.ok(legitEntry.restrictedAt);
  assert.ok(legitEntry.restrictedUntil);
  assert.ok(legitEntry.riskScore >= 85);

  // Also explicitly block IP 203.0.113.200 at admin level to verify independent IP preservation
  const blockIpRes = await fetch(`${env.baseUrl}/api/ips/203.0.113.200/block`, {
    method: 'POST',
    headers: adminHeaders,
    body: JSON.stringify({ reason: 'Independent attacker IP block' }),
  });
  assert.equal(blockIpRes.status, 200);

  // 7. Manual user access restoration clears ONLY account restriction, keeps IP block, logs audit, preserves events & EVM
  const restoreRes = await fetch(`${env.baseUrl}/api/admin/users/${legitEntry.id}/restore`, {
    method: 'POST',
    headers: adminHeaders,
  });
  assert.equal(restoreRes.status, 200);
  const restoreJson = await restoreRes.json();
  assert.equal(restoreJson.user.status, 'active');
  assert.equal(restoreJson.user.flagged, false);
  assert.ok(restoreJson.independentIpRestriction);
  assert.equal(restoreJson.independentIpRestriction.blocked, true);

  // Independent IP 203.0.113.200 MUST still be blocked!
  const ipStillBlocked = await env.db.findIp('203.0.113.200');
  assert.equal(ipStillBlocked.blocked, true);
  const loginFromBlockedIp = await fetch(`${env.baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'legit.user@securex.ai',
      password: 'LegitPassword!23',
      sourceIp: '203.0.113.200',
    }),
  });
  assert.equal(loginFromBlockedIp.status, 403);

  // Restored legitimate user CAN log in from a clean IP with existing credentials!
  const restoredUserLogin = await fetch(`${env.baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'legit.user@securex.ai',
      password: 'LegitPassword!23',
      sourceIp: '10.24.8.60',
    }),
  });
  assert.equal(restoredUserLogin.status, 200);

  // Suspicious user (cloud.ops@securex.ai) who was NOT restored remains restricted
  const cloudOpsLogin = await fetch(`${env.baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'cloud.ops@securex.ai',
      password: 'CloudOps@2026',
      sourceIp: '10.24.8.61',
    }),
  });
  assert.equal(cloudOpsLogin.status, 403);

  // 8. Automatic temporary account restriction expiry restores access automatically
  await env.db.expireOutdatedResponses('2099-01-01T00:00:00.000Z');
  const cloudOpsAutoRestored = await env.db.findUserByEmail('cloud.ops@securex.ai');
  assert.equal(cloudOpsAutoRestored.status, 'active');
  assert.equal(cloudOpsAutoRestored.flagged, false);
  const cloudOpsLoginAfterExpiry = await fetch(`${env.baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'cloud.ops@securex.ai',
      password: 'CloudOps@2026',
      sourceIp: '10.24.8.61',
    }),
  });
  assert.equal(cloudOpsLoginAfterExpiry.status, 200);

  // 9. Suspicious admin login (from malicious IP + unknown device + unusual geo) is detected & blocked (403 DENY)
  await env.db.upsertIp({
    ip: '185.220.101.99',
    eventCount: 5,
    suspiciousCount: 5,
    maxRiskScore: 98.0,
    lastRiskScore: 98.0,
    reputation: 'MALICIOUS',
    blocked: false,
    temporaryRestrictedUntil: null,
    blockReason: null,
    lastSeen: new Date().toISOString(),
  });
  const suspiciousAdminLogin = await fetch(`${env.baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'User-Agent': 'SuspiciousBot/9.9',
    },
    body: JSON.stringify({
      email: 'admin@securex.ai',
      password: 'SecureX@2026',
      sourceIp: '185.220.101.99',
      forceUnknownDevice: true,
      unusual_hour_or_geo_score: 0.95,
    }),
  });
  assert.equal(suspiciousAdminLogin.status, 403);
  const suspiciousAdminJson = await suspiciousAdminLogin.json();
  assert.equal(suspiciousAdminJson.zeroTrustDecision, 'DENY');
  assert.equal((await env.db.findUserByEmail('admin@securex.ai')).status, 'restricted');

  // Recover admin again via local recovery CLI service
  await recoverAdminLocally(env.db, { email: 'admin@securex.ai', password: 'SecureX@2026' });

  // 10. Audit logs & Blockchain verification remain intact
  const auditRes = await fetch(`${env.baseUrl}/api/admin/audit-logs`, { headers: adminHeaders });
  assert.equal(auditRes.status, 200);
  const auditJson = await auditRes.json();
  assert.ok(auditJson.logs.some((l) => l.action === 'ADMIN_LOCAL_RECOVERY'));
  assert.ok(auditJson.logs.some((l) => l.action === 'RESTORE_USER_ACCESS'));

  const evmVerify = await fetch(`${env.baseUrl}/api/blockchain/verify/${legitCrit.event.id}`, {
    method: 'POST',
    headers: adminHeaders,
    body: JSON.stringify({}),
  });
  assert.equal(evmVerify.status, 200);
  assert.equal((await evmVerify.json()).verification.verified, true);
});

test('Localhost IP handling prevents cross-user loopback lockout, normalizes restored user devices, and supports controlled localhost recovery', async (t) => {
  const env = await startTestEnv();
  t.after(async () => {
    await new Promise((resolve) => env.server.close(resolve));
    await env.db.close();
    fs.rmSync(env.tmpDir, { recursive: true, force: true });
  });

  // 1. Simulate a previously-restricted 127.0.0.1 record (legacy/prior incident) + restricted admin
  await env.db.upsertIp({
    ip: '127.0.0.1',
    eventCount: 10,
    suspiciousCount: 5,
    maxRiskScore: 88.0,
    lastRiskScore: 88.0,
    reputation: 'MALICIOUS',
    blocked: false,
    temporaryRestrictedUntil: '2099-01-01T00:00:00.000Z',
    blockReason: 'Legacy localhost restriction',
    lastSeen: new Date().toISOString(),
  });
  const adminUser = await env.db.findUserByEmail('admin@securex.ai');
  await env.db.updateUser(adminUser.id, {
    status: 'restricted',
    flagged: true,
    restrictionReason: 'Test admin lock',
  });

  // Normal login on 127.0.0.1 is blocked while temporaryRestrictedUntil is active
  const blockedLocalLogin = await fetch(`${env.baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'admin@securex.ai', password: 'SecureX@2026' }),
  });
  assert.equal(blockedLocalLogin.status, 403);

  // Controlled local server recovery clears BOTH admin account lock and adaptive 127.0.0.1 lock
  const recovered = await recoverAdminLocally(env.db, {
    email: 'admin@securex.ai',
    password: 'SecureX@2026',
    clearLocalhostIp: true,
  });
  assert.equal(recovered.restoredUser.status, 'active');
  assert.ok(recovered.clearedLocalhostIps.includes('127.0.0.1'));

  // Admin can now log in on 127.0.0.1
  const adminLoginRes = await fetch(`${env.baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'User-Agent': 'Mozilla/5.0 Chrome/128' },
    body: JSON.stringify({ email: 'admin@securex.ai', password: 'SecureX@2026' }),
  });
  assert.equal(adminLoginRes.status, 200);
  const adminAuth = await adminLoginRes.json();
  const adminHeaders = {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${adminAuth.token}`,
  };

  // 2. Critical event targeting an analyst on 127.0.0.1 locks ONLY that analyst, NOT 127.0.0.1 globally
  const critAnalyst = await fetch(`${env.baseUrl}/api/events/ingest`, {
    method: 'POST',
    headers: adminHeaders,
    body: JSON.stringify({
      username: 'analyst@securex.ai',
      sourceIp: '127.0.0.1',
      eventType: 'FAILED_LOGIN',
      failed_login_attempts: 38,
      login_frequency_per_min: 50,
      ip_reputation_risk: 0.7,
      unusual_hour_or_geo_score: 0.7,
    }),
  });
  assert.equal(critAnalyst.status, 201);
  assert.equal((await env.db.findUserByEmail('analyst@securex.ai')).status, 'restricted');

  // Admin on 127.0.0.1 is NOT locked out by the analyst's critical event on localhost
  const adminStillWorks = await fetch(`${env.baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'User-Agent': 'Mozilla/5.0 Chrome/128' },
    body: JSON.stringify({ email: 'admin@securex.ai', password: 'SecureX@2026' }),
  });
  assert.equal(adminStillWorks.status, 200);

  // Analyst IS still restricted even on 127.0.0.1 (no global whitelist!)
  const analystBlocked = await fetch(`${env.baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'User-Agent': 'Mozilla/5.0 Chrome/128' },
    body: JSON.stringify({ email: 'analyst@securex.ai', password: 'Analyst@2026' }),
  });
  assert.equal(analystBlocked.status, 403);

  // Restore analyst via Admin API & verify analyst can log in again on their browser
  const analystRec = await env.db.findUserByEmail('analyst@securex.ai');
  const restoreAnalyst = await fetch(`${env.baseUrl}/api/admin/users/${analystRec.id}/restore`, {
    method: 'POST',
    headers: adminHeaders,
  });
  assert.equal(restoreAnalyst.status, 200);
  const analystRestoredLogin = await fetch(`${env.baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'User-Agent': 'Mozilla/5.0 Chrome/128' },
    body: JSON.stringify({ email: 'analyst@securex.ai', password: 'Analyst@2026' }),
  });
  assert.equal(analystRestoredLogin.status, 200);
});

test('Role migration (analyst -> user), strict admin RBAC, JWT normalization, and user private data isolation', async (t) => {
  const env = await startTestEnv();
  t.after(async () => {
    await new Promise((resolve) => env.server.close(resolve));
    await env.db.close();
    fs.rmSync(env.tmpDir, { recursive: true, force: true });
  });

  // 1. Seed a legacy 'analyst' account directly in SQLite alongside a second admin account
  //    and re-run SqliteAdapter.init() to verify non-destructive migration.
  await env.db.createUser({
    id: 'usr_legacy_01',
    name: 'Legacy Analyst',
    email: 'legacy.analyst@securex.ai',
    passwordHash: (await env.db.findUserByEmail('analyst@securex.ai')).passwordHash,
    role: 'analyst',
    status: 'active',
    flagged: false,
    createdAt: '2026-12-01T00:00:00.000Z',
  });
  await env.db.createUser({
    id: 'usr_admin_02',
    name: 'Second Admin',
    email: 'admin2@securex.ai',
    passwordHash: (await env.db.findUserByEmail('admin@securex.ai')).passwordHash,
    role: 'admin',
    status: 'active',
    flagged: false,
    createdAt: '2026-12-01T00:00:00.000Z',
  });

  // Re-initialize adapter on same SQLite file (simulating upgrade restart)
  const sqlitePath = path.join(env.tmpDir, 'test.db');
  await env.db.close();
  const migratedDb = await createDatabase({ driver: 'sqlite', sqlitePath });
  env.db = migratedDb;

  const legacyUser = await migratedDb.findUserById('usr_legacy_01');
  assert.equal(legacyUser.role, 'user');
  assert.equal(legacyUser.email, 'legacy.analyst@securex.ai');
  const admin1 = await migratedDb.findUserByEmail('admin@securex.ai');
  const admin2 = await migratedDb.findUserByEmail('admin2@securex.ai');
  assert.equal(admin1.role, 'admin');
  assert.equal(admin2.role, 'admin');

  // Re-bind app to reopened DB for HTTP tests
  const app = createApp(migratedDb, env.blockchainService, { serveStatic: false });
  await new Promise((resolve) => env.server.close(resolve));
  env.server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const { port } = env.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  // 2. Register two distinct normal users (verify role='user')
  const regA = await (
    await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'User Alice', email: 'alice@securex.ai', password: 'AlicePassword1!' }),
    })
  ).json();
  const regB = await (
    await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'User Bob', email: 'bob@securex.ai', password: 'BobPassword1!' }),
    })
  ).json();
  assert.equal(regA.user.role, 'user');
  assert.equal(regB.user.role, 'user');

  const aliceHeaders = { 'Content-Type': 'application/json', Authorization: `Bearer ${regA.token}` };
  const bobHeaders = { 'Content-Type': 'application/json', Authorization: `Bearer ${regB.token}` };

  // 3. Admin logs in and accesses all security modules
  const adminLogin = await (
    await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'admin@securex.ai', password: 'SecureX@2026', sourceIp: '10.24.8.50' }),
    })
  ).json();
  const adminHeaders = { 'Content-Type': 'application/json', Authorization: `Bearer ${adminLogin.token}` };

  // 4. Normal user CAN access permitted original security dashboard features for their own account
  const aliceEventRes = await fetch(`${baseUrl}/api/events/ingest`, {
    method: 'POST',
    headers: aliceHeaders,
    body: JSON.stringify({
      sourceIp: '10.24.20.11',
      eventType: 'SUSPICIOUS_ACCESS_PATTERN',
      failed_login_attempts: 4,
      login_frequency_per_min: 18,
      unusual_hour_or_geo_score: 0.7,
    }),
  });
  assert.equal(aliceEventRes.status, 201);
  const aliceEvent = await aliceEventRes.json();
  assert.ok(aliceEvent.event.explanation?.feature_contributions?.length > 0);
  assert.ok(aliceEvent.event.txHash?.startsWith('0x'));

  const bobUploadRes = await fetch(`${baseUrl}/api/uploads`, {
    method: 'POST',
    headers: bobHeaders,
    body: JSON.stringify({
      filename: 'bob-private-notes.txt',
      mimeType: 'text/plain',
      contentText: 'Confidential notes for Bob only',
    }),
  });
  assert.equal(bobUploadRes.status, 201);
  const bobUpload = await bobUploadRes.json();

  // Normal user CAN view own dashboard overview, events, alerts, devices, zero trust, IPs, uploads, and blockchain records
  for (const userDashboardEndpoint of [
    '/api/dashboard/overview',
    '/api/events',
    '/api/alerts',
    '/api/devices',
    '/api/zerotrust/decisions',
    '/api/ips',
    '/api/uploads',
    '/api/cloud/integrations',
    '/api/blockchain/status',
    '/api/blockchain/records',
  ]) {
    const r = await fetch(`${baseUrl}${userDashboardEndpoint}`, { headers: aliceHeaders });
    assert.equal(r.status, 200, `Expected 200 for user on ${userDashboardEndpoint}`);
  }

  // 5. Normal users CANNOT access Admin Panel APIs or perform administrative actions (403)
  for (const adminOnlyEndpoint of [
    '/api/admin/users',
    '/api/admin/restricted-accounts',
    '/api/admin/audit-logs',
    '/api/admin/policies',
    '/api/admin/responses',
    '/api/admin/metrics',
  ]) {
    const r = await fetch(`${baseUrl}${adminOnlyEndpoint}`, { headers: aliceHeaders });
    assert.equal(r.status, 403, `Expected 403 for user on ${adminOnlyEndpoint}`);
  }

  for (const [method, pathUrl, body] of [
    ['POST', `/api/admin/users/${regB.user.id}/restore`, {}],
    ['PATCH', `/api/admin/users/${regB.user.id}`, { role: 'admin' }],
    ['PATCH', '/api/admin/policies', { lowMax: 20 }],
    ['POST', '/api/ips/10.24.20.11/block', { reason: 'unauthorized' }],
    ['POST', '/api/cloud/ingest/aws_cloudtrail', {}],
  ]) {
    const r = await fetch(`${baseUrl}${pathUrl}`, {
      method,
      headers: aliceHeaders,
      body: JSON.stringify(body),
    });
    assert.equal(r.status, 403, `Expected 403 for user on ${method} ${pathUrl}`);
  }

  // Legacy JWT with role='analyst' is normalized to 'user' and denied admin endpoints
  const legacyAnalystToken = jwt.sign(
    { sub: regA.user.id, email: regA.user.email, name: regA.user.name, role: 'analyst' },
    config.jwtSecret,
    { expiresIn: '1h' }
  );
  const legacyAdminTry = await fetch(`${baseUrl}/api/admin/users`, {
    headers: { Authorization: `Bearer ${legacyAnalystToken}` },
  });
  assert.equal(legacyAdminTry.status, 403);

  // 6. Data isolation: Alice cannot see Bob's events, uploads, devices, alerts, or verify Bob's events
  const aliceEvents = await (await fetch(`${baseUrl}/api/events`, { headers: aliceHeaders })).json();
  assert.ok(aliceEvents.events.every((e) => e.username === 'alice@securex.ai' || e.userId === regA.user.id));
  assert.ok(!aliceEvents.events.some((e) => e.id === bobUpload.event.id));

  const aliceAccessBobEvent = await fetch(`${baseUrl}/api/events/${bobUpload.event.id}`, {
    headers: aliceHeaders,
  });
  assert.equal(aliceAccessBobEvent.status, 403);

  const aliceVerifyBobEvent = await fetch(`${baseUrl}/api/blockchain/verify/${bobUpload.event.id}`, {
    method: 'POST',
    headers: aliceHeaders,
    body: JSON.stringify({}),
  });
  assert.equal(aliceVerifyBobEvent.status, 403);

  // Alice CAN verify her own event on-chain
  const aliceVerifyOwnEvent = await fetch(`${baseUrl}/api/blockchain/verify/${aliceEvent.event.id}`, {
    method: 'POST',
    headers: aliceHeaders,
    body: JSON.stringify({}),
  });
  assert.equal(aliceVerifyOwnEvent.status, 200);
  assert.equal((await aliceVerifyOwnEvent.json()).verification.verified, true);

  // Alice cannot ingest or evaluate targeting Bob
  const crossIngest = await fetch(`${baseUrl}/api/events/ingest`, {
    method: 'POST',
    headers: aliceHeaders,
    body: JSON.stringify({ username: 'bob@securex.ai', sourceIp: '10.24.20.11' }),
  });
  assert.equal(crossIngest.status, 403);

  const crossZt = await fetch(`${baseUrl}/api/zerotrust/evaluate`, {
    method: 'POST',
    headers: aliceHeaders,
    body: JSON.stringify({ username: 'bob@securex.ai', sourceIp: '10.24.20.11' }),
  });
  assert.equal(crossZt.status, 403);

  const aliceUploads = await (await fetch(`${baseUrl}/api/uploads`, { headers: aliceHeaders })).json();
  assert.ok(!aliceUploads.uploads.some((u) => u.id === bobUpload.upload.id));

  const aliceOverview = await (await fetch(`${baseUrl}/api/dashboard/overview`, { headers: aliceHeaders })).json();
  assert.ok(aliceOverview.recentActivity.every((e) => e.username === 'alice@securex.ai' || e.userId === regA.user.id));
  assert.ok(aliceOverview.blockedSessions.every((b) => b.target === 'alice@securex.ai'));

  // 7. Admin CAN access all security modules and promote/demote between 'user' and 'admin'
  for (const adminEndpoint of [
    '/api/admin/users',
    '/api/admin/restricted-accounts',
    '/api/admin/audit-logs',
    '/api/ips',
    '/api/cloud/integrations',
    '/api/blockchain/records',
  ]) {
    const r = await fetch(`${baseUrl}${adminEndpoint}`, { headers: adminHeaders });
    assert.equal(r.status, 200, `Expected 200 for admin on ${adminEndpoint}`);
  }

  const promoteRes = await fetch(`${baseUrl}/api/admin/users/${regB.user.id}`, {
    method: 'PATCH',
    headers: adminHeaders,
    body: JSON.stringify({ role: 'admin' }),
  });
  assert.equal(promoteRes.status, 200);
  assert.equal((await promoteRes.json()).user.role, 'admin');

  const demoteRes = await fetch(`${baseUrl}/api/admin/users/${regB.user.id}`, {
    method: 'PATCH',
    headers: adminHeaders,
    body: JSON.stringify({ role: 'user' }),
  });
  assert.equal(demoteRes.status, 200);
  assert.equal((await demoteRes.json()).user.role, 'user');
});
