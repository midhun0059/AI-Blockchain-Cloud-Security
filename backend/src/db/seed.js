import bcrypt from 'bcryptjs';
import { ingestSecurityEvent } from '../services/adaptiveEngine.js';
import { deriveDeviceFingerprint } from '../services/deviceService.js';

export async function seedInitialData(db, blockchainService) {
  const existingAdmin = await db.findUserByEmail('admin@securex.ai');
  if (!existingAdmin) {
    const adminHash = await bcrypt.hash('SecureX@2026', 10);
    await db.createUser({
      id: 'usr_admin_01',
      name: 'Alex Rivera (SecOps Admin)',
      email: 'admin@securex.ai',
      passwordHash: adminHash,
      role: 'admin',
      status: 'active',
      flagged: false,
      createdAt: new Date().toISOString(),
    });
  }

  const existingAnalyst = await db.findUserByEmail('analyst@securex.ai');
  if (!existingAnalyst) {
    const analystHash = await bcrypt.hash('Analyst@2026', 10);
    await db.createUser({
      id: 'usr_analyst_01',
      name: 'Maya Lin (Standard User)',
      email: 'analyst@securex.ai',
      passwordHash: analystHash,
      role: 'user',
      status: 'active',
      flagged: false,
      createdAt: new Date().toISOString(),
    });
  }

  const existingTarget = await db.findUserByEmail('cloud.ops@securex.ai');
  if (!existingTarget) {
    const targetHash = await bcrypt.hash('CloudOps@2026', 10);
    await db.createUser({
      id: 'usr_ops_01',
      name: 'Cloud Operations Service',
      email: 'cloud.ops@securex.ai',
      passwordHash: targetHash,
      role: 'user',
      status: 'active',
      flagged: false,
      createdAt: new Date().toISOString(),
    });
  }

  const policyCfg = await db.getPolicyConfig();
  if (!policyCfg) {
    await db.savePolicyConfig({
      lowMax: 29.9,
      mediumMax: 59.9,
      highMax: 84.9,
      rateLimitRpm: 30,
      tempBlockMinutes: 15,
      tempAccountBlockMinutes: 15,
      maxFailedLoginAttempts: 5,
      failedLoginWindowMinutes: 15,
      autoBlockchainAnchor: true,
    });
  }

  const integrations = await db.listCloudIntegrations();
  if (integrations.length === 0) {
    await db.upsertCloudIntegration({
      provider: 'aws_cloudtrail',
      displayName: 'AWS CloudTrail',
      enabled: true,
      accountOrProjectId: 'aws-acct-123456789012 (sample)',
      endpointPath: '/api/cloud/ingest/aws_cloudtrail',
    });
    await db.upsertCloudIntegration({
      provider: 'azure_activity',
      displayName: 'Microsoft Azure Activity Logs',
      enabled: true,
      accountOrProjectId: 'azure-sub-001 (sample)',
      endpointPath: '/api/cloud/ingest/azure_activity',
    });
    await db.upsertCloudIntegration({
      provider: 'gcp_audit',
      displayName: 'Google Cloud Audit Logs',
      enabled: true,
      accountOrProjectId: 'gcp-proj-securex (sample)',
      endpointPath: '/api/cloud/ingest/gcp_audit',
    });
  }

  // Register baseline trusted device for analyst so initial normal login is recognized
  const trustedDev = deriveDeviceFingerprint({
    userAgent: 'Mozilla/5.0 (Linux; Android 13) Chrome/128',
    platform: 'Android ARM64',
    timezone: 'UTC',
    language: 'en-US',
    deviceToken: 'dev_analyst_trusted_01',
  });
  if (!(await db.findDevice(trustedDev.deviceId))) {
    const now = new Date().toISOString();
    await db.upsertDevice({
      deviceId: trustedDev.deviceId,
      userId: 'usr_analyst_01',
      label: trustedDev.label,
      fingerprintHash: trustedDev.fingerprintHash,
      recognized: true,
      eventCount: 5,
      suspiciousCount: 0,
      maxRiskScore: 14.0,
      reputation: 'TRUSTED',
      firstSeen: now,
      lastSeen: now,
    });
  }

  await blockchainService.init();

  const existingEvents = await db.listEvents({ limit: 5 });
  if (existingEvents.length === 0) {
    const seedScenarios = [
      {
        id: 'evt_seed_001',
        userId: 'usr_analyst_01',
        eventType: 'SUCCESSFUL_LOGIN',
        username: 'analyst@securex.ai',
        sourceIp: '10.24.8.14',
        deviceId: 'dev_analyst_trusted_01',
        deviceSignal: {
          userAgent: 'Mozilla/5.0 (Linux; Android 13) Chrome/128',
          platform: 'Android ARM64',
          timezone: 'UTC',
          language: 'en-US',
          deviceToken: 'dev_analyst_trusted_01',
        },
        scenario: 'Normal Login',
        failed_login_attempts: 0,
        login_frequency_per_min: 2,
        unique_ips_for_user: 1,
        ip_reputation_risk: 0.04,
        unusual_hour_or_geo_score: 0.05,
        endpoint_access_rate: 16,
        unique_endpoints_accessed: 4,
        suspicious_payload_score: 0.0,
        unknown_device_risk: 0.04,
        abnormal_file_upload_score: 0.0,
      },
      {
        id: 'evt_seed_002',
        userId: 'usr_ops_01',
        eventType: 'ABNORMAL_LOGIN_FREQUENCY',
        username: 'cloud.ops@securex.ai',
        sourceIp: '198.51.100.88',
        scenario: 'Abnormal Login Frequency',
        failed_login_attempts: 4,
        login_frequency_per_min: 38,
        unique_ips_for_user: 4,
        ip_reputation_risk: 0.34,
        unusual_hour_or_geo_score: 0.42,
        endpoint_access_rate: 55,
        unique_endpoints_accessed: 7,
        suspicious_payload_score: 0.05,
      },
      {
        id: 'evt_seed_003',
        userId: 'usr_ops_01',
        eventType: 'UNUSUAL_API_REQUEST',
        username: 'cloud.ops@securex.ai',
        sourceIp: '45.155.205.91',
        scenario: 'Suspicious Request Behaviour',
        failed_login_attempts: 3,
        login_frequency_per_min: 18,
        unique_ips_for_user: 2,
        ip_reputation_risk: 0.56,
        unusual_hour_or_geo_score: 0.36,
        endpoint_access_rate: 105,
        unique_endpoints_accessed: 16,
        request_sample: "GET /api/iam/keys?filter=' UNION SELECT secret FROM tokens --",
      },
      {
        id: 'evt_seed_004',
        userId: 'usr_ops_01',
        eventType: 'FAILED_LOGIN',
        username: 'cloud.ops@securex.ai',
        sourceIp: '185.220.101.74',
        scenario: 'Brute-Force Login Attempts',
        failed_login_attempts: 34,
        login_frequency_per_min: 48,
        unique_ips_for_user: 2,
        ip_reputation_risk: 0.72,
        unusual_hour_or_geo_score: 0.58,
        endpoint_access_rate: 54,
        unique_endpoints_accessed: 3,
        suspicious_payload_score: 0.08,
      },
    ];

    for (const ev of seedScenarios) {
      if (await db.findEventById(ev.id)) {
        continue;
      }
      const onChain = await blockchainService.getRecord(ev.id);
      if (onChain.exists) {
        continue;
      }
      await ingestSecurityEvent(db, blockchainService, ev);
    }
  }
}
