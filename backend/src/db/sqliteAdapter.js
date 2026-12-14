import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

function parseJson(value, fallback) {
  if (!value) return fallback;
  try {
    return JSON.parse(value);
  } catch {
    return fallback;
  }
}

export class SqliteAdapter {
  constructor(dbPath) {
    this.dbPath = dbPath;
    this.db = null;
  }

  async init() {
    if (this.dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(this.dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(this.dbPath);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA foreign_keys = ON;');

    this.db.exec(`
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'user',
        status TEXT NOT NULL DEFAULT 'active',
        flagged INTEGER NOT NULL DEFAULT 0,
        restricted_at TEXT,
        restricted_until TEXT,
        restriction_reason TEXT,
        restriction_risk_score REAL,
        restriction_source_ip TEXT,
        failed_login_count INTEGER NOT NULL DEFAULT 0,
        last_failed_login_at TEXT,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ip_records (
        ip TEXT PRIMARY KEY,
        event_count INTEGER NOT NULL DEFAULT 0,
        suspicious_count INTEGER NOT NULL DEFAULT 0,
        max_risk_score REAL NOT NULL DEFAULT 0.0,
        last_risk_score REAL NOT NULL DEFAULT 0.0,
        reputation TEXT NOT NULL DEFAULT 'NEUTRAL',
        blocked INTEGER NOT NULL DEFAULT 0,
        temporary_restricted_until TEXT,
        block_reason TEXT,
        last_seen TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS devices (
        device_id TEXT PRIMARY KEY,
        user_id TEXT,
        label TEXT NOT NULL,
        fingerprint_hash TEXT NOT NULL,
        recognized INTEGER NOT NULL DEFAULT 0,
        event_count INTEGER NOT NULL DEFAULT 0,
        suspicious_count INTEGER NOT NULL DEFAULT 0,
        max_risk_score REAL NOT NULL DEFAULT 0.0,
        reputation TEXT NOT NULL DEFAULT 'UNFAMILIAR',
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
      );

      CREATE TABLE IF NOT EXISTS policy_thresholds (
        id TEXT PRIMARY KEY,
        low_max REAL NOT NULL DEFAULT 29.9,
        medium_max REAL NOT NULL DEFAULT 59.9,
        high_max REAL NOT NULL DEFAULT 84.9,
        rate_limit_rpm INTEGER NOT NULL DEFAULT 30,
        temp_block_minutes INTEGER NOT NULL DEFAULT 15,
        temp_account_block_minutes INTEGER NOT NULL DEFAULT 15,
        max_failed_login_attempts INTEGER NOT NULL DEFAULT 5,
        failed_login_window_minutes INTEGER NOT NULL DEFAULT 15,
        auto_blockchain_anchor INTEGER NOT NULL DEFAULT 1,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS alerts (
        id TEXT PRIMARY KEY,
        event_id TEXT NOT NULL,
        source_ip TEXT NOT NULL,
        username TEXT,
        threat_classification TEXT NOT NULL,
        severity TEXT NOT NULL,
        risk_score REAL NOT NULL,
        title TEXT NOT NULL,
        description TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'OPEN',
        acknowledged_by TEXT,
        resolved_by TEXT,
        tx_hash TEXT,
        block_number INTEGER,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS security_events (
        id TEXT PRIMARY KEY,
        user_id TEXT,
        event_type TEXT NOT NULL DEFAULT 'SECURITY_EVENT',
        timestamp TEXT NOT NULL,
        username TEXT,
        source_ip TEXT NOT NULL,
        device_id TEXT,
        request_info_json TEXT NOT NULL DEFAULT '{}',
        scenario TEXT,
        threat_classification TEXT NOT NULL,
        risk_score REAL NOT NULL,
        confidence REAL NOT NULL,
        severity TEXT NOT NULL,
        features_json TEXT NOT NULL,
        explanation_json TEXT NOT NULL,
        zero_trust_decision TEXT NOT NULL DEFAULT 'ALLOW',
        zero_trust_reason TEXT,
        adaptive_action TEXT NOT NULL,
        adaptive_details TEXT NOT NULL,
        alert_id TEXT,
        cloud_provider TEXT,
        event_hash TEXT NOT NULL,
        tx_hash TEXT,
        block_number INTEGER,
        contract_address TEXT,
        blockchain_verified INTEGER NOT NULL DEFAULT 0,
        blockchain_status TEXT NOT NULL DEFAULT 'PENDING'
      );

      CREATE TABLE IF NOT EXISTS zero_trust_decisions (
        id TEXT PRIMARY KEY,
        event_id TEXT,
        user_id TEXT,
        username TEXT,
        source_ip TEXT NOT NULL,
        device_id TEXT,
        decision TEXT NOT NULL,
        risk_score REAL NOT NULL,
        factors_json TEXT NOT NULL,
        reason TEXT NOT NULL,
        tx_hash TEXT,
        block_number INTEGER,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS security_responses (
        id TEXT PRIMARY KEY,
        event_id TEXT,
        target_type TEXT NOT NULL,
        target_value TEXT NOT NULL,
        severity TEXT NOT NULL,
        action TEXT NOT NULL,
        details TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'ACTIVE',
        expires_at TEXT,
        released_by TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS file_uploads (
        id TEXT PRIMARY KEY,
        event_id TEXT,
        user_id TEXT,
        username TEXT,
        original_name TEXT NOT NULL,
        stored_name TEXT NOT NULL,
        mime_type TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        sha256_hash TEXT NOT NULL,
        source_ip TEXT NOT NULL,
        device_id TEXT,
        upload_status TEXT NOT NULL,
        risk_score REAL NOT NULL,
        reason TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS cloud_integrations (
        provider TEXT PRIMARY KEY,
        display_name TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1,
        account_or_project_id TEXT NOT NULL,
        endpoint_path TEXT NOT NULL,
        ingested_count INTEGER NOT NULL DEFAULT 0,
        last_ingested_at TEXT,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS admin_audit_logs (
        id TEXT PRIMARY KEY,
        admin_id TEXT,
        admin_email TEXT NOT NULL,
        action TEXT NOT NULL,
        target TEXT NOT NULL,
        details TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
    `);

    this._migrateSchema();
  }

  _ensureColumn(table, column, definition) {
    const cols = this.db.prepare(`PRAGMA table_info(${table})`).all();
    if (!cols.some((c) => c.name === column)) {
      this.db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
    }
  }

  _migrateSchema() {
    this._ensureColumn('users', 'restricted_at', 'TEXT');
    this._ensureColumn('users', 'restricted_until', 'TEXT');
    this._ensureColumn('users', 'restriction_reason', 'TEXT');
    this._ensureColumn('users', 'restriction_risk_score', 'REAL');
    this._ensureColumn('users', 'restriction_source_ip', 'TEXT');
    this._ensureColumn('users', 'failed_login_count', 'INTEGER NOT NULL DEFAULT 0');
    this._ensureColumn('users', 'last_failed_login_at', 'TEXT');

    this._ensureColumn('policy_thresholds', 'temp_account_block_minutes', 'INTEGER NOT NULL DEFAULT 15');
    this._ensureColumn('policy_thresholds', 'max_failed_login_attempts', 'INTEGER NOT NULL DEFAULT 5');
    this._ensureColumn('policy_thresholds', 'failed_login_window_minutes', 'INTEGER NOT NULL DEFAULT 15');

    // Non-destructive role migration: convert legacy 'analyst' accounts to 'user'
    // while preserving user IDs, passwords, status, restriction metadata, and admins.
    this.db
      .prepare(`UPDATE users SET role = 'user' WHERE lower(role) = 'analyst'`)
      .run();

    // Non-destructive backfill of restriction metadata for any legacy restricted/flagged accounts
    const legacyUsers = this.db
      .prepare(
        `SELECT id, email, status, flagged, restricted_at, restriction_reason
         FROM users
         WHERE (status = 'restricted' OR flagged = 1)
           AND (restricted_at IS NULL OR restriction_reason IS NULL)`
      )
      .all();

    for (const u of legacyUsers) {
      const ev = this.db
        .prepare(
          `SELECT timestamp, source_ip, threat_classification, risk_score, severity
           FROM security_events
           WHERE (user_id = ? OR lower(username) = lower(?))
             AND severity IN ('CRITICAL', 'HIGH')
           ORDER BY timestamp DESC
           LIMIT 1`
        )
        .get(u.id, u.email);

      const reason = ev
        ? `${ev.severity}: ${ev.threat_classification} (AI risk ${ev.risk_score})`
        : u.status === 'restricted'
        ? 'Restricted by adaptive security policy (legacy)'
        : 'Account flagged for security review';

      this.db
        .prepare(
          `UPDATE users
           SET restricted_at = COALESCE(restricted_at, ?),
               restriction_reason = COALESCE(restriction_reason, ?),
               restriction_risk_score = COALESCE(restriction_risk_score, ?),
               restriction_source_ip = COALESCE(restriction_source_ip, ?)
           WHERE id = ?`
        )
        .run(
          ev?.timestamp || new Date().toISOString(),
          reason,
          ev?.risk_score ?? null,
          ev?.source_ip || null,
          u.id
        );
    }
  }

  async close() {
    if (this.db) {
      this.db.close();
      this.db = null;
    }
  }

  getMeta() {
    return {
      driver: 'sqlite',
      engine: 'Node 24 built-in node:sqlite (Termux-compatible)',
      location: this.dbPath === ':memory:' ? 'in-memory' : path.basename(this.dbPath),
      persistent: this.dbPath !== ':memory:',
      atlasConfigured: false,
    };
  }

  _mapUser(row) {
    if (!row) return null;
    return {
      id: row.id,
      name: row.name,
      email: row.email,
      passwordHash: row.password_hash,
      role: row.role,
      status: row.status,
      flagged: Boolean(row.flagged),
      restrictedAt: row.restricted_at || null,
      restrictedUntil: row.restricted_until || null,
      restrictionReason: row.restriction_reason || null,
      restrictionRiskScore: row.restriction_risk_score ?? null,
      restrictionSourceIp: row.restriction_source_ip || null,
      failedLoginCount: row.failed_login_count ?? 0,
      lastFailedLoginAt: row.last_failed_login_at || null,
      createdAt: row.created_at,
    };
  }

  async listUsers() {
    const rows = this.db.prepare('SELECT * FROM users ORDER BY created_at ASC').all();
    return rows.map((r) => this._mapUser(r));
  }

  async findUserByEmail(email) {
    const row = this.db.prepare('SELECT * FROM users WHERE lower(email) = lower(?)').get(email);
    return this._mapUser(row);
  }

  async findUserById(id) {
    const row = this.db.prepare('SELECT * FROM users WHERE id = ?').get(id);
    return this._mapUser(row);
  }

  async createUser(user) {
    this.db
      .prepare(
        `INSERT INTO users (
          id, name, email, password_hash, role, status, flagged,
          restricted_at, restricted_until, restriction_reason, restriction_risk_score,
          restriction_source_ip, failed_login_count, last_failed_login_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        user.id,
        user.name,
        user.email.toLowerCase(),
        user.passwordHash,
        user.role || 'user',
        user.status || 'active',
        user.flagged ? 1 : 0,
        user.restrictedAt || null,
        user.restrictedUntil || null,
        user.restrictionReason || null,
        user.restrictionRiskScore ?? null,
        user.restrictionSourceIp || null,
        user.failedLoginCount ?? 0,
        user.lastFailedLoginAt || null,
        user.createdAt
      );
    return this.findUserById(user.id);
  }

  async updateUser(id, patch) {
    const cur = await this.findUserById(id);
    if (!cur) return null;
    const next = { ...cur, ...patch };
    this.db
      .prepare(
        `UPDATE users SET
          name = ?, role = ?, status = ?, flagged = ?,
          restricted_at = ?, restricted_until = ?, restriction_reason = ?,
          restriction_risk_score = ?, restriction_source_ip = ?,
          failed_login_count = ?, last_failed_login_at = ?
        WHERE id = ?`
      )
      .run(
        next.name,
        next.role,
        next.status,
        next.flagged ? 1 : 0,
        next.restrictedAt || null,
        next.restrictedUntil || null,
        next.restrictionReason || null,
        next.restrictionRiskScore ?? null,
        next.restrictionSourceIp || null,
        next.failedLoginCount ?? 0,
        next.lastFailedLoginAt || null,
        id
      );
    return this.findUserById(id);
  }

  async updateUserPassword(id, passwordHash) {
    this.db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(passwordHash, id);
    return this.findUserById(id);
  }

  _mapIp(row) {
    if (!row) return null;
    return {
      ip: row.ip,
      eventCount: row.event_count,
      suspiciousCount: row.suspicious_count,
      maxRiskScore: row.max_risk_score,
      lastRiskScore: row.last_risk_score,
      reputation: row.reputation,
      blocked: Boolean(row.blocked),
      temporaryRestrictedUntil: row.temporary_restricted_until,
      blockReason: row.block_reason,
      lastSeen: row.last_seen,
    };
  }

  async listIps({ search, reputation, blocked } = {}) {
    const clauses = [];
    const params = [];
    if (search) {
      clauses.push('ip LIKE ?');
      params.push(`%${search}%`);
    }
    if (reputation && reputation !== 'ALL') {
      clauses.push('reputation = ?');
      params.push(reputation);
    }
    if (blocked === 'true' || blocked === true) {
      clauses.push('blocked = 1');
    } else if (blocked === 'false' || blocked === false) {
      clauses.push('blocked = 0');
    }
    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = this.db
      .prepare(`SELECT * FROM ip_records ${where} ORDER BY max_risk_score DESC, last_seen DESC`)
      .all(...params);
    return rows.map((r) => this._mapIp(r));
  }

  async findIp(ip) {
    const row = this.db.prepare('SELECT * FROM ip_records WHERE ip = ?').get(ip);
    return this._mapIp(row);
  }

  async upsertIp(record) {
    const existing = await this.findIp(record.ip);
    if (!existing) {
      this.db
        .prepare(
          `INSERT INTO ip_records (
            ip, event_count, suspicious_count, max_risk_score, last_risk_score,
            reputation, blocked, temporary_restricted_until, block_reason, last_seen
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          record.ip,
          record.eventCount || 0,
          record.suspiciousCount || 0,
          record.maxRiskScore || 0,
          record.lastRiskScore || 0,
          record.reputation || 'NEUTRAL',
          record.blocked ? 1 : 0,
          record.temporaryRestrictedUntil || null,
          record.blockReason || null,
          record.lastSeen || new Date().toISOString()
        );
    } else {
      const next = { ...existing, ...record };
      this.db
        .prepare(
          `UPDATE ip_records SET
            event_count = ?, suspicious_count = ?, max_risk_score = ?, last_risk_score = ?,
            reputation = ?, blocked = ?, temporary_restricted_until = ?, block_reason = ?, last_seen = ?
          WHERE ip = ?`
        )
        .run(
          next.eventCount,
          next.suspiciousCount,
          next.maxRiskScore,
          next.lastRiskScore,
          next.reputation,
          next.blocked ? 1 : 0,
          next.temporaryRestrictedUntil || null,
          next.blockReason || null,
          next.lastSeen,
          record.ip
        );
    }
    return this.findIp(record.ip);
  }

  _mapDevice(row) {
    if (!row) return null;
    return {
      deviceId: row.device_id,
      userId: row.user_id,
      label: row.label,
      fingerprintHash: row.fingerprint_hash,
      recognized: Boolean(row.recognized),
      eventCount: row.event_count,
      suspiciousCount: row.suspicious_count,
      maxRiskScore: row.max_risk_score,
      reputation: row.reputation,
      firstSeen: row.first_seen,
      lastSeen: row.last_seen,
    };
  }

  async listDevices({ userId, reputation, search } = {}) {
    const clauses = [];
    const params = [];
    if (userId) {
      clauses.push('user_id = ?');
      params.push(userId);
    }
    if (reputation && reputation !== 'ALL') {
      clauses.push('reputation = ?');
      params.push(reputation);
    }
    if (search) {
      clauses.push('(device_id LIKE ? OR label LIKE ?)');
      params.push(`%${search}%`, `%${search}%`);
    }
    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = this.db
      .prepare(`SELECT * FROM devices ${where} ORDER BY last_seen DESC`)
      .all(...params);
    return rows.map((r) => this._mapDevice(r));
  }

  async findDevice(deviceId) {
    const row = this.db.prepare('SELECT * FROM devices WHERE device_id = ?').get(deviceId);
    return this._mapDevice(row);
  }

  async upsertDevice(dev) {
    const existing = await this.findDevice(dev.deviceId);
    if (!existing) {
      this.db
        .prepare(
          `INSERT INTO devices (
            device_id, user_id, label, fingerprint_hash, recognized, event_count,
            suspicious_count, max_risk_score, reputation, first_seen, last_seen
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          dev.deviceId,
          dev.userId || null,
          dev.label,
          dev.fingerprintHash,
          dev.recognized ? 1 : 0,
          dev.eventCount || 1,
          dev.suspiciousCount || 0,
          dev.maxRiskScore || 0,
          dev.reputation || 'UNFAMILIAR',
          dev.firstSeen || new Date().toISOString(),
          dev.lastSeen || new Date().toISOString()
        );
    } else {
      const next = { ...existing, ...dev };
      this.db
        .prepare(
          `UPDATE devices SET
            user_id = ?, label = ?, recognized = ?, event_count = ?,
            suspicious_count = ?, max_risk_score = ?, reputation = ?, last_seen = ?
          WHERE device_id = ?`
        )
        .run(
          next.userId || null,
          next.label,
          next.recognized ? 1 : 0,
          next.eventCount,
          next.suspiciousCount,
          next.maxRiskScore,
          next.reputation,
          next.lastSeen,
          dev.deviceId
        );
    }
    return this.findDevice(dev.deviceId);
  }

  _mapPolicyConfig(row) {
    if (!row) return null;
    return {
      id: row.id,
      lowMax: row.low_max,
      mediumMax: row.medium_max,
      highMax: row.high_max,
      rateLimitRpm: row.rate_limit_rpm,
      tempBlockMinutes: row.temp_block_minutes,
      tempAccountBlockMinutes: row.temp_account_block_minutes ?? row.temp_block_minutes ?? 15,
      maxFailedLoginAttempts: row.max_failed_login_attempts ?? 5,
      failedLoginWindowMinutes: row.failed_login_window_minutes ?? 15,
      autoBlockchainAnchor: Boolean(row.auto_blockchain_anchor),
      updatedAt: row.updated_at,
    };
  }

  async getPolicyConfig() {
    const row = this.db.prepare('SELECT * FROM policy_thresholds WHERE id = ?').get('default');
    return this._mapPolicyConfig(row);
  }

  async savePolicyConfig(cfg) {
    const existing = await this.getPolicyConfig();
    const next = {
      id: 'default',
      lowMax: cfg.lowMax ?? existing?.lowMax ?? 29.9,
      mediumMax: cfg.mediumMax ?? existing?.mediumMax ?? 59.9,
      highMax: cfg.highMax ?? existing?.highMax ?? 84.9,
      rateLimitRpm: cfg.rateLimitRpm ?? existing?.rateLimitRpm ?? 30,
      tempBlockMinutes: cfg.tempBlockMinutes ?? existing?.tempBlockMinutes ?? 15,
      tempAccountBlockMinutes:
        cfg.tempAccountBlockMinutes ??
        existing?.tempAccountBlockMinutes ??
        cfg.tempBlockMinutes ??
        existing?.tempBlockMinutes ??
        15,
      maxFailedLoginAttempts: cfg.maxFailedLoginAttempts ?? existing?.maxFailedLoginAttempts ?? 5,
      failedLoginWindowMinutes:
        cfg.failedLoginWindowMinutes ?? existing?.failedLoginWindowMinutes ?? 15,
      autoBlockchainAnchor:
        cfg.autoBlockchainAnchor !== undefined
          ? cfg.autoBlockchainAnchor
          : existing?.autoBlockchainAnchor ?? true,
      updatedAt: new Date().toISOString(),
    };
    if (!existing) {
      this.db
        .prepare(
          `INSERT INTO policy_thresholds (
            id, low_max, medium_max, high_max, rate_limit_rpm, temp_block_minutes,
            temp_account_block_minutes, max_failed_login_attempts, failed_login_window_minutes,
            auto_blockchain_anchor, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          next.id,
          next.lowMax,
          next.mediumMax,
          next.highMax,
          next.rateLimitRpm,
          next.tempBlockMinutes,
          next.tempAccountBlockMinutes,
          next.maxFailedLoginAttempts,
          next.failedLoginWindowMinutes,
          next.autoBlockchainAnchor ? 1 : 0,
          next.updatedAt
        );
    } else {
      this.db
        .prepare(
          `UPDATE policy_thresholds SET
            low_max = ?, medium_max = ?, high_max = ?, rate_limit_rpm = ?,
            temp_block_minutes = ?, temp_account_block_minutes = ?,
            max_failed_login_attempts = ?, failed_login_window_minutes = ?,
            auto_blockchain_anchor = ?, updated_at = ?
          WHERE id = ?`
        )
        .run(
          next.lowMax,
          next.mediumMax,
          next.highMax,
          next.rateLimitRpm,
          next.tempBlockMinutes,
          next.tempAccountBlockMinutes,
          next.maxFailedLoginAttempts,
          next.failedLoginWindowMinutes,
          next.autoBlockchainAnchor ? 1 : 0,
          next.updatedAt,
          next.id
        );
    }
    return this.getPolicyConfig();
  }

  _mapAlert(row) {
    if (!row) return null;
    return {
      id: row.id,
      eventId: row.event_id,
      sourceIp: row.source_ip,
      username: row.username,
      threatClassification: row.threat_classification,
      severity: row.severity,
      riskScore: row.risk_score,
      title: row.title,
      description: row.description,
      status: row.status,
      acknowledgedBy: row.acknowledged_by,
      resolvedBy: row.resolved_by,
      txHash: row.tx_hash,
      blockNumber: row.block_number,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  async listAlerts({ severity, status, limit = 150 } = {}) {
    const clauses = [];
    const params = [];
    if (severity && severity !== 'ALL') {
      clauses.push('severity = ?');
      params.push(severity);
    }
    if (status && status !== 'ALL') {
      clauses.push('status = ?');
      params.push(status);
    }
    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    params.push(Number(limit));
    const rows = this.db
      .prepare(`SELECT * FROM alerts ${where} ORDER BY created_at DESC LIMIT ?`)
      .all(...params);
    return rows.map((r) => this._mapAlert(r));
  }

  async findAlertById(id) {
    const row = this.db.prepare('SELECT * FROM alerts WHERE id = ?').get(id);
    return this._mapAlert(row);
  }

  async createAlert(alert) {
    this.db
      .prepare(
        `INSERT INTO alerts (
          id, event_id, source_ip, username, threat_classification, severity,
          risk_score, title, description, status, acknowledged_by, resolved_by,
          tx_hash, block_number, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        alert.id,
        alert.eventId,
        alert.sourceIp,
        alert.username || null,
        alert.threatClassification,
        alert.severity,
        alert.riskScore,
        alert.title,
        alert.description,
        alert.status || 'OPEN',
        alert.acknowledgedBy || null,
        alert.resolvedBy || null,
        alert.txHash || null,
        alert.blockNumber ?? null,
        alert.createdAt,
        alert.updatedAt || alert.createdAt
      );
    return this.findAlertById(alert.id);
  }

  async updateAlert(id, patch) {
    const cur = await this.findAlertById(id);
    if (!cur) return null;
    const next = { ...cur, ...patch, updatedAt: new Date().toISOString() };
    this.db
      .prepare(
        `UPDATE alerts SET status = ?, acknowledged_by = ?, resolved_by = ?, updated_at = ? WHERE id = ?`
      )
      .run(next.status, next.acknowledgedBy || null, next.resolvedBy || null, next.updatedAt, id);
    return this.findAlertById(id);
  }

  _mapEvent(row) {
    if (!row) return null;
    return {
      id: row.id,
      userId: row.user_id,
      eventType: row.event_type,
      timestamp: row.timestamp,
      username: row.username,
      sourceIp: row.source_ip,
      deviceId: row.device_id,
      requestInfo: parseJson(row.request_info_json, {}),
      scenario: row.scenario,
      threatClassification: row.threat_classification,
      riskScore: row.risk_score,
      confidence: row.confidence,
      severity: row.severity,
      features: parseJson(row.features_json, {}),
      explanation: parseJson(row.explanation_json, {}),
      zeroTrustDecision: row.zero_trust_decision,
      zeroTrustReason: row.zero_trust_reason,
      adaptiveAction: row.adaptive_action,
      adaptiveDetails: row.adaptive_details,
      alertId: row.alert_id,
      cloudProvider: row.cloud_provider,
      eventHash: row.event_hash,
      txHash: row.tx_hash,
      blockNumber: row.block_number,
      contractAddress: row.contract_address,
      blockchainVerified: Boolean(row.blockchain_verified),
      blockchainStatus: row.blockchain_status,
    };
  }

  async listEvents({ severity, classification, eventType, ip, deviceId, verified, search, limit = 150 } = {}) {
    const clauses = [];
    const params = [];
    if (severity && severity !== 'ALL') {
      clauses.push('severity = ?');
      params.push(severity);
    }
    if (classification && classification !== 'ALL') {
      clauses.push('threat_classification = ?');
      params.push(classification);
    }
    if (eventType && eventType !== 'ALL') {
      clauses.push('event_type = ?');
      params.push(eventType);
    }
    if (ip) {
      clauses.push('source_ip = ?');
      params.push(ip);
    }
    if (deviceId) {
      clauses.push('device_id = ?');
      params.push(deviceId);
    }
    if (verified === 'true' || verified === true) {
      clauses.push('blockchain_verified = 1');
    } else if (verified === 'false' || verified === false) {
      clauses.push('blockchain_verified = 0');
    }
    if (search) {
      clauses.push(
        '(id LIKE ? OR source_ip LIKE ? OR username LIKE ? OR threat_classification LIKE ? OR event_type LIKE ? OR COALESCE(device_id, \'\') LIKE ?)'
      );
      const pat = `%${search}%`;
      params.push(pat, pat, pat, pat, pat, pat);
    }
    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    params.push(Number(limit));
    const rows = this.db
      .prepare(`SELECT * FROM security_events ${where} ORDER BY timestamp DESC LIMIT ?`)
      .all(...params);
    return rows.map((r) => this._mapEvent(r));
  }

  async findEventById(id) {
    const row = this.db.prepare('SELECT * FROM security_events WHERE id = ?').get(id);
    return this._mapEvent(row);
  }

  async createEvent(ev) {
    this.db
      .prepare(
        `INSERT INTO security_events (
          id, user_id, event_type, timestamp, username, source_ip, device_id,
          request_info_json, scenario, threat_classification, risk_score, confidence,
          severity, features_json, explanation_json, zero_trust_decision, zero_trust_reason,
          adaptive_action, adaptive_details, alert_id, cloud_provider, event_hash,
          tx_hash, block_number, contract_address, blockchain_verified, blockchain_status
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        ev.id,
        ev.userId || null,
        ev.eventType || 'SECURITY_EVENT',
        ev.timestamp,
        ev.username || null,
        ev.sourceIp,
        ev.deviceId || null,
        JSON.stringify(ev.requestInfo || {}),
        ev.scenario || null,
        ev.threatClassification,
        ev.riskScore,
        ev.confidence,
        ev.severity,
        JSON.stringify(ev.features || {}),
        JSON.stringify(ev.explanation || {}),
        ev.zeroTrustDecision || 'ALLOW',
        ev.zeroTrustReason || null,
        ev.adaptiveAction,
        ev.adaptiveDetails,
        ev.alertId || null,
        ev.cloudProvider || null,
        ev.eventHash,
        ev.txHash || null,
        ev.blockNumber ?? null,
        ev.contractAddress || null,
        ev.blockchainVerified ? 1 : 0,
        ev.blockchainStatus || 'PENDING'
      );
    return this.findEventById(ev.id);
  }

  async updateEventVerification(id, { blockchainVerified, blockchainStatus }) {
    this.db
      .prepare(`UPDATE security_events SET blockchain_verified = ?, blockchain_status = ? WHERE id = ?`)
      .run(blockchainVerified ? 1 : 0, blockchainStatus, id);
    return this.findEventById(id);
  }

  async createZeroTrustDecision(dec) {
    this.db
      .prepare(
        `INSERT INTO zero_trust_decisions (
          id, event_id, user_id, username, source_ip, device_id, decision,
          risk_score, factors_json, reason, tx_hash, block_number, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        dec.id,
        dec.eventId || null,
        dec.userId || null,
        dec.username || null,
        dec.sourceIp,
        dec.deviceId || null,
        dec.decision,
        dec.riskScore,
        JSON.stringify(dec.factors || {}),
        dec.reason,
        dec.txHash || null,
        dec.blockNumber ?? null,
        dec.createdAt
      );
    return dec;
  }

  async listZeroTrustDecisions({ decision, limit = 100 } = {}) {
    const clauses = [];
    const params = [];
    if (decision && decision !== 'ALL') {
      clauses.push('decision = ?');
      params.push(decision);
    }
    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    params.push(Number(limit));
    const rows = this.db
      .prepare(`SELECT * FROM zero_trust_decisions ${where} ORDER BY created_at DESC LIMIT ?`)
      .all(...params);
    return rows.map((r) => ({
      id: r.id,
      eventId: r.event_id,
      userId: r.user_id,
      username: r.username,
      sourceIp: r.source_ip,
      deviceId: r.device_id,
      decision: r.decision,
      riskScore: r.risk_score,
      factors: parseJson(r.factors_json, {}),
      reason: r.reason,
      txHash: r.tx_hash,
      blockNumber: r.block_number,
      createdAt: r.created_at,
    }));
  }

  _mapSecurityResponse(row) {
    if (!row) return null;
    return {
      id: row.id,
      eventId: row.event_id,
      targetType: row.target_type,
      targetValue: row.target_value,
      severity: row.severity,
      action: row.action,
      details: row.details,
      status: row.status,
      expiresAt: row.expires_at,
      releasedBy: row.released_by,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  async createSecurityResponse(resp) {
    this.db
      .prepare(
        `INSERT INTO security_responses (
          id, event_id, target_type, target_value, severity, action, details,
          status, expires_at, released_by, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        resp.id,
        resp.eventId || null,
        resp.targetType,
        resp.targetValue,
        resp.severity,
        resp.action,
        resp.details,
        resp.status || 'ACTIVE',
        resp.expiresAt || null,
        resp.releasedBy || null,
        resp.createdAt,
        resp.updatedAt || resp.createdAt
      );
    return resp;
  }

  async listSecurityResponses({ status, limit = 150 } = {}) {
    const clauses = [];
    const params = [];
    if (status && status !== 'ALL') {
      clauses.push('status = ?');
      params.push(status);
    }
    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    params.push(Number(limit));
    const rows = this.db
      .prepare(`SELECT * FROM security_responses ${where} ORDER BY created_at DESC LIMIT ?`)
      .all(...params);
    return rows.map((r) => this._mapSecurityResponse(r));
  }

  async updateSecurityResponse(id, patch) {
    const row = this.db.prepare('SELECT * FROM security_responses WHERE id = ?').get(id);
    if (!row) return null;
    const cur = this._mapSecurityResponse(row);
    const next = { ...cur, ...patch, updatedAt: new Date().toISOString() };
    this.db
      .prepare(`UPDATE security_responses SET status = ?, released_by = ?, updated_at = ? WHERE id = ?`)
      .run(next.status, next.releasedBy || null, next.updatedAt, id);
    return this._mapSecurityResponse(
      this.db.prepare('SELECT * FROM security_responses WHERE id = ?').get(id)
    );
  }

  async expireOutdatedResponses(nowIso = new Date().toISOString()) {
    this.db
      .prepare(
        `UPDATE security_responses SET status = 'EXPIRED', updated_at = ? WHERE status = 'ACTIVE' AND expires_at IS NOT NULL AND expires_at <= ?`
      )
      .run(nowIso, nowIso);
    this.db
      .prepare(
        `UPDATE ip_records SET temporary_restricted_until = NULL WHERE temporary_restricted_until IS NOT NULL AND temporary_restricted_until <= ?`
      )
      .run(nowIso);

    const expiredUsers = this.db
      .prepare(
        `SELECT id FROM users
         WHERE (status = 'restricted' OR flagged = 1)
           AND restricted_until IS NOT NULL
           AND restricted_until <= ?`
      )
      .all(nowIso);

    if (expiredUsers.length > 0) {
      this.db
        .prepare(
          `UPDATE users
           SET status = 'active',
               flagged = 0,
               restricted_at = NULL,
               restricted_until = NULL,
               restriction_reason = NULL,
               restriction_risk_score = NULL,
               restriction_source_ip = NULL,
               failed_login_count = 0,
               last_failed_login_at = NULL
           WHERE (status = 'restricted' OR flagged = 1)
             AND restricted_until IS NOT NULL
             AND restricted_until <= ?`
        )
        .run(nowIso);

      const updateDeviceStmt = this.db.prepare(
        `UPDATE devices
         SET recognized = 1,
             suspicious_count = 0,
             max_risk_score = MIN(max_risk_score, 25),
             reputation = 'KNOWN'
         WHERE user_id = ? AND reputation IN ('MALICIOUS', 'SUSPICIOUS')`
      );
      for (const u of expiredUsers) {
        updateDeviceStmt.run(u.id);
      }
    }
  }

  async createFileUpload(up) {
    this.db
      .prepare(
        `INSERT INTO file_uploads (
          id, event_id, user_id, username, original_name, stored_name, mime_type,
          size_bytes, sha256_hash, source_ip, device_id, upload_status, risk_score, reason, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        up.id,
        up.eventId || null,
        up.userId || null,
        up.username || null,
        up.originalName,
        up.storedName,
        up.mimeType,
        up.sizeBytes,
        up.sha256Hash,
        up.sourceIp,
        up.deviceId || null,
        up.uploadStatus,
        up.riskScore,
        up.reason,
        up.createdAt
      );
    return up;
  }

  async listFileUploads({ status, limit = 100 } = {}) {
    const clauses = [];
    const params = [];
    if (status && status !== 'ALL') {
      clauses.push('upload_status = ?');
      params.push(status);
    }
    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    params.push(Number(limit));
    const rows = this.db
      .prepare(`SELECT * FROM file_uploads ${where} ORDER BY created_at DESC LIMIT ?`)
      .all(...params);
    return rows.map((r) => ({
      id: r.id,
      eventId: r.event_id,
      userId: r.user_id,
      username: r.username,
      originalName: r.original_name,
      storedName: r.stored_name,
      mimeType: r.mime_type,
      sizeBytes: r.size_bytes,
      sha256Hash: r.sha256_hash,
      sourceIp: r.source_ip,
      deviceId: r.device_id,
      uploadStatus: r.upload_status,
      riskScore: r.risk_score,
      reason: r.reason,
      createdAt: r.created_at,
    }));
  }

  async listCloudIntegrations() {
    const rows = this.db.prepare('SELECT * FROM cloud_integrations ORDER BY provider ASC').all();
    return rows.map((r) => ({
      provider: r.provider,
      displayName: r.display_name,
      enabled: Boolean(r.enabled),
      accountOrProjectId: r.account_or_project_id,
      endpointPath: r.endpoint_path,
      ingestedCount: r.ingested_count,
      lastIngestedAt: r.last_ingested_at,
      updatedAt: r.updated_at,
    }));
  }

  async findCloudIntegration(provider) {
    const r = this.db.prepare('SELECT * FROM cloud_integrations WHERE provider = ?').get(provider);
    if (!r) return null;
    return {
      provider: r.provider,
      displayName: r.display_name,
      enabled: Boolean(r.enabled),
      accountOrProjectId: r.account_or_project_id,
      endpointPath: r.endpoint_path,
      ingestedCount: r.ingested_count,
      lastIngestedAt: r.last_ingested_at,
      updatedAt: r.updated_at,
    };
  }

  async upsertCloudIntegration(item) {
    const existing = await this.findCloudIntegration(item.provider);
    const now = new Date().toISOString();
    if (!existing) {
      this.db
        .prepare(
          `INSERT INTO cloud_integrations (
            provider, display_name, enabled, account_or_project_id, endpoint_path,
            ingested_count, last_ingested_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          item.provider,
          item.displayName,
          item.enabled ? 1 : 0,
          item.accountOrProjectId,
          item.endpointPath,
          item.ingestedCount || 0,
          item.lastIngestedAt || null,
          now
        );
    } else {
      const next = { ...existing, ...item, updatedAt: now };
      this.db
        .prepare(
          `UPDATE cloud_integrations SET
            display_name = ?, enabled = ?, account_or_project_id = ?,
            ingested_count = ?, last_ingested_at = ?, updated_at = ?
          WHERE provider = ?`
        )
        .run(
          next.displayName,
          next.enabled ? 1 : 0,
          next.accountOrProjectId,
          next.ingestedCount,
          next.lastIngestedAt || null,
          next.updatedAt,
          item.provider
        );
    }
    return this.findCloudIntegration(item.provider);
  }

  async createAdminAuditLog(log) {
    this.db
      .prepare(
        `INSERT INTO admin_audit_logs (id, admin_id, admin_email, action, target, details, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        log.id,
        log.adminId || null,
        log.adminEmail,
        log.action,
        log.target,
        log.details,
        log.createdAt || new Date().toISOString()
      );
    return log;
  }

  async listAdminAuditLogs(limit = 100) {
    const rows = this.db
      .prepare('SELECT * FROM admin_audit_logs ORDER BY created_at DESC LIMIT ?')
      .all(Number(limit));
    return rows.map((r) => ({
      id: r.id,
      adminId: r.admin_id,
      adminEmail: r.admin_email,
      action: r.action,
      target: r.target,
      details: r.details,
      createdAt: r.created_at,
    }));
  }
}
