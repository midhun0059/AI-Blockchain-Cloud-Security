/**
 * Optional MongoDB Atlas Adapter (no local MongoDB server required).
 * Activated only when DB_DRIVER=mongodb and MONGODB_URI is provided.
 * Requires installing `mongodb` driver in backend/ (`npm install mongodb`).
 */
export class MongoAtlasAdapter {
  constructor(uri, dbName) {
    this.uri = uri;
    this.dbName = dbName;
    this.client = null;
    this.db = null;
  }

  async init() {
    let MongoClient;
    try {
      ({ MongoClient } = await import('mongodb'));
    } catch {
      throw new Error(
        'DB_DRIVER=mongodb selected, but optional `mongodb` package is not installed. Run `npm --prefix backend install mongodb` or use DB_DRIVER=sqlite.'
      );
    }
    this.client = new MongoClient(this.uri, { serverSelectionTimeoutMS: 5000 });
    await this.client.connect();
    this.db = this.client.db(this.dbName);

    await this.db.collection('users').createIndex({ email: 1 }, { unique: true });
    await this.db.collection('ip_records').createIndex({ ip: 1 }, { unique: true });
    await this.db.collection('devices').createIndex({ deviceId: 1 }, { unique: true });
    await this.db.collection('security_events').createIndex({ timestamp: -1 });
    await this.db.collection('alerts').createIndex({ createdAt: -1 });
    await this.db.collection('users').updateMany({ role: 'analyst' }, { $set: { role: 'user' } });
  }

  async close() {
    if (this.client) {
      await this.client.close();
      this.client = null;
    }
  }

  getMeta() {
    return {
      driver: 'mongodb',
      engine: 'MongoDB Atlas Cloud Driver',
      location: this.dbName,
      persistent: true,
      atlasConfigured: Boolean(this.uri),
    };
  }

  _clean(doc) {
    if (!doc) return null;
    const { _id, ...rest } = doc;
    return rest;
  }

  async listUsers() {
    const docs = await this.db.collection('users').find({}).sort({ createdAt: 1 }).toArray();
    return docs.map((d) => this._clean(d));
  }

  async findUserByEmail(email) {
    return this._clean(await this.db.collection('users').findOne({ email: email.toLowerCase() }));
  }

  async findUserById(id) {
    return this._clean(await this.db.collection('users').findOne({ id }));
  }

  async createUser(user) {
    const doc = {
      restrictedAt: null,
      restrictedUntil: null,
      restrictionReason: null,
      restrictionRiskScore: null,
      restrictionSourceIp: null,
      failedLoginCount: 0,
      lastFailedLoginAt: null,
      ...user,
      role: user.role || 'user',
      email: user.email.toLowerCase(),
    };
    await this.db.collection('users').insertOne({ ...doc });
    return doc;
  }

  async updateUser(id, patch) {
    const res = await this.db
      .collection('users')
      .findOneAndUpdate({ id }, { $set: patch }, { returnDocument: 'after' });
    return this._clean(res);
  }

  async updateUserPassword(id, passwordHash) {
    return this.updateUser(id, { passwordHash });
  }

  async listIps({ search, reputation, blocked } = {}) {
    const filter = {};
    if (search) filter.ip = { $regex: search, $options: 'i' };
    if (reputation && reputation !== 'ALL') filter.reputation = reputation;
    if (blocked === 'true' || blocked === true) filter.blocked = true;
    else if (blocked === 'false' || blocked === false) filter.blocked = false;
    const docs = await this.db
      .collection('ip_records')
      .find(filter)
      .sort({ maxRiskScore: -1, lastSeen: -1 })
      .toArray();
    return docs.map((d) => this._clean(d));
  }

  async findIp(ip) {
    return this._clean(await this.db.collection('ip_records').findOne({ ip }));
  }

  async upsertIp(record) {
    await this.db.collection('ip_records').updateOne({ ip: record.ip }, { $set: record }, { upsert: true });
    return this.findIp(record.ip);
  }

  async listDevices({ userId, reputation, search } = {}) {
    const filter = {};
    if (userId) filter.userId = userId;
    if (reputation && reputation !== 'ALL') filter.reputation = reputation;
    if (search) filter.$or = [{ deviceId: { $regex: search, $options: 'i' } }, { label: { $regex: search, $options: 'i' } }];
    const docs = await this.db.collection('devices').find(filter).sort({ lastSeen: -1 }).toArray();
    return docs.map((d) => this._clean(d));
  }

  async findDevice(deviceId) {
    return this._clean(await this.db.collection('devices').findOne({ deviceId }));
  }

  async upsertDevice(dev) {
    await this.db.collection('devices').updateOne({ deviceId: dev.deviceId }, { $set: dev }, { upsert: true });
    return this.findDevice(dev.deviceId);
  }

  async getPolicyConfig() {
    return this._clean(await this.db.collection('policy_thresholds').findOne({ id: 'default' }));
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
    await this.db.collection('policy_thresholds').updateOne({ id: 'default' }, { $set: next }, { upsert: true });
    return next;
  }

  async listAlerts({ severity, status, limit = 150 } = {}) {
    const filter = {};
    if (severity && severity !== 'ALL') filter.severity = severity;
    if (status && status !== 'ALL') filter.status = status;
    const docs = await this.db.collection('alerts').find(filter).sort({ createdAt: -1 }).limit(Number(limit)).toArray();
    return docs.map((d) => this._clean(d));
  }

  async findAlertById(id) {
    return this._clean(await this.db.collection('alerts').findOne({ id }));
  }

  async createAlert(alert) {
    await this.db.collection('alerts').insertOne({ ...alert });
    return alert;
  }

  async updateAlert(id, patch) {
    const res = await this.db
      .collection('alerts')
      .findOneAndUpdate({ id }, { $set: { ...patch, updatedAt: new Date().toISOString() } }, { returnDocument: 'after' });
    return this._clean(res);
  }

  async listEvents({ severity, classification, eventType, ip, deviceId, verified, search, limit = 150 } = {}) {
    const filter = {};
    if (severity && severity !== 'ALL') filter.severity = severity;
    if (classification && classification !== 'ALL') filter.threatClassification = classification;
    if (eventType && eventType !== 'ALL') filter.eventType = eventType;
    if (ip) filter.sourceIp = ip;
    if (deviceId) filter.deviceId = deviceId;
    if (verified === 'true' || verified === true) filter.blockchainVerified = true;
    else if (verified === 'false' || verified === false) filter.blockchainVerified = false;
    if (search) {
      filter.$or = [
        { id: { $regex: search, $options: 'i' } },
        { sourceIp: { $regex: search, $options: 'i' } },
        { username: { $regex: search, $options: 'i' } },
        { threatClassification: { $regex: search, $options: 'i' } },
      ];
    }
    const docs = await this.db.collection('security_events').find(filter).sort({ timestamp: -1 }).limit(Number(limit)).toArray();
    return docs.map((d) => this._clean(d));
  }

  async findEventById(id) {
    return this._clean(await this.db.collection('security_events').findOne({ id }));
  }

  async createEvent(ev) {
    await this.db.collection('security_events').insertOne({ ...ev });
    return ev;
  }

  async updateEventVerification(id, { blockchainVerified, blockchainStatus }) {
    const res = await this.db
      .collection('security_events')
      .findOneAndUpdate({ id }, { $set: { blockchainVerified, blockchainStatus } }, { returnDocument: 'after' });
    return this._clean(res);
  }

  async createZeroTrustDecision(dec) {
    await this.db.collection('zero_trust_decisions').insertOne({ ...dec });
    return dec;
  }

  async listZeroTrustDecisions({ decision, limit = 100 } = {}) {
    const filter = decision && decision !== 'ALL' ? { decision } : {};
    const docs = await this.db.collection('zero_trust_decisions').find(filter).sort({ createdAt: -1 }).limit(Number(limit)).toArray();
    return docs.map((d) => this._clean(d));
  }

  async createSecurityResponse(resp) {
    await this.db.collection('security_responses').insertOne({ ...resp });
    return resp;
  }

  async listSecurityResponses({ status, limit = 150 } = {}) {
    const filter = status && status !== 'ALL' ? { status } : {};
    const docs = await this.db.collection('security_responses').find(filter).sort({ createdAt: -1 }).limit(Number(limit)).toArray();
    return docs.map((d) => this._clean(d));
  }

  async updateSecurityResponse(id, patch) {
    const res = await this.db
      .collection('security_responses')
      .findOneAndUpdate({ id }, { $set: { ...patch, updatedAt: new Date().toISOString() } }, { returnDocument: 'after' });
    return this._clean(res);
  }

  async expireOutdatedResponses(nowIso = new Date().toISOString()) {
    await this.db.collection('security_responses').updateMany(
      { status: 'ACTIVE', expiresAt: { $ne: null, $lte: nowIso } },
      { $set: { status: 'EXPIRED', updatedAt: nowIso } }
    );
    await this.db.collection('ip_records').updateMany(
      { temporaryRestrictedUntil: { $ne: null, $lte: nowIso } },
      { $set: { temporaryRestrictedUntil: null } }
    );
    const expiredUsers = await this.db
      .collection('users')
      .find({
        $or: [{ status: 'restricted' }, { flagged: true }],
        restrictedUntil: { $ne: null, $lte: nowIso },
      })
      .project({ id: 1 })
      .toArray();

    if (expiredUsers.length > 0) {
      await this.db.collection('users').updateMany(
        {
          $or: [{ status: 'restricted' }, { flagged: true }],
          restrictedUntil: { $ne: null, $lte: nowIso },
        },
        {
          $set: {
            status: 'active',
            flagged: false,
            restrictedAt: null,
            restrictedUntil: null,
            restrictionReason: null,
            restrictionRiskScore: null,
            restrictionSourceIp: null,
            failedLoginCount: 0,
            lastFailedLoginAt: null,
          },
        }
      );
      await this.db.collection('devices').updateMany(
        {
          userId: { $in: expiredUsers.map((u) => u.id) },
          reputation: { $in: ['MALICIOUS', 'SUSPICIOUS'] },
        },
        {
          $set: {
            recognized: true,
            suspiciousCount: 0,
            reputation: 'KNOWN',
          },
        }
      );
    }
  }

  async createFileUpload(up) {
    await this.db.collection('file_uploads').insertOne({ ...up });
    return up;
  }

  async listFileUploads({ status, limit = 100 } = {}) {
    const filter = status && status !== 'ALL' ? { uploadStatus: status } : {};
    const docs = await this.db.collection('file_uploads').find(filter).sort({ createdAt: -1 }).limit(Number(limit)).toArray();
    return docs.map((d) => this._clean(d));
  }

  async listCloudIntegrations() {
    const docs = await this.db.collection('cloud_integrations').find({}).sort({ provider: 1 }).toArray();
    return docs.map((d) => this._clean(d));
  }

  async findCloudIntegration(provider) {
    return this._clean(await this.db.collection('cloud_integrations').findOne({ provider }));
  }

  async upsertCloudIntegration(item) {
    await this.db.collection('cloud_integrations').updateOne(
      { provider: item.provider },
      { $set: { ...item, updatedAt: new Date().toISOString() } },
      { upsert: true }
    );
    return this.findCloudIntegration(item.provider);
  }

  async createAdminAuditLog(log) {
    await this.db.collection('admin_audit_logs').insertOne({ ...log });
    return log;
  }

  async listAdminAuditLogs(limit = 100) {
    const docs = await this.db.collection('admin_audit_logs').find({}).sort({ createdAt: -1 }).limit(Number(limit)).toArray();
    return docs.map((d) => this._clean(d));
  }
}
