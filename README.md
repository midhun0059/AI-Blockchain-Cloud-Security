# AI & Blockchain-Enabled Adaptive Security Framework for Secure Cloud Applications

---

## 1. Project Overview

**AI & Blockchain-Enabled Adaptive Security Framework for Secure Cloud Applications** is an integrated Security Operations Center (SOC) web platform combining:
- Continuous security event monitoring (logins, failed logins, unknown device access, password changes, file uploads, unusual API requests, suspicious access patterns, abnormal login frequency, suspicious IP activity).
- Privacy-conscious device fingerprinting and reputation scoring.
- Risk-based Zero Trust access control (`ALLOW`, `CHALLENGE`, `DENY` — without MFA or OTP).
- Lightweight Python statistical/ML threat detection with genuine model-grounded explanations.
- Four-tier adaptive security response enforcement with automatic restriction expiry and administrator release controls.
- Secure file-upload inspection (extension/MIME validation, magic-byte inspection, SHA-256 hashing, non-executable quarantine storage).
- Real-time dashboard streaming via Server-Sent Events (SSE).
- Modular cloud log ingestion adapters (AWS CloudTrail, Microsoft Azure Activity Logs, Google Cloud Audit Logs).
- Immutable EVM smart-contract audit anchoring (`SecureXAuditLog.sol`) via `ethers.js`.

---

## 2. System Architecture

```text
React + Vite + Tailwind + Recharts UI (SSE Live Updates)
   │  REST + JWT + EventSource (/api/stream)
   ▼
Node.js + Express Backend (Helmet, Rate Limiter, RBAC)
   ├── Device Fingerprinting Service (SHA-256 non-PII signals)
   ├── Zero Trust Policy Engine (ALLOW / CHALLENGE / DENY)
   ├── File Upload Security Inspector (SHA-256 + magic-byte checks)
   ├── Cloud Log Adapters (AWS CloudTrail / Azure / GCP)
   ├── Python AI Engine (10-feature Logistic Regression + Prototype Classifier)
   ├── SQLite Persistence (Node 24 built-in node:sqlite) / Optional MongoDB Atlas
   └── EVM Audit Service (ethers.js + solc 0.8.39 + EthereumJS local EVM)
```

---

## 3. Technology Stack

- **Frontend**: React 18, Vite 7, Tailwind CSS 3, Recharts, Lucide React
- **Backend**: Node.js 24, Express.js, JWT (`jsonwebtoken`), `bcryptjs`, Helmet, Server-Sent Events (SSE)
- **Database**: Node 24 built-in `node:sqlite` (Termux ARM64 compatible; no local MongoDB server required; optional MongoDB Atlas adapter via `DB_DRIVER=mongodb`)
- **AI / Explainable AI**: Python 3.14 standard library (`model_trainer.py`, `detector.py`)
- **Blockchain**: Solidity (`SecureXAuditLog.sol`), `solc` WASM (`0.8.39`), `ethers.js` v6, `@ethereumjs/vm` local EVM (plus preserved Hardhat config for standard desktop Linux/macOS/Windows)

---

## 4. Module Descriptions

- **`ai-engine/model_trainer.py` & `ai-engine/detector.py`**: Trains a 10-feature Standardized Logistic Regression anomaly classifier + nearest-centroid threat categorizer, evaluates on a held-out split, persists metrics, and generates explanations directly from model weights (`w_i`), standardized Z-scores (`z_i`), and log-odds contributions (`w_i * z_i`).
- **`backend/src/services/deviceService.js`**: Generates SHA-256 device identifiers from non-PII client signals, tracks recognized device history, detects unfamiliar devices, and computes device reputation (`TRUSTED`, `KNOWN`, `UNFAMILIAR`, `SUSPICIOUS`, `MALICIOUS`).
- **`backend/src/services/zeroTrustService.js`**: Evaluates identity, authentication state, device reputation, IP reputation, and AI risk score to enforce `ALLOW`, `CHALLENGE`, or `DENY` decisions and anchors non-allow decisions on-chain.
- **`backend/src/services/adaptiveEngine.js`**: Orchestrates `Security Event → Device Evaluation → AI Detection → Zero Trust Decision → Adaptive Response → Security Alert → EVM Recording → SSE Broadcast`.
- **`backend/src/services/fileSecurityService.js`**: Validates upload size, extension, MIME type, path-traversal safety, and executable magic bytes; stores uploads safely with UUID filenames without ever executing them.
- **`backend/src/services/cloudAdapters.js`**: Normalizes AWS CloudTrail, Azure Activity Logs, and GCP Audit Logs into standardized security events.
- **`blockchain/contracts/SecureXAuditLog.sol`**: Stores canonical SHA-256 hashes of security events, critical alerts, and Zero Trust decisions on-chain, rejects duplicate IDs, and provides `verifyEventHash` tamper detection.

---

## 5. Installation & Environment Configuration

### Prerequisites
- Node.js `>= 22` (verified on `v24.23.0`)
- Python `>= 3.10` (verified on `3.14.10`)

### Install Dependencies
```bash
npm --prefix backend install
npm --prefix frontend install
npm --prefix blockchain install
```

### Environment Configuration (`.env`)
Copy `.env.example` to `.env`:
```env
PORT=5000
NODE_ENV=development
JWT_SECRET=change-this-to-a-strong-random-secret
JWT_EXPIRES_IN=12h
PYTHON_BIN=python3
DB_DRIVER=sqlite
SQLITE_PATH=./backend/data/securex.db
EVM_RPC_URL=
MAX_UPLOAD_BYTES=2097152
RATE_LIMIT_WINDOW_MS=60000
RATE_LIMIT_MAX_REQUESTS=180
```
*MongoDB Atlas (optional)*: Set `DB_DRIVER=mongodb`, `MONGODB_URI`, and `MONGODB_DB_NAME`, and install `mongodb` in `backend/`.

### Build & Run
```bash
npm run compile:contract
npm run build
npm start
```
Default seeded accounts:
- **Administrator**: `admin@securex.ai` / `SecureX@2026`
- **Analyst**: `analyst@securex.ai` / `Analyst@2026`

---

## 6. Database Structure (`sqliteAdapter.js`)

- `users`: User accounts, bcrypt hashes, `role` (`admin` / `analyst`), `status` (`active` / `restricted`), `flagged`.
- `ip_records`: IP event counters, suspicious counters, max/last risk score, `reputation`, `blocked`, `temporary_restricted_until`.
- `devices`: `device_id`, `user_id` FK, `label`, `fingerprint_hash`, `recognized`, `reputation`, activity counters.
- `security_events`: Complete event trail (`id`, `user_id`, `event_type`, `timestamp`, `source_ip`, `device_id`, `request_info_json`, `threat_classification`, `risk_score`, `explanation_json`, `zero_trust_decision`, `adaptive_action`, `alert_id`, `event_hash`, `tx_hash`, `block_number`, `blockchain_verified`).
- `zero_trust_decisions`: Audit log of `ALLOW`, `CHALLENGE`, and `DENY` decisions and on-chain references.
- `security_responses`: Adaptive security actions, automatic `expires_at`, and manual release history.
- `alerts`: Auto-generated `MEDIUM`, `HIGH`, and `CRITICAL` alerts with acknowledge/resolve audit fields and EVM references.
- `file_uploads`: Upload metadata, SHA-256 digests, status (`ALLOWED`, `QUARANTINED`, `BLOCKED`), and linked event IDs.
- `cloud_integrations`: Configuration and ingestion counters for `aws_cloudtrail`, `azure_activity`, and `gcp_audit`.
- `policy_thresholds`: Configurable risk thresholds, rate limits, and temporary restriction durations.
- `admin_audit_logs`: Administrator activity history.

---

## 7. Security Workflows

### AI Detection & Explainability Methodology
1. Extracts 10 features (`failed_login_attempts`, `login_frequency_per_min`, `unique_ips_for_user`, `ip_reputation_risk`, `unusual_hour_or_geo_score`, `endpoint_access_rate`, `unique_endpoints_accessed`, `suspicious_payload_score`, `unknown_device_risk`, `abnormal_file_upload_score`).
2. Standardizes each feature using training-set mean/std (`z_i = (x_i - mu_i) / sigma_i`).
3. Computes logistic regression risk probability (`sigmoid(bias + sum(w_i * z_i)) * 100`) and classifies the attack category via nearest standardized prototype centroid.
4. Outputs exact log-odds contributions (`w_i * z_i`), Z-scores, and observed vs. baseline values.

### Zero Trust Workflow
Every protected access/event evaluates identity, authentication status, device reputation, IP reputation, and AI risk score:
- **`ALLOW`**: Low risk, clean IP, known/trusted device.
- **`CHALLENGE`**: Elevated risk (`30–84`), unfamiliar device, or flagged account — restricts sensitive operations pending administrator security review (no MFA/OTP).
- **`DENY`**: Critical risk (`85–100`), blocked/restricted IP, restricted user session, or malicious device.

### Adaptive Security Workflow
| Risk Score | Severity | Adaptive Response |
|---|---|---|
| `0 – 29` | `LOW` | Allow access and monitor activity (`ALLOW_AND_MONITOR`) |
| `30 – 59` | `MEDIUM` | Generate warning, apply controlled rate limiting, increase monitoring (`WARN_AND_RATE_LIMIT`) |
| `60 – 84` | `HIGH` | Generate high-priority alert, restrict sensitive operations, flag account (`ALERT_AND_FLAG_ACCOUNT`) |
| `85 – 100` | `CRITICAL` | Temporarily restrict session/IP (with auto-expiry & manual admin release) and generate critical alert (`CRITICAL_ALERT_AND_RESTRICT`) |

---

## 8. API Documentation

All endpoints except `/api/health`, `/api/auth/login`, and `/api/auth/register` require `Authorization: Bearer <jwt>` (or `?token=<jwt>` for SSE).

- `GET /api/health` — Health, storage adapter, and EVM contract status.
- `POST /api/auth/register`, `POST /api/auth/login`, `POST /api/auth/change-password`, `GET /api/auth/me`
- `GET /api/stream` — Real-time Server-Sent Events (SSE) telemetry feed.
- `GET /api/dashboard/overview` — Aggregated SOC KPIs, charts, active alerts, and blocked/restricted sessions.
- `GET /api/events`, `GET /api/events/:id`, `POST /api/events/ingest`
- `GET /api/devices`, `GET /api/devices/:deviceId`, `POST /api/devices/:deviceId/trust` *(Admin)*
- `GET /api/zerotrust/decisions`, `POST /api/zerotrust/evaluate`
- `GET /api/ips`, `GET /api/ips/:ip`, `POST /api/ips/:ip/block` *(Admin)*, `POST /api/ips/:ip/unblock` *(Admin)*
- `GET /api/uploads`, `POST /api/uploads`
- `GET /api/alerts`, `PATCH /api/alerts/:id/acknowledge`, `PATCH /api/alerts/:id/resolve`
- `GET /api/cloud/integrations`, `GET /api/cloud/samples`, `PATCH /api/cloud/integrations/:provider` *(Admin)*, `POST /api/cloud/ingest/:provider`
- `GET /api/blockchain/status`, `GET /api/blockchain/records`, `POST /api/blockchain/verify/:eventId`
- `GET /api/admin/users`, `PATCH /api/admin/users/:id`, `GET /api/admin/restricted-accounts`, `POST /api/admin/users/:id/restore`, `GET /api/admin/policies`, `PATCH /api/admin/policies`, `GET /api/admin/responses`, `POST /api/admin/responses/:id/release`, `GET /api/admin/audit-logs`, `GET /api/admin/metrics`, `POST /api/admin/retrain` *(All Admin)*

---

## 8b. Secure Administrator & Account Recovery Procedure

### Option 1: Peer Administrator Recovery via Admin Panel (Authenticated)
If another administrator can sign in, open **Admin Panel → Restricted Accounts**, review the restriction reason, AI risk score, timestamps, and IP status, and click **Restore Access** (with confirmation). This invokes `POST /api/admin/users/:id/restore`, clearing only the account-level restriction while preserving events, blockchain records, and independent IP-level restrictions.

### Option 2: Trusted Local Server/Filesystem Recovery CLI (When No Admin Can Log In)
If all administrator accounts are locked by an account-level adaptive restriction:
```bash
npm run recover:admin -- --email admin@securex.ai
```
(Or non-interactively via stdin: `printf '%s\n' '<ADMIN_PASSWORD>' | node backend/scripts/recoverAdmin.js --email admin@securex.ai --password-stdin`.)

Security properties:
- Local process execution only (requires host/filesystem access; no unauthenticated HTTP endpoint).
- Verifies `role === 'admin'` (rejects analysts/ordinary users) and validates the administrator's real `bcrypt` password hash (no hardcoded bypass).
- Clears only account-level restrictions, preserves all security events, alerts, and blockchain records, preserves independent IP blocks, and records `ADMIN_LOCAL_RECOVERY` in `admin_audit_logs`.

---

## 9. Testing Instructions

```bash
# Run Solidity compile, Python AI tests, local EVM contract tests, and Backend API integration tests
npm test

# Build React production bundle
npm run build
```

---

## 10. Known Limitations

1. **Hardhat CLI on Android Termux ARM64**: Hardhat v2 native N-API dependencies (`@nomicfoundation/edr` and `@nomicfoundation/solidity-analyzer`) do not ship `android-arm64` binaries. On Termux ARM64, the application executes genuine Solidity bytecode compiled by `solc` WASM (`0.8.39`) on a pure-JS `@ethereumjs/vm` local EVM via `ethers.js` v6 (`blockchain/localEvm.mjs`). Standard Hardhat configuration files remain preserved in `blockchain/` for Linux/macOS/Windows environments, or when connecting via `EVM_RPC_URL`.
2. **External Cloud Providers**: AWS CloudTrail, Azure Activity Logs, and GCP Audit Logs adapters are tested with standardized sample payloads (`GET /api/cloud/samples`) and are **not** connected to live external cloud provider accounts.
3. **Optional MongoDB Atlas**: The optional MongoDB Atlas adapter (`backend/src/db/mongoAdapter.js`) is provided for cloud deployment via `DB_DRIVER=mongodb`, and has not been tested against a live Atlas cluster in this environment.
