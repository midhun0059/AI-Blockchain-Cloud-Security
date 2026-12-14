import React, { useState } from 'react';
import { Play, Sparkles, Link2, ShieldAlert, AlertTriangle, Brain } from 'lucide-react';
import { apiRequest } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { formatISTDateTime } from '../utils/dateTime';
import XaiBreakdown from './XaiBreakdown';
import { SeverityBadge, StatusBadge } from './SeverityBadge';
import { RiskBar } from './ui/CommonUI';

const SCENARIO_PRESETS = [
  {
    id: 'normal',
    label: 'Normal Login',
    data: {
      username: 'analyst@securex.ai',
      sourceIp: '10.24.10.25',
      eventType: 'SUCCESSFUL_LOGIN',
      scenario: 'Normal Login',
      failed_login_attempts: 0,
      login_frequency_per_min: 2,
      unique_ips_for_user: 1,
      ip_reputation_risk: 0.04,
      unusual_hour_or_geo_score: 0.05,
      endpoint_access_rate: 15,
      unique_endpoints_accessed: 4,
      suspicious_payload_score: 0.0,
      unknown_device_risk: 0.05,
      abnormal_file_upload_score: 0.0,
      request_sample: '{"action":"login","session":"standard"}',
    },
  },
  {
    id: 'bruteforce',
    label: 'Brute-Force Login Attempts',
    data: {
      username: 'cloud.ops@securex.ai',
      sourceIp: '185.220.101.74',
      eventType: 'FAILED_LOGIN',
      scenario: 'Brute-Force Login Attempts',
      failed_login_attempts: 36,
      login_frequency_per_min: 52,
      unique_ips_for_user: 2,
      ip_reputation_risk: 0.72,
      unusual_hour_or_geo_score: 0.55,
      endpoint_access_rate: 58,
      unique_endpoints_accessed: 3,
      suspicious_payload_score: 0.05,
      unknown_device_risk: 0.45,
      abnormal_file_upload_score: 0.0,
      request_sample: '',
    },
  },
  {
    id: 'freq',
    label: 'Abnormal Login Frequency',
    data: {
      username: 'cloud.ops@securex.ai',
      sourceIp: '198.51.100.88',
      eventType: 'ABNORMAL_LOGIN_FREQUENCY',
      scenario: 'Abnormal Login Frequency',
      failed_login_attempts: 5,
      login_frequency_per_min: 44,
      unique_ips_for_user: 5,
      ip_reputation_risk: 0.36,
      unusual_hour_or_geo_score: 0.45,
      endpoint_access_rate: 62,
      unique_endpoints_accessed: 7,
      suspicious_payload_score: 0.06,
      unknown_device_risk: 0.42,
      abnormal_file_upload_score: 0.0,
      request_sample: '',
    },
  },
  {
    id: 'suspicious_ip',
    label: 'Suspicious IP Activity',
    data: {
      username: 'analyst@securex.ai',
      sourceIp: '91.92.240.118',
      eventType: 'SUSPICIOUS_IP_ACTIVITY',
      scenario: 'Suspicious IP Activity',
      failed_login_attempts: 7,
      login_frequency_per_min: 18,
      unique_ips_for_user: 4,
      ip_reputation_risk: 0.88,
      unusual_hour_or_geo_score: 0.82,
      endpoint_access_rate: 50,
      unique_endpoints_accessed: 9,
      suspicious_payload_score: 0.15,
      unknown_device_risk: 0.55,
      abnormal_file_upload_score: 0.0,
      request_sample: '',
    },
  },
  {
    id: 'unusual_access',
    label: 'Unusual Access Patterns',
    data: {
      username: 'cloud.ops@securex.ai',
      sourceIp: '172.64.229.19',
      eventType: 'SUSPICIOUS_ACCESS_PATTERN',
      scenario: 'Unusual Access Patterns',
      failed_login_attempts: 2,
      login_frequency_per_min: 14,
      unique_ips_for_user: 4,
      ip_reputation_risk: 0.46,
      unusual_hour_or_geo_score: 0.85,
      endpoint_access_rate: 120,
      unique_endpoints_accessed: 32,
      suspicious_payload_score: 0.2,
      unknown_device_risk: 0.48,
      abnormal_file_upload_score: 0.0,
      request_sample: 'GET /api/admin/export?scope=all',
    },
  },
  {
    id: 'suspicious_req',
    label: 'Suspicious Request Behaviour',
    data: {
      username: 'cloud.ops@securex.ai',
      sourceIp: '45.155.205.91',
      eventType: 'UNUSUAL_API_REQUEST',
      scenario: 'Suspicious Request Behaviour',
      failed_login_attempts: 3,
      login_frequency_per_min: 16,
      unique_ips_for_user: 2,
      ip_reputation_risk: 0.58,
      unusual_hour_or_geo_score: 0.38,
      endpoint_access_rate: 105,
      unique_endpoints_accessed: 17,
      suspicious_payload_score: 0.0,
      unknown_device_risk: 0.38,
      abnormal_file_upload_score: 0.0,
      request_sample: "GET /api/users?id=1' UNION SELECT password_hash FROM users WHERE 1=1 --",
    },
  },
  {
    id: 'unknown_dev',
    label: 'Unknown Device Access',
    data: {
      username: 'analyst@securex.ai',
      sourceIp: '198.51.100.130',
      eventType: 'UNKNOWN_DEVICE_ACCESS',
      scenario: 'Unknown Device Access',
      failed_login_attempts: 3,
      login_frequency_per_min: 10,
      unique_ips_for_user: 3,
      ip_reputation_risk: 0.42,
      unusual_hour_or_geo_score: 0.65,
      endpoint_access_rate: 40,
      unique_endpoints_accessed: 8,
      suspicious_payload_score: 0.1,
      unknown_device_risk: 0.92,
      abnormal_file_upload_score: 0.0,
      request_sample: '',
    },
  },
  {
    id: 'abnormal_upload',
    label: 'Abnormal File Upload',
    data: {
      username: 'cloud.ops@securex.ai',
      sourceIp: '203.0.113.45',
      eventType: 'FILE_UPLOAD',
      scenario: 'Abnormal File-Upload Activity',
      failed_login_attempts: 2,
      login_frequency_per_min: 12,
      unique_ips_for_user: 2,
      ip_reputation_risk: 0.44,
      unusual_hour_or_geo_score: 0.35,
      endpoint_access_rate: 52,
      unique_endpoints_accessed: 7,
      suspicious_payload_score: 0.3,
      unknown_device_risk: 0.38,
      abnormal_file_upload_score: 0.90,
      request_sample: 'POST /api/uploads filename=payload.pdf.exe',
    },
  },
];

export default function ThreatAnalyzer({ onIngested, onExplainEvent }) {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const [selectedPreset, setSelectedPreset] = useState('bruteforce');
  const [form, setForm] = useState({
    ...SCENARIO_PRESETS[1].data,
    username: isAdmin ? SCENARIO_PRESETS[1].data.username : user?.email || '',
    ignoreBlockForSimulation: true,
  });
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);

  function applyPreset(p) {
    setSelectedPreset(p.id);
    setForm({
      ...p.data,
      username: isAdmin ? p.data.username : user?.email || '',
      ignoreBlockForSimulation: true,
    });
    setError('');
  }

  function setField(k, v) {
    setForm((prev) => ({ ...prev, [k]: v }));
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setSubmitting(true);
    setError('');
    try {
      const payload = {
        ...form,
        failed_login_attempts: Number(form.failed_login_attempts),
        login_frequency_per_min: Number(form.login_frequency_per_min),
        unique_ips_for_user: Number(form.unique_ips_for_user),
        ip_reputation_risk: Number(form.ip_reputation_risk),
        unusual_hour_or_geo_score: Number(form.unusual_hour_or_geo_score),
        endpoint_access_rate: Number(form.endpoint_access_rate),
        unique_endpoints_accessed: Number(form.unique_endpoints_accessed),
        suspicious_payload_score: Number(form.suspicious_payload_score),
        unknown_device_risk: Number(form.unknown_device_risk || 0.05),
        abnormal_file_upload_score: Number(form.abnormal_file_upload_score || 0.0),
      };
      const data = await apiRequest('/events/ingest', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      setResult(data);
      if (onIngested) await onIngested(data);
    } catch (err) {
      setError(err.message || 'Event ingestion failed');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="soc-card p-4">
        <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-3">
          <Sparkles className="w-4 h-4 text-blue-600 dark:text-blue-400" />
          Supported Security Scenarios
        </div>
        <div className="flex flex-wrap gap-2">
          {SCENARIO_PRESETS.map((p) => {
            const active = selectedPreset === p.id;
            return (
              <button
                key={p.id}
                type="button"
                onClick={() => applyPreset(p)}
                className={`px-3 py-1.5 rounded-lg border text-xs font-medium transition-colors ${
                  active
                    ? 'bg-blue-50 dark:bg-blue-500/15 border-blue-200 dark:border-blue-500/30 text-blue-700 dark:text-blue-300'
                    : 'bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300'
                }`}
              >
                {p.label}
              </button>
            );
          })}
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        <form
          onSubmit={handleSubmit}
          className="xl:col-span-5 soc-card p-5 space-y-4 h-fit"
        >
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Event Feature Ingestion
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Submit telemetry features to the Python Logistic Regression classifier
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Target Username / Email
              </label>
              <input
                type="text"
                value={isAdmin ? form.username : user?.email || form.username}
                readOnly={!isAdmin}
                onChange={(e) => {
                  if (isAdmin) setField('username', e.target.value);
                }}
                className={`soc-input font-mono ${!isAdmin ? 'opacity-75 cursor-not-allowed' : ''}`}
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Source IP Address
              </label>
              <input
                type="text"
                value={form.sourceIp}
                onChange={(e) => setField('sourceIp', e.target.value)}
                className="soc-input font-mono"
              />
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Failed Logins
              </label>
              <input
                type="number"
                min="0"
                value={form.failed_login_attempts}
                onChange={(e) => setField('failed_login_attempts', e.target.value)}
                className="soc-input font-mono"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Login Freq (/min)
              </label>
              <input
                type="number"
                min="0"
                step="0.5"
                value={form.login_frequency_per_min}
                onChange={(e) => setField('login_frequency_per_min', e.target.value)}
                className="soc-input font-mono"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Distinct User IPs
              </label>
              <input
                type="number"
                min="1"
                value={form.unique_ips_for_user}
                onChange={(e) => setField('unique_ips_for_user', e.target.value)}
                className="soc-input font-mono"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                IP Risk (0–1)
              </label>
              <input
                type="number"
                min="0"
                max="1"
                step="0.01"
                value={form.ip_reputation_risk}
                onChange={(e) => setField('ip_reputation_risk', e.target.value)}
                className="soc-input font-mono"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Unusual Time/Geo (0–1)
              </label>
              <input
                type="number"
                min="0"
                max="1"
                step="0.01"
                value={form.unusual_hour_or_geo_score}
                onChange={(e) => setField('unusual_hour_or_geo_score', e.target.value)}
                className="soc-input font-mono"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Endpoint Rate (/min)
              </label>
              <input
                type="number"
                min="0"
                value={form.endpoint_access_rate}
                onChange={(e) => setField('endpoint_access_rate', e.target.value)}
                className="soc-input font-mono"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Unique Endpoints
              </label>
              <input
                type="number"
                min="0"
                value={form.unique_endpoints_accessed}
                onChange={(e) => setField('unique_endpoints_accessed', e.target.value)}
                className="soc-input font-mono"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Payload Risk (0–1)
              </label>
              <input
                type="number"
                min="0"
                max="1"
                step="0.01"
                value={form.suspicious_payload_score}
                onChange={(e) => setField('suspicious_payload_score', e.target.value)}
                className="soc-input font-mono"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Device Risk (0–1)
              </label>
              <input
                type="number"
                min="0"
                max="1"
                step="0.01"
                value={form.unknown_device_risk}
                onChange={(e) => setField('unknown_device_risk', e.target.value)}
                className="soc-input font-mono"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                File Upload Risk (0–1)
              </label>
              <input
                type="number"
                min="0"
                max="1"
                step="0.01"
                value={form.abnormal_file_upload_score}
                onChange={(e) => setField('abnormal_file_upload_score', e.target.value)}
                className="soc-input font-mono"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              Request Sample (evaluated by Python pattern &amp; entropy inspector)
            </label>
            <textarea
              rows={2}
              value={form.request_sample}
              onChange={(e) => setField('request_sample', e.target.value)}
              placeholder="Optional HTTP request or query string..."
              className="soc-input font-mono"
            />
          </div>

          {error && (
            <div className="p-3 rounded-lg bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 text-xs text-rose-700 dark:text-rose-300 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="w-full soc-btn-primary py-2.5 text-sm"
          >
            <Play className="w-4 h-4" />
            {submitting ? 'Analyzing & Anchoring On-Chain...' : 'Run AI Detection & Record On-Chain'}
          </button>
        </form>

        <div className="xl:col-span-7">
          {!result ? (
            <div className="p-12 rounded-xl bg-white dark:bg-[#111827] border border-dashed border-slate-300 dark:border-slate-700 text-center">
              <div className="w-12 h-12 rounded-xl bg-blue-50 dark:bg-blue-500/15 border border-blue-100 dark:border-blue-500/30 flex items-center justify-center mx-auto mb-3">
                <ShieldAlert className="w-6 h-6 text-blue-600 dark:text-blue-400" />
              </div>
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                End-to-End Detection &amp; Local EVM Audit Pipeline
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto mt-1.5 leading-relaxed">
                Ingesting an event runs the Python ML classifier, generates model-grounded feature explanations,
                applies adaptive policy controls, creates alerts, and commits the SHA-256 event hash to SecureXAuditLog.
              </p>
            </div>
          ) : (
            <div className="soc-card p-5 space-y-5">
              <div className="flex flex-wrap items-start justify-between gap-3 pb-4 border-b border-slate-200 dark:border-slate-800">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="text-lg font-bold text-slate-900 dark:text-slate-100">
                      {result.event.threatClassification}
                    </h3>
                    <SeverityBadge severity={result.event.severity} />
                    <StatusBadge status={result.event.blockchainStatus} />
                  </div>
                  <p className="text-xs text-slate-500 dark:text-slate-400 font-mono mt-1">
                    {result.event.id} • {result.event.sourceIp} • {result.event.username}
                    {result.event.timestamp ? ` • ${formatISTDateTime(result.event.timestamp)}` : ''}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  {onExplainEvent && (
                    <button
                      type="button"
                      onClick={() => onExplainEvent(result.event)}
                      className="soc-btn-secondary"
                    >
                      <Brain className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400" />
                      Open XAI View
                    </button>
                  )}
                </div>
              </div>

              {/* Risk Score & Tier Visual Indicator */}
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div className="soc-inset p-3.5">
                  <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                    AI Risk Score (0–100)
                  </div>
                  <div className="mt-2">
                    <RiskBar score={result.event.riskScore} />
                  </div>
                </div>
                <div className="soc-inset p-3.5">
                  <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                    Zero Trust Decision
                  </div>
                  <div className="mt-1.5">
                    <StatusBadge status={result.event.zeroTrustDecision || 'ALLOW'} />
                  </div>
                </div>
                <div className="soc-inset p-3.5">
                  <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                    Adaptive Action
                  </div>
                  <div className="mt-1 text-xs font-mono font-semibold text-blue-700 dark:text-blue-400">
                    {result.event.adaptiveAction}
                  </div>
                </div>
              </div>

              <div className="soc-inset p-3.5 text-xs text-slate-700 dark:text-slate-300">
                <strong className="text-slate-900 dark:text-slate-100">Model &amp; Policy Assessment:</strong>{' '}
                {result.event.adaptiveDetails}
                {result.alert && (
                  <span className="block mt-1 font-mono text-amber-700 dark:text-amber-300">
                    Alert Generated: {result.alert.id} ({result.alert.status})
                  </span>
                )}
              </div>

              <XaiBreakdown event={result.event} />

              <div className="p-3.5 rounded-xl bg-blue-50/70 dark:bg-blue-500/10 border border-blue-200/80 dark:border-blue-500/30 space-y-1 text-xs font-mono">
                <div className="flex items-center gap-2 text-blue-700 dark:text-blue-300 font-semibold font-sans">
                  <Link2 className="w-4 h-4" />
                  <span>SecureXAuditLog Local EVM Transaction (Block #{result.event.blockNumber})</span>
                </div>
                <div className="text-slate-600 dark:text-slate-300 truncate">Tx Hash: {result.event.txHash}</div>
                <div className="text-slate-600 dark:text-slate-300 truncate">SHA-256 Event Hash: {result.event.eventHash}</div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
