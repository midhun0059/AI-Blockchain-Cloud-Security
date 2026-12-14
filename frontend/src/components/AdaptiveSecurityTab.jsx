import React, { useState } from 'react';
import {
  ShieldCheck,
  Laptop,
  Search,
  Play,
  CheckCircle2,
  Lock,
  Info,
} from 'lucide-react';
import { apiRequest } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { formatISTDateTime, formatRelativeTime, isFutureTimestamp } from '../utils/dateTime';
import { SeverityBadge, StatusBadge } from './SeverityBadge';
import { ConfirmDialog, EmptyState, StatusBanner } from './ui/CommonUI';

const RISK_TIERS = [
  {
    level: 'LOW',
    range: '0 – 29.9',
    action: 'ALLOW_AND_MONITOR',
    summary: 'Monitor activity passively; normal access permitted without friction.',
    badge: 'LOW',
  },
  {
    level: 'MEDIUM',
    range: '30 – 59.9',
    action: 'WARN_AND_RATE_LIMIT',
    summary: 'Issue warning alert and apply controlled request rate limiting.',
    badge: 'MEDIUM',
  },
  {
    level: 'HIGH',
    range: '60 – 84.9',
    action: 'ALERT_AND_FLAG_ACCOUNT',
    summary: 'Generate high-priority alert, flag account, and restrict sensitive operations.',
    badge: 'HIGH',
  },
  {
    level: 'CRITICAL',
    range: '85 – 100',
    action: 'CRITICAL_ALERT_AND_RESTRICT',
    summary: 'Generate critical alert and apply temporary application-level IP/session restrictions.',
    badge: 'CRITICAL',
  },
];

export default function AdaptiveSecurityTab({
  devices = [],
  decisions = [],
  events = [],
  overview,
  onRefresh,
}) {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const [search, setSearch] = useState('');
  const [decisionFilter, setDecisionFilter] = useState('ALL');
  const [busyId, setBusyId] = useState(null);
  const [confirmTrust, setConfirmTrust] = useState(null);
  const [evalForm, setEvalForm] = useState({
    username: isAdmin ? 'cloud.ops@securex.ai' : user?.email || '',
    sourceIp: '198.51.100.77',
    forceUnknownDevice: true,
    failed_login_attempts: 4,
    login_frequency_per_min: 14,
    unusual_hour_or_geo_score: 0.72,
  });
  const [evalResult, setEvalResult] = useState(null);
  const [evaluating, setEvaluating] = useState(false);
  const [banner, setBanner] = useState({ type: '', message: '' });

  const filteredDevices = devices.filter(
    (d) =>
      !search ||
      d.deviceId.toLowerCase().includes(search.toLowerCase()) ||
      d.label.toLowerCase().includes(search.toLowerCase())
  );

  const filteredDecisions = decisions.filter(
    (z) => decisionFilter === 'ALL' || z.decision === decisionFilter
  );

  const blockedSessions = overview?.blockedSessions || [];
  const activeResponses = overview?.activeResponses || [];

  async function trustDevice(deviceId) {
    setBusyId(deviceId);
    setBanner({ type: '', message: '' });
    try {
      await apiRequest(`/devices/${deviceId}/trust`, { method: 'POST' });
      setBanner({ type: 'success', message: `Device ${deviceId} marked as TRUSTED.` });
      if (onRefresh) await onRefresh();
    } catch (err) {
      setBanner({ type: 'error', message: err.message });
    } finally {
      setBusyId(null);
      setConfirmTrust(null);
    }
  }

  async function runEvaluation(e) {
    e.preventDefault();
    setEvaluating(true);
    setBanner({ type: '', message: '' });
    try {
      const res = await apiRequest('/zerotrust/evaluate', {
        method: 'POST',
        body: JSON.stringify({
          ...evalForm,
          failed_login_attempts: Number(evalForm.failed_login_attempts),
          login_frequency_per_min: Number(evalForm.login_frequency_per_min),
          unusual_hour_or_geo_score: Number(evalForm.unusual_hour_or_geo_score),
        }),
      });
      setEvalResult(res);
      setBanner({
        type: 'success',
        message: `Adaptive Zero Trust evaluated ${res.decision.decision} (AI risk ${res.event.riskScore}).`,
      });
      if (onRefresh) await onRefresh();
    } catch (err) {
      setBanner({ type: 'error', message: err.message });
    } finally {
      setEvaluating(false);
    }
  }

  return (
    <div className="space-y-6">
      <StatusBanner
        type={banner.type}
        message={banner.message}
        onDismiss={() => setBanner({ type: '', message: '' })}
      />

      {/* Risk-Based Adaptive Policy Tiers */}
      <div className="soc-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Risk-Based Adaptive Security Policy (No MFA / No OTP)
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Continuous access decisions and automated enforcement actions by AI risk tier
            </p>
          </div>
          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-blue-50 dark:bg-blue-500/15 border border-blue-200 dark:border-blue-500/30 text-blue-700 dark:text-blue-300 text-[11px] font-medium">
            <Info className="w-3.5 h-3.5" /> Passwordless-challenge / Risk-driven controls
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3">
          {RISK_TIERS.map((tier) => (
            <div key={tier.level} className="soc-inset p-3.5 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <SeverityBadge severity={tier.badge} />
                <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                  Score {tier.range}
                </span>
              </div>
              <div className="text-[11px] font-mono font-semibold text-blue-700 dark:text-blue-400">
                {tier.action}
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                {tier.summary}
              </p>
            </div>
          ))}
        </div>
      </div>

      {/* Interactive Zero Trust Evaluator */}
      <div className="soc-card p-5 space-y-4">
        <div className="flex items-center gap-2.5">
          <ShieldCheck className="w-5 h-5 text-blue-600 dark:text-blue-400" />
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Adaptive Access Control Evaluator
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Evaluates identity, device familiarity, IP history, and Python AI risk score → ALLOW, CHALLENGE, or DENY
            </p>
          </div>
        </div>

        <form onSubmit={runEvaluation} className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3 items-end text-xs">
          <div>
            <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">User Email</label>
            <input
              type="text"
              value={isAdmin ? evalForm.username : user?.email || evalForm.username}
              readOnly={!isAdmin}
              onChange={(e) => {
                if (isAdmin) setEvalForm({ ...evalForm, username: e.target.value });
              }}
              className={`soc-input font-mono ${!isAdmin ? 'opacity-75 cursor-not-allowed' : ''}`}
            />
          </div>
          <div>
            <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">Source IP</label>
            <input
              type="text"
              value={evalForm.sourceIp}
              onChange={(e) => setEvalForm({ ...evalForm, sourceIp: e.target.value })}
              className="soc-input font-mono"
            />
          </div>
          <div>
            <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">Failed Logins</label>
            <input
              type="number"
              min="0"
              value={evalForm.failed_login_attempts}
              onChange={(e) => setEvalForm({ ...evalForm, failed_login_attempts: e.target.value })}
              className="soc-input font-mono"
            />
          </div>
          <div>
            <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">Unusual Geo/Time</label>
            <input
              type="number"
              min="0"
              max="1"
              step="0.05"
              value={evalForm.unusual_hour_or_geo_score}
              onChange={(e) => setEvalForm({ ...evalForm, unusual_hour_or_geo_score: e.target.value })}
              className="soc-input font-mono"
            />
          </div>
          <label className="flex items-center gap-2 px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#0b1120] border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={evalForm.forceUnknownDevice}
              onChange={(e) => setEvalForm({ ...evalForm, forceUnknownDevice: e.target.checked })}
            />
            Unknown Device
          </label>
          <button type="submit" disabled={evaluating} className="soc-btn-primary py-2">
            <Play className="w-3.5 h-3.5" />
            {evaluating ? 'Evaluating...' : 'Evaluate Access'}
          </button>
        </form>

        {evalResult && (
          <div className="soc-inset p-3.5 text-xs flex flex-wrap items-center justify-between gap-3">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <StatusBadge status={evalResult.decision.decision} />
                <span className="font-semibold text-slate-900 dark:text-slate-100">
                  {evalResult.decision.reason}
                </span>
              </div>
              <div className="font-mono text-slate-500 dark:text-slate-400">
                Device: {evalResult.device.deviceId} ({evalResult.device.reputation}) • AI Risk:{' '}
                {evalResult.event.riskScore} • Action: {evalResult.event.adaptiveAction}
              </div>
            </div>
            {evalResult.decision.txHash && (
              <span className="font-mono text-[11px] text-blue-700 dark:text-blue-400">
                EVM Tx: {evalResult.decision.txHash.slice(0, 16)}...
              </span>
            )}
          </div>
        )}
      </div>

      {/* Active Restrictions & Enforced Responses */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="soc-card p-5 space-y-3">
          <div className="flex items-center gap-2">
            <Lock className="w-4 h-4 text-rose-600 dark:text-rose-400" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Active Restricted Sessions &amp; IPs ({blockedSessions.length})
            </h3>
          </div>
          {blockedSessions.length === 0 ? (
            <p className="text-xs text-slate-500 dark:text-slate-400 py-6 text-center">
              No active IP blocks or restricted user sessions.
            </p>
          ) : (
            <div className="space-y-2 max-h-64 overflow-y-auto scrollbar-thin">
              {blockedSessions.map((item, idx) => (
                <div key={`${item.type}-${item.target}-${idx}`} className="soc-inset p-3 space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-semibold text-slate-900 dark:text-slate-100">
                      {item.target}
                    </span>
                    <StatusBadge status={item.mode} />
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-300">{item.reason}</p>
                  {item.until && (
                    <div className="text-[11px] font-mono text-amber-700 dark:text-amber-300">
                      Expires: {formatISTDateTime(item.until)}
                      {isFutureTimestamp(item.until) && formatRelativeTime(item.until)
                        ? ` (${formatRelativeTime(item.until)})`
                        : !isFutureTimestamp(item.until)
                        ? ' (Expired)'
                        : ''}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="soc-card p-5 space-y-3">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-blue-600 dark:text-blue-400" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Recent Event Security Responses ({activeResponses.length} active / {events.length} total events)
            </h3>
          </div>
          {events.length === 0 ? (
            <p className="text-xs text-slate-500 dark:text-slate-400 py-6 text-center">
              No security responses logged yet.
            </p>
          ) : (
            <div className="space-y-2 max-h-64 overflow-y-auto scrollbar-thin">
              {events.slice(0, 8).map((ev) => (
                <div key={ev.id} className="soc-inset p-3 space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-semibold text-slate-900 dark:text-slate-100">
                      {ev.id} • {ev.sourceIp}
                    </span>
                    <SeverityBadge severity={ev.severity} />
                  </div>
                  <div className="text-[11px] font-mono text-blue-700 dark:text-blue-400">
                    {ev.adaptiveAction} • {formatISTDateTime(ev.timestamp)}
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-300">{ev.adaptiveDetails}</p>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Zero Trust Decisions History */}
      <div className="soc-card overflow-hidden">
        <div className="p-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Access Control Decisions ({filteredDecisions.length})
          </h3>
          <div className="flex flex-wrap gap-1.5">
            {['ALL', 'ALLOW', 'CHALLENGE', 'DENY'].map((dec) => (
              <button
                key={dec}
                type="button"
                onClick={() => setDecisionFilter(dec)}
                className={`px-2.5 py-1 rounded-lg text-xs font-semibold border transition-colors ${
                  decisionFilter === dec
                    ? 'bg-blue-600 text-white border-blue-600'
                    : 'bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-400 border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800'
                }`}
              >
                {dec}
              </button>
            ))}
          </div>
        </div>
        {filteredDecisions.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500 dark:text-slate-400">
            No Zero Trust decisions match the selected filter.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr>
                  <th className="soc-th">Decision</th>
                  <th className="soc-th">User / IP / Device</th>
                  <th className="soc-th">Risk</th>
                  <th className="soc-th">Rationale</th>
                  <th className="soc-th">Local EVM Anchor</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {filteredDecisions.map((z) => (
                  <tr key={z.id} className="hover:bg-slate-50/80 dark:hover:bg-slate-800/40">
                    <td className="soc-td">
                      <StatusBadge status={z.decision} />
                    </td>
                    <td className="soc-td font-mono">
                      <div className="text-slate-900 dark:text-slate-100">{z.username || 'anonymous'}</div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">
                        {z.sourceIp} • {z.deviceId}
                      </div>
                      {z.createdAt && (
                        <div className="text-[10px] text-slate-400 dark:text-slate-500">
                          {formatISTDateTime(z.createdAt)}
                        </div>
                      )}
                    </td>
                    <td className="soc-td font-mono font-bold text-slate-900 dark:text-slate-100">
                      {z.riskScore}
                    </td>
                    <td className="soc-td text-slate-600 dark:text-slate-300 max-w-md">{z.reason}</td>
                    <td className="soc-td font-mono text-blue-700 dark:text-blue-400">
                      {z.txHash ? `${z.txHash.slice(0, 12)}... (#${z.blockNumber})` : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Device Fingerprint Registry */}
      <div className="soc-card overflow-hidden">
        <div className="p-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
            <Laptop className="w-4 h-4 text-blue-600 dark:text-blue-400" />
            <span>Device Fingerprint Registry ({filteredDevices.length})</span>
          </div>
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search device ID or OS..."
              className="soc-input pl-8 w-56 font-mono"
            />
          </div>
        </div>

        {filteredDevices.length === 0 ? (
          <EmptyState
            icon={Laptop}
            title="No matching devices"
            description="No registered device fingerprints matched your search query."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr>
                  <th className="soc-th">Device Identifier</th>
                  <th className="soc-th">Client Label</th>
                  <th className="soc-th">Events / Suspicious</th>
                  <th className="soc-th">Max Risk</th>
                  <th className="soc-th">Reputation</th>
                  <th className="soc-th">Recognized</th>
                  <th className="soc-th text-right">Controls</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {filteredDevices.map((d) => (
                  <tr key={d.deviceId} className="hover:bg-slate-50/80 dark:hover:bg-slate-800/40">
                    <td className="soc-td font-mono text-slate-900 dark:text-slate-100">{d.deviceId}</td>
                    <td className="soc-td text-slate-700 dark:text-slate-300">
                      <div>{d.label}</div>
                      {d.lastSeen && (
                        <div className="text-[10px] font-mono text-slate-400 dark:text-slate-500">
                          Last seen: {formatISTDateTime(d.lastSeen)}
                        </div>
                      )}
                    </td>
                    <td className="soc-td font-mono">
                      {d.eventCount} / <span className="text-amber-600 dark:text-amber-400">{d.suspiciousCount}</span>
                    </td>
                    <td className="soc-td font-mono font-bold text-slate-900 dark:text-slate-100">
                      {d.maxRiskScore}
                    </td>
                    <td className="soc-td">
                      <StatusBadge status={d.reputation} />
                    </td>
                    <td className="soc-td font-mono">
                      {d.recognized ? (
                        <span className="text-emerald-600 dark:text-emerald-400 font-semibold">YES</span>
                      ) : (
                        <span className="text-amber-600 dark:text-amber-400 font-semibold">UNFAMILIAR</span>
                      )}
                    </td>
                    <td className="soc-td text-right">
                      {isAdmin && d.reputation !== 'TRUSTED' && (
                        <button
                          type="button"
                          disabled={busyId === d.deviceId}
                          onClick={() => setConfirmTrust(d.deviceId)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-emerald-50 hover:bg-emerald-100 dark:bg-emerald-500/15 dark:hover:bg-emerald-500/25 border border-emerald-200 dark:border-emerald-500/30 text-emerald-700 dark:text-emerald-300 text-xs font-medium"
                        >
                          <CheckCircle2 className="w-3.5 h-3.5" /> Mark Trusted
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <ConfirmDialog
        open={Boolean(confirmTrust)}
        title="Confirm Device Trust"
        message={`Mark device ${confirmTrust} as TRUSTED? Future Zero Trust evaluations from this fingerprint will treat it as recognized.`}
        confirmLabel="Mark Trusted"
        busy={Boolean(busyId)}
        onConfirm={() => trustDevice(confirmTrust)}
        onCancel={() => setConfirmTrust(null)}
      />
    </div>
  );
}
