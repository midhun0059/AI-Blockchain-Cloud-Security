import React, { useEffect, useState } from 'react';
import {
  Users,
  Sliders,
  Cpu,
  RefreshCw,
  ShieldCheck,
  Save,
  Lock,
  ClipboardList,
  Eye,
  UserCheck,
  ShieldAlert,
} from 'lucide-react';
import { apiRequest } from '../api/client';
import { formatISTDateTime, formatRelativeTime, getTimestampMs, isFutureTimestamp } from '../utils/dateTime';
import { SeverityBadge, StatusBadge } from './SeverityBadge';
import { ConfirmDialog, Modal, RiskBar, StatusBanner } from './ui/CommonUI';

const OFFICIAL_TITLE =
  'AI & Blockchain-Enabled Adaptive Security Framework for Secure Cloud Applications';

export default function AdminTab({ events = [], onRefreshAll }) {
  const [users, setUsers] = useState([]);
  const [restrictedAccounts, setRestrictedAccounts] = useState([]);
  const [policy, setPolicy] = useState(null);
  const [metricsData, setMetricsData] = useState(null);
  const [responses, setResponses] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);
  const [loading, setLoading] = useState(true);
  const [savingPolicy, setSavingPolicy] = useState(false);
  const [retraining, setRetraining] = useState(false);
  const [confirmAction, setConfirmAction] = useState(null);
  const [detailUser, setDetailUser] = useState(null);
  const [investigatedRestricted, setInvestigatedRestricted] = useState(null);
  const [banner, setBanner] = useState({ type: '', message: '' });

  async function loadAdminData() {
    setLoading(true);
    try {
      const [uRes, raRes, pRes, mRes, rRes, aRes] = await Promise.all([
        apiRequest('/admin/users'),
        apiRequest('/admin/restricted-accounts'),
        apiRequest('/admin/policies'),
        apiRequest('/admin/metrics'),
        apiRequest('/admin/responses'),
        apiRequest('/admin/audit-logs'),
      ]);
      setUsers(uRes.users);
      setRestrictedAccounts(raRes.restrictedAccounts || []);
      setPolicy(pRes.policyConfig);
      setMetricsData(mRes);
      setResponses(rRes.responses);
      setAuditLogs(aRes.logs);
    } catch (err) {
      setBanner({ type: 'error', message: err.message || 'Failed to load administrator data' });
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadAdminData();
  }, []);

  async function updateUser(id, patch) {
    setBanner({ type: '', message: '' });
    try {
      await apiRequest(`/admin/users/${id}`, {
        method: 'PATCH',
        body: JSON.stringify(patch),
      });
      await loadAdminData();
      if (onRefreshAll) await onRefreshAll();
      setBanner({ type: 'success', message: 'User permissions and security status updated.' });
    } catch (err) {
      setBanner({ type: 'error', message: err.message });
    } finally {
      setConfirmAction(null);
    }
  }

  async function restoreAccount(id) {
    setBanner({ type: '', message: '' });
    try {
      const res = await apiRequest(`/admin/users/${id}/restore`, {
        method: 'POST',
      });
      await loadAdminData();
      if (onRefreshAll) await onRefreshAll();
      setBanner({
        type: 'success',
        message: res.message || 'Account access restored.',
      });
    } catch (err) {
      setBanner({ type: 'error', message: err.message });
    } finally {
      setConfirmAction(null);
    }
  }

  async function releaseResponse(id) {
    setBanner({ type: '', message: '' });
    try {
      await apiRequest(`/admin/responses/${id}/release`, { method: 'POST' });
      await loadAdminData();
      if (onRefreshAll) await onRefreshAll();
      setBanner({ type: 'success', message: 'Adaptive restriction manually released.' });
    } catch (err) {
      setBanner({ type: 'error', message: err.message });
    } finally {
      setConfirmAction(null);
    }
  }

  async function savePolicy(e) {
    e.preventDefault();
    setSavingPolicy(true);
    setBanner({ type: '', message: '' });
    try {
      const res = await apiRequest('/admin/policies', {
        method: 'PATCH',
        body: JSON.stringify(policy),
      });
      setPolicy(res.policyConfig);
      await loadAdminData();
      setBanner({ type: 'success', message: 'Adaptive policy thresholds updated.' });
    } catch (err) {
      setBanner({ type: 'error', message: err.message });
    } finally {
      setSavingPolicy(false);
    }
  }

  async function retrainModel() {
    setRetraining(true);
    setBanner({ type: '', message: '' });
    try {
      await apiRequest('/admin/retrain', { method: 'POST' });
      await loadAdminData();
      setBanner({
        type: 'success',
        message: 'Python anomaly-detection model retrained and evaluation metrics refreshed.',
      });
    } catch (err) {
      setBanner({ type: 'error', message: err.message });
    } finally {
      setRetraining(false);
      setConfirmAction(null);
    }
  }

  if (loading) {
    return (
      <div className="soc-card p-8 text-center text-xs text-slate-500 dark:text-slate-400">
        Loading administrator controls...
      </div>
    );
  }

  const metrics = metricsData?.model?.metrics;
  const sys = metricsData?.systemStatus;

  return (
    <div className="space-y-6">
      <div className="soc-card p-4 flex flex-wrap items-center justify-between gap-2">
        <div>
          <div className="text-[11px] font-semibold uppercase tracking-wider text-blue-600 dark:text-blue-400">
            Administration Console
          </div>
          <h2 className="text-sm sm:text-base font-semibold text-slate-900 dark:text-slate-100">
            {OFFICIAL_TITLE}
          </h2>
        </div>
        <span className="px-2.5 py-1 rounded-full bg-blue-50 dark:bg-blue-500/15 border border-blue-200 dark:border-blue-500/30 text-xs font-mono text-blue-700 dark:text-blue-300">
          Role-Protected Controls
        </span>
      </div>

      <StatusBanner
        type={banner.type}
        message={banner.message}
        onDismiss={() => setBanner({ type: '', message: '' })}
      />

      {/* Model Metrics & System Status */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="soc-card p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Cpu className="w-5 h-5 text-blue-600 dark:text-blue-400" />
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  AI Model Evaluation Metrics
                </h3>
                <p className="text-[11px] text-slate-500 dark:text-slate-400">
                  {metricsData?.model?.model_name}
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={() =>
                setConfirmAction({
                  title: 'Retrain Anomaly Detection Model',
                  message:
                    'Trigger Python model retraining and refresh evaluation metrics? Existing telemetry data will be preserved.',
                  confirmLabel: 'Retrain Model',
                  onConfirm: retrainModel,
                })
              }
              disabled={retraining}
              className="soc-btn-secondary"
            >
              <RefreshCw className={`w-3.5 h-3.5 text-blue-600 dark:text-blue-400 ${retraining ? 'animate-spin' : ''}`} />
              Retrain
            </button>
          </div>

          {metrics && (
            <div className="grid grid-cols-3 gap-2.5 text-xs font-mono">
              <div className="soc-inset p-3">
                <div className="text-slate-500 dark:text-slate-400 text-[11px]">Accuracy</div>
                <div className="text-lg font-bold text-slate-900 dark:text-slate-100">
                  {(metrics.accuracy * 100).toFixed(1)}%
                </div>
              </div>
              <div className="soc-inset p-3">
                <div className="text-slate-500 dark:text-slate-400 text-[11px]">Precision</div>
                <div className="text-lg font-bold text-blue-600 dark:text-blue-400">
                  {(metrics.precision * 100).toFixed(1)}%
                </div>
              </div>
              <div className="soc-inset p-3">
                <div className="text-slate-500 dark:text-slate-400 text-[11px]">Recall</div>
                <div className="text-lg font-bold text-emerald-600 dark:text-emerald-400">
                  {(metrics.recall * 100).toFixed(1)}%
                </div>
              </div>
              <div className="soc-inset p-3">
                <div className="text-slate-500 dark:text-slate-400 text-[11px]">F1 Score</div>
                <div className="text-lg font-bold text-blue-700 dark:text-blue-300">
                  {(metrics.f1_score * 100).toFixed(1)}%
                </div>
              </div>
              <div className="soc-inset p-3">
                <div className="text-slate-500 dark:text-slate-400 text-[11px]">ROC-AUC</div>
                <div className="text-lg font-bold text-slate-900 dark:text-slate-100">{metrics.roc_auc}</div>
              </div>
              <div className="soc-inset p-3">
                <div className="text-slate-500 dark:text-slate-400 text-[11px]">Test Split</div>
                <div className="text-lg font-bold text-slate-700 dark:text-slate-300">{metrics.test_samples} ev</div>
              </div>
            </div>
          )}
        </div>

        <div className="soc-card p-5 space-y-3">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-5 h-5 text-emerald-600 dark:text-emerald-400" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              System &amp; Local EVM Status
            </h3>
          </div>
          {sys && (
            <div className="space-y-2 text-xs font-mono">
              <div className="soc-inset p-2.5 flex justify-between gap-2">
                <span className="text-slate-500 dark:text-slate-400">API / Python AI Engine</span>
                <span className="text-emerald-700 dark:text-emerald-400 font-semibold">
                  {sys.api} / {sys.pythonAiEngine}
                </span>
              </div>
              <div className="soc-inset p-2.5 flex justify-between gap-2">
                <span className="text-slate-500 dark:text-slate-400">Database Adapter</span>
                <span className="text-blue-700 dark:text-blue-400 truncate">
                  {sys.storage?.driver} ({sys.storage?.location})
                </span>
              </div>
              <div className="soc-inset p-2.5 flex justify-between gap-2">
                <span className="text-slate-500 dark:text-slate-400">Tracked IPs / Devices</span>
                <span className="text-slate-900 dark:text-slate-100">
                  {sys.counts?.trackedIps} IPs / {sys.counts?.trackedDevices} Devices
                </span>
              </div>
              <div className="soc-inset p-2.5">
                <div className="flex justify-between gap-2">
                  <span className="text-slate-500 dark:text-slate-400">
                    Contract ({sys.blockchain?.contractName})
                  </span>
                  <span className="text-blue-700 dark:text-blue-400">
                    Local EVM #{sys.blockchain?.chainId}
                  </span>
                </div>
                <div className="text-[11px] text-slate-600 dark:text-slate-300 mt-1 truncate">
                  Address: {sys.blockchain?.contractAddress}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Security Policy Thresholds */}
      {policy && (
        <form onSubmit={savePolicy} className="soc-card p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <Sliders className="w-5 h-5 text-amber-600 dark:text-amber-400" />
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Adaptive Policy Thresholds
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  LOW (0–{policy.lowMax}), MEDIUM (–{policy.mediumMax}), HIGH (–{policy.highMax}), CRITICAL (&gt;{policy.highMax})
                </p>
              </div>
            </div>
            <button type="submit" disabled={savingPolicy} className="soc-btn-primary">
              <Save className="w-3.5 h-3.5" />
              {savingPolicy ? 'Saving...' : 'Save Thresholds'}
            </button>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-3 text-xs">
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">LOW Max</label>
              <input
                type="number"
                step="0.1"
                value={policy.lowMax}
                onChange={(e) => setPolicy({ ...policy, lowMax: e.target.value })}
                className="soc-input font-mono"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">MEDIUM Max</label>
              <input
                type="number"
                step="0.1"
                value={policy.mediumMax}
                onChange={(e) => setPolicy({ ...policy, mediumMax: e.target.value })}
                className="soc-input font-mono"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">HIGH Max</label>
              <input
                type="number"
                step="0.1"
                value={policy.highMax}
                onChange={(e) => setPolicy({ ...policy, highMax: e.target.value })}
                className="soc-input font-mono"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">Rate Limit (RPM)</label>
              <input
                type="number"
                value={policy.rateLimitRpm}
                onChange={(e) => setPolicy({ ...policy, rateLimitRpm: e.target.value })}
                className="soc-input font-mono"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">IP Block (min)</label>
              <input
                type="number"
                min="1"
                value={policy.tempBlockMinutes}
                onChange={(e) => setPolicy({ ...policy, tempBlockMinutes: e.target.value })}
                className="soc-input font-mono"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">Account Lock (min)</label>
              <input
                type="number"
                min="1"
                value={policy.tempAccountBlockMinutes ?? policy.tempBlockMinutes}
                onChange={(e) => setPolicy({ ...policy, tempAccountBlockMinutes: e.target.value })}
                className="soc-input font-mono"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">Max Failed Logins</label>
              <input
                type="number"
                min="2"
                value={policy.maxFailedLoginAttempts ?? 5}
                onChange={(e) => setPolicy({ ...policy, maxFailedLoginAttempts: e.target.value })}
                className="soc-input font-mono"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">Fail Window (min)</label>
              <input
                type="number"
                min="1"
                value={policy.failedLoginWindowMinutes ?? 15}
                onChange={(e) => setPolicy({ ...policy, failedLoginWindowMinutes: e.target.value })}
                className="soc-input font-mono"
              />
            </div>
          </div>
        </form>
      )}

      {/* Restricted Accounts Management */}
      <div className="soc-card overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldAlert className="w-5 h-5 text-rose-600 dark:text-rose-400" />
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Restricted Accounts ({restrictedAccounts.length})
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Review account-level adaptive restrictions and restore authorized access without clearing independent IP blocks or audit logs
              </p>
            </div>
          </div>
          <span className="px-2.5 py-1 rounded-full bg-rose-50 dark:bg-rose-500/15 border border-rose-200 dark:border-rose-500/30 text-rose-700 dark:text-rose-300 text-[11px] font-mono">
            Account-Scoped Restoration
          </span>
        </div>

        {restrictedAccounts.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500 dark:text-slate-400">
            No user accounts are currently restricted or flagged by adaptive security policies.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr>
                  <th className="soc-th">User Email</th>
                  <th className="soc-th">Role</th>
                  <th className="soc-th">Restriction Reason</th>
                  <th className="soc-th">AI Risk Score</th>
                  <th className="soc-th">Restricted At</th>
                  <th className="soc-th">Expires At</th>
                  <th className="soc-th">Account Status</th>
                  <th className="soc-th">IP Restriction Status</th>
                  <th className="soc-th text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {restrictedAccounts.map((ra) => (
                  <tr key={ra.id} className="hover:bg-slate-50/80 dark:hover:bg-slate-800/40">
                    <td className="soc-td">
                      <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                        {ra.email}
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">{ra.name}</div>
                    </td>
                    <td className="soc-td font-mono uppercase text-blue-700 dark:text-blue-400 font-semibold">
                      {ra.role}
                    </td>
                    <td className="soc-td text-slate-700 dark:text-slate-300 max-w-xs">
                      {ra.restrictionReason}
                    </td>
                    <td className="soc-td">
                      {ra.riskScore !== null && ra.riskScore !== undefined ? (
                        <RiskBar score={ra.riskScore} />
                      ) : (
                        <span className="font-mono text-slate-400">—</span>
                      )}
                    </td>
                    <td className="soc-td font-mono text-[11px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      <div>{formatISTDateTime(ra.restrictedAt)}</div>
                      {formatRelativeTime(ra.restrictedAt) && (
                        <div className="text-[10px] font-sans text-slate-400 dark:text-slate-500">
                          {formatRelativeTime(ra.restrictedAt)}
                        </div>
                      )}
                    </td>
                    <td className="soc-td font-mono text-[11px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      <div>{ra.restrictedUntil ? formatISTDateTime(ra.restrictedUntil) : 'Manual Review'}</div>
                      {ra.restrictedUntil && (
                        <div className="text-[10px] font-sans text-slate-400 dark:text-slate-500">
                          {isFutureTimestamp(ra.restrictedUntil)
                            ? formatRelativeTime(ra.restrictedUntil)
                            : 'Expired'}
                        </div>
                      )}
                    </td>
                    <td className="soc-td">
                      <StatusBadge status={ra.accountRestrictionStatus} />
                    </td>
                    <td className="soc-td">
                      <div className="flex flex-col gap-1 items-start">
                        <StatusBadge status={ra.ipRestrictionStatus} />
                        {ra.sourceIp && (
                          <span className="font-mono text-[10px] text-slate-500 dark:text-slate-400">
                            {ra.sourceIp}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="soc-td text-right whitespace-nowrap space-x-1.5">
                      <button
                        type="button"
                        onClick={() => setInvestigatedRestricted(ra)}
                        className="soc-btn-secondary py-1 px-2.5"
                      >
                        <Eye className="w-3.5 h-3.5" /> Investigate
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          setConfirmAction({
                            title: 'Restore Account Access',
                            message: `Restore access for ${ra.email} (${ra.role.toUpperCase()})? This clears only the account-level restriction, preserves all security events and blockchain records, logs the action, and does NOT remove any independent IP-level restriction${ra.sourceIp ? ` (${ra.sourceIp})` : ''}.`,
                            confirmLabel: 'Restore Access',
                            onConfirm: () => restoreAccount(ra.id),
                          })
                        }
                        className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-emerald-50 hover:bg-emerald-100 dark:bg-emerald-500/15 dark:hover:bg-emerald-500/25 border border-emerald-200 dark:border-emerald-500/30 text-emerald-700 dark:text-emerald-300 text-xs font-medium"
                      >
                        <UserCheck className="w-3.5 h-3.5" /> Restore Access
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Active Restrictions & Adaptive Security Response History */}
      <div className="soc-card overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex items-center gap-2">
          <Lock className="w-5 h-5 text-rose-600 dark:text-rose-400" />
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Adaptive Security Responses &amp; Restrictions ({responses.length})
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Temporary restrictions expire automatically or can be manually released
            </p>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr>
                <th className="soc-th">Target</th>
                <th className="soc-th">Severity</th>
                <th className="soc-th">Action</th>
                <th className="soc-th">Status</th>
                <th className="soc-th">Expires</th>
                <th className="soc-th text-right">Control</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {responses.slice(0, 15).map((r) => (
                <tr key={r.id} className="hover:bg-slate-50/80 dark:hover:bg-slate-800/40">
                  <td className="soc-td font-mono font-semibold text-slate-900 dark:text-slate-100">
                    <div>{r.targetValue}</div>
                    {r.createdAt && (
                      <div className="text-[10px] font-normal text-slate-400 dark:text-slate-500">
                        {formatISTDateTime(r.createdAt)}
                      </div>
                    )}
                  </td>
                  <td className="soc-td">
                    <SeverityBadge severity={r.severity} />
                  </td>
                  <td className="soc-td font-mono text-blue-700 dark:text-blue-400">{r.action}</td>
                  <td className="soc-td">
                    <StatusBadge status={r.status} />
                  </td>
                  <td className="soc-td font-mono text-slate-500 dark:text-slate-400 whitespace-nowrap">
                    <div>{formatISTDateTime(r.expiresAt)}</div>
                    {r.expiresAt && r.status === 'ACTIVE' && (
                      <div className="text-[10px] font-sans text-slate-400 dark:text-slate-500">
                        {isFutureTimestamp(r.expiresAt) ? formatRelativeTime(r.expiresAt) : 'Expired'}
                      </div>
                    )}
                  </td>
                  <td className="soc-td text-right">
                    {r.status === 'ACTIVE' && (
                      <button
                        type="button"
                        onClick={() =>
                          setConfirmAction({
                            title: 'Release Adaptive Restriction',
                            message: `Manually release active restriction for ${r.targetValue}?`,
                            confirmLabel: 'Release Restriction',
                            onConfirm: () => releaseResponse(r.id),
                          })
                        }
                        className="px-2.5 py-1 rounded-lg bg-emerald-50 hover:bg-emerald-100 dark:bg-emerald-500/15 border border-emerald-200 dark:border-emerald-500/30 text-emerald-700 dark:text-emerald-300 text-xs font-medium"
                      >
                        Release Restriction
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* User & Role Management */}
      <div className="soc-card overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex items-center gap-2">
          <Users className="w-5 h-5 text-blue-600 dark:text-blue-400" />
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              User, Role &amp; Account Recovery Controls ({users.length})
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Manage roles, inspect user details, and release accounts flagged or restricted by adaptive responses
            </p>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr>
                <th className="soc-th">User</th>
                <th className="soc-th">Role</th>
                <th className="soc-th">Status</th>
                <th className="soc-th">Security Flags</th>
                <th className="soc-th text-right">Admin Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {users.map((u) => (
                <tr key={u.id} className="hover:bg-slate-50/80 dark:hover:bg-slate-800/40">
                  <td className="soc-td">
                    <div className="font-semibold text-slate-900 dark:text-slate-100">{u.name}</div>
                    <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400">{u.email}</div>
                  </td>
                  <td className="soc-td font-mono uppercase text-blue-700 dark:text-blue-400 font-semibold">
                    {u.role}
                  </td>
                  <td className="soc-td">
                    <StatusBadge status={u.status} />
                  </td>
                  <td className="soc-td font-mono text-[11px]">
                    {u.flagged ? <span className="text-amber-600 dark:text-amber-400 mr-2 font-semibold">FLAGGED</span> : null}
                    {u.status === 'restricted' ? (
                      <span className="text-rose-600 dark:text-rose-400 font-semibold">RESTRICTED</span>
                    ) : null}
                    {!u.flagged && u.status !== 'restricted' ? (
                      <span className="text-slate-400">NONE</span>
                    ) : null}
                  </td>
                  <td className="soc-td text-right space-x-1.5 whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => setDetailUser(u)}
                      className="soc-btn-secondary py-1 px-2.5"
                    >
                      <Eye className="w-3.5 h-3.5" /> Details
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        setConfirmAction({
                          title: 'Change User Role',
                          message: `Change ${u.email}'s role from ${u.role.toUpperCase()} to ${
                            u.role === 'admin' ? 'USER' : 'ADMIN'
                          }?`,
                          confirmLabel: `Set ${u.role === 'admin' ? 'User' : 'Admin'}`,
                          onConfirm: () => updateUser(u.id, { role: u.role === 'admin' ? 'user' : 'admin' }),
                        })
                      }
                      className="soc-btn-secondary py-1 px-2.5"
                    >
                      Set {u.role === 'admin' ? 'User' : 'Admin'}
                    </button>
                    {(u.status === 'restricted' || u.flagged) && (
                      <button
                        type="button"
                        onClick={() =>
                          setConfirmAction({
                            title: 'Restore Account Access',
                            message: `Restore ${u.email} to active status and clear account-level security flags? Independent IP restrictions, security events, and blockchain records will be preserved.`,
                            confirmLabel: 'Restore Access',
                            onConfirm: () => restoreAccount(u.id),
                          })
                        }
                        className="px-2.5 py-1 rounded-lg bg-emerald-50 hover:bg-emerald-100 dark:bg-emerald-500/15 border border-emerald-200 dark:border-emerald-500/30 text-emerald-700 dark:text-emerald-300 text-xs font-medium"
                      >
                        Restore Access
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Administrative Activity History */}
      <div className="soc-card p-5 space-y-3">
        <div className="flex items-center gap-2">
          <ClipboardList className="w-5 h-5 text-blue-600 dark:text-blue-400" />
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Administrative Activity History ({auditLogs.length})
          </h3>
        </div>
        <div className="space-y-2 max-h-60 overflow-y-auto scrollbar-thin text-xs">
          {auditLogs.length === 0 ? (
            <p className="text-slate-500 dark:text-slate-400">No administrative actions recorded yet.</p>
          ) : (
            auditLogs.map((l) => (
              <div key={l.id} className="soc-inset p-3 flex flex-wrap justify-between gap-2">
                <div>
                  <span className="font-mono font-semibold text-blue-700 dark:text-blue-400 mr-2">
                    {l.action}
                  </span>
                  <span className="text-slate-900 dark:text-slate-100 font-mono">{l.target}</span>
                  <div className="text-slate-600 dark:text-slate-400 mt-0.5">{l.details}</div>
                </div>
                <div className="text-right font-mono text-[11px] text-slate-500 dark:text-slate-400">
                  <div>{l.adminEmail}</div>
                  <div>{formatISTDateTime(l.createdAt)}</div>
                  {formatRelativeTime(l.createdAt) && (
                    <div className="text-[10px] font-sans text-slate-400 dark:text-slate-500">
                      {formatRelativeTime(l.createdAt)}
                    </div>
                  )}
                </div>
              </div>
            ))
          )}
        </div>
      </div>

      {/* User Details Modal */}
      <Modal
        open={Boolean(detailUser)}
        onClose={() => setDetailUser(null)}
        title={detailUser ? detailUser.name : 'User Details'}
        subtitle={detailUser ? `${detailUser.email} • ID: ${detailUser.id}` : ''}
        maxWidth="max-w-lg"
      >
        {detailUser && (
          <div className="grid grid-cols-2 gap-3 text-xs">
            <div className="soc-inset p-3">
              <div className="text-[10px] text-slate-400">ROLE</div>
              <div className="font-mono font-semibold uppercase text-blue-700 dark:text-blue-400 mt-1">
                {detailUser.role}
              </div>
            </div>
            <div className="soc-inset p-3">
              <div className="text-[10px] text-slate-400">ACCOUNT STATUS</div>
              <div className="mt-1">
                <StatusBadge status={detailUser.status} />
              </div>
            </div>
            <div className="soc-inset p-3">
              <div className="text-[10px] text-slate-400">SECURITY FLAG</div>
              <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 mt-1">
                {detailUser.flagged ? 'FLAGGED' : 'NONE'}
              </div>
            </div>
            <div className="soc-inset p-3">
              <div className="text-[10px] text-slate-400">CREATED</div>
              <div className="font-mono text-slate-700 dark:text-slate-300 mt-1">
                {formatISTDateTime(detailUser.createdAt)}
              </div>
            </div>
            <div className="soc-inset p-3">
              <div className="text-[10px] text-slate-400">FAILED LOGINS</div>
              <div className="font-mono text-slate-700 dark:text-slate-300 mt-1">
                {detailUser.failedLoginCount ?? 0}
              </div>
            </div>
            <div className="soc-inset p-3">
              <div className="text-[10px] text-slate-400">RESTRICTION EXPIRY</div>
              <div className="font-mono text-slate-700 dark:text-slate-300 mt-1">
                {formatISTDateTime(detailUser.restrictedUntil)}
              </div>
            </div>
            {detailUser.restrictedAt && (
              <div className="soc-inset p-3">
                <div className="text-[10px] text-slate-400">RESTRICTED AT</div>
                <div className="font-mono text-slate-700 dark:text-slate-300 mt-1">
                  {formatISTDateTime(detailUser.restrictedAt)}
                </div>
              </div>
            )}
            {detailUser.restrictionReason && (
              <div className="soc-inset p-3 col-span-2">
                <div className="text-[10px] text-slate-400">RESTRICTION REASON</div>
                <div className="text-slate-700 dark:text-slate-300 mt-1">
                  {detailUser.restrictionReason}
                </div>
              </div>
            )}
          </div>
        )}
      </Modal>

      <ConfirmDialog
        open={Boolean(confirmAction)}
        title={confirmAction?.title || 'Confirm Action'}
        message={confirmAction?.message || ''}
        confirmLabel={confirmAction?.confirmLabel || 'Confirm'}
        busy={retraining}
        onConfirm={() => confirmAction?.onConfirm?.()}
        onCancel={() => setConfirmAction(null)}
      />

      {/* Restricted Account Investigation Modal */}
      <Modal
        open={Boolean(investigatedRestricted)}
        onClose={() => setInvestigatedRestricted(null)}
        title={investigatedRestricted ? `Restriction Investigation: ${investigatedRestricted.email}` : ''}
        subtitle={
          investigatedRestricted
            ? `Restricted: ${formatISTDateTime(investigatedRestricted.restrictedAt)} • Expires: ${
                investigatedRestricted.restrictedUntil
                  ? formatISTDateTime(investigatedRestricted.restrictedUntil)
                  : 'Manual Review'
              }`
            : ''
        }
        maxWidth="max-w-3xl"
      >
        {investigatedRestricted && (() => {
          const emailLower = String(investigatedRestricted.email || '').toLowerCase();
          const acctEvents = events
            .filter(
              (ev) =>
                ev.userId === investigatedRestricted.id ||
                String(ev.username || '').toLowerCase() === emailLower
            )
            .sort((a, b) => getTimestampMs(b.timestamp) - getTimestampMs(a.timestamp));
          return (
            <div className="space-y-4 text-xs">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div className="soc-inset p-3">
                  <div className="text-[10px] text-slate-400">RESTRICTION REASON</div>
                  <div className="text-slate-800 dark:text-slate-200 mt-1">
                    {investigatedRestricted.restrictionReason}
                  </div>
                </div>
                <div className="soc-inset p-3">
                  <div className="text-[10px] text-slate-400">ACCOUNT &amp; RISK</div>
                  <div className="mt-1 space-y-1.5">
                    <StatusBadge status={investigatedRestricted.accountRestrictionStatus} />
                    {investigatedRestricted.riskScore != null && (
                      <RiskBar score={investigatedRestricted.riskScore} />
                    )}
                  </div>
                </div>
                <div className="soc-inset p-3">
                  <div className="text-[10px] text-slate-400">INDEPENDENT IP STATUS</div>
                  <div className="mt-1 space-y-1">
                    <StatusBadge status={investigatedRestricted.ipRestrictionStatus} />
                    {investigatedRestricted.sourceIp && (
                      <div className="font-mono text-[11px] text-slate-600 dark:text-slate-300">
                        {investigatedRestricted.sourceIp}
                      </div>
                    )}
                  </div>
                </div>
              </div>

              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-2">
                  Suspicious Login Attempts &amp; Security Events ({acctEvents.length})
                </h4>
                {acctEvents.length === 0 ? (
                  <div className="soc-inset p-6 text-center text-slate-500 dark:text-slate-400">
                    No recorded security events matched this user account.
                  </div>
                ) : (
                  <div className="space-y-2 max-h-72 overflow-y-auto scrollbar-thin">
                    {acctEvents.map((ev) => (
                      <div
                        key={ev.id}
                        className="soc-inset p-3 flex flex-wrap items-center justify-between gap-2"
                      >
                        <div>
                          <div className="flex items-center gap-2">
                            <span className="font-semibold text-slate-900 dark:text-slate-100">
                              {ev.threatClassification}
                            </span>
                            <SeverityBadge severity={ev.severity} />
                            <StatusBadge status={ev.zeroTrustDecision || 'ALLOW'} />
                          </div>
                          <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                            {ev.id} • {ev.eventType} • IP: {ev.sourceIp} • {formatISTDateTime(ev.timestamp)}
                          </div>
                        </div>
                        <div className="text-right font-mono">
                          <div className="font-bold text-slate-900 dark:text-slate-100">
                            Risk {ev.riskScore}
                          </div>
                          <div className="text-[11px] text-blue-700 dark:text-blue-400">
                            {ev.adaptiveAction}
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          );
        })()}
      </Modal>
    </div>
  );
}
