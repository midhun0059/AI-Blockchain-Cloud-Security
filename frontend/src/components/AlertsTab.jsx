import React, { useEffect, useState } from 'react';
import { Bell, Check, CheckCheck, Eye, Search } from 'lucide-react';
import { apiRequest } from '../api/client';
import { formatISTDateTime, formatRelativeTime } from '../utils/dateTime';
import { SeverityBadge, StatusBadge } from './SeverityBadge';
import { ConfirmDialog, EmptyState, Modal, StatusBanner } from './ui/CommonUI';

export default function AlertsTab({ alerts = [], initialSearch = '', onRefresh }) {
  const [search, setSearch] = useState(initialSearch);
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [busyId, setBusyId] = useState(null);
  const [detailAlert, setDetailAlert] = useState(null);
  const [confirmResolve, setConfirmResolve] = useState(null);
  const [banner, setBanner] = useState({ type: '', message: '' });

  useEffect(() => {
    if (initialSearch !== undefined) setSearch(initialSearch);
  }, [initialSearch]);

  const filtered = alerts.filter((a) => {
    const sevOk = severityFilter === 'ALL' || a.severity === severityFilter;
    const stOk = statusFilter === 'ALL' || a.status === statusFilter;
    const q = search.trim().toLowerCase();
    const qOk =
      !q ||
      a.id.toLowerCase().includes(q) ||
      a.eventId.toLowerCase().includes(q) ||
      (a.title || '').toLowerCase().includes(q) ||
      (a.sourceIp || '').toLowerCase().includes(q) ||
      (a.username || '').toLowerCase().includes(q);
    return sevOk && stOk && qOk;
  });

  async function updateAlert(id, action) {
    setBusyId(id);
    setBanner({ type: '', message: '' });
    try {
      await apiRequest(`/alerts/${id}/${action}`, { method: 'PATCH' });
      setBanner({
        type: 'success',
        message: `Alert ${id} ${action === 'acknowledge' ? 'acknowledged' : 'resolved'}.`,
      });
      if (onRefresh) await onRefresh();
    } catch (err) {
      setBanner({ type: 'error', message: err.message });
    } finally {
      setBusyId(null);
      setConfirmResolve(null);
    }
  }

  return (
    <div className="space-y-4">
      <div className="soc-card p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
          <Bell className="w-4 h-4 text-amber-600 dark:text-amber-400" />
          <span>Security Alert Queue ({filtered.length})</span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search alert, event, IP..."
              className="soc-input pl-8 w-48 font-mono"
            />
          </div>

          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            aria-label="Filter alerts by severity"
            className="soc-input w-auto"
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
          </select>

          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            aria-label="Filter alerts by status"
            className="soc-input w-auto"
          >
            <option value="ALL">All Statuses</option>
            <option value="OPEN">OPEN</option>
            <option value="ACKNOWLEDGED">ACKNOWLEDGED</option>
            <option value="RESOLVED">RESOLVED</option>
          </select>
        </div>
      </div>

      <StatusBanner
        type={banner.type}
        message={banner.message}
        onDismiss={() => setBanner({ type: '', message: '' })}
      />

      {filtered.length === 0 ? (
        <EmptyState
          icon={Bell}
          title="No alerts match your filters"
          description="Try clearing the search box or adjusting the severity and status filters."
        />
      ) : (
        <div className="space-y-3">
          {filtered.map((alert) => (
            <div
              key={alert.id}
              className="soc-card p-4 flex flex-wrap items-start justify-between gap-4"
            >
              <div className="space-y-1.5 min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={alert.severity} />
                  <StatusBadge status={alert.status} />
                  <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    {alert.title}
                  </span>
                </div>
                <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                  {alert.description}
                </p>
                <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                  Alert: {alert.id} • Event: {alert.eventId} • User: {alert.username} •{' '}
                  {formatISTDateTime(alert.createdAt)}
                  {formatRelativeTime(alert.createdAt) ? ` (${formatRelativeTime(alert.createdAt)})` : ''}
                  {alert.acknowledgedBy && ` • Ack by ${alert.acknowledgedBy}`}
                  {alert.resolvedBy && ` • Resolved by ${alert.resolvedBy}`}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => setDetailAlert(alert)}
                  className="soc-btn-secondary py-1.5 px-2.5"
                >
                  <Eye className="w-3.5 h-3.5" /> Details
                </button>
                {alert.status === 'OPEN' && (
                  <button
                    type="button"
                    disabled={busyId === alert.id}
                    onClick={() => updateAlert(alert.id, 'acknowledge')}
                    className="px-3 py-1.5 rounded-lg bg-amber-50 hover:bg-amber-100 dark:bg-amber-500/15 dark:hover:bg-amber-500/25 border border-amber-200 dark:border-amber-500/30 text-amber-700 dark:text-amber-300 text-xs font-semibold inline-flex items-center gap-1 transition-colors"
                  >
                    <Check className="w-3.5 h-3.5" /> Acknowledge
                  </button>
                )}
                {alert.status !== 'RESOLVED' && (
                  <button
                    type="button"
                    disabled={busyId === alert.id}
                    onClick={() => setConfirmResolve(alert)}
                    className="px-3 py-1.5 rounded-lg bg-emerald-50 hover:bg-emerald-100 dark:bg-emerald-500/15 dark:hover:bg-emerald-500/25 border border-emerald-200 dark:border-emerald-500/30 text-emerald-700 dark:text-emerald-300 text-xs font-semibold inline-flex items-center gap-1 transition-colors"
                  >
                    <CheckCheck className="w-3.5 h-3.5" /> Resolve
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      )}

      <Modal
        open={Boolean(detailAlert)}
        onClose={() => setDetailAlert(null)}
        title={detailAlert?.title || 'Alert Details'}
        subtitle={
          detailAlert
            ? `${detailAlert.id} • Event ${detailAlert.eventId} • ${formatISTDateTime(detailAlert.createdAt)}`
            : ''
        }
        maxWidth="max-w-2xl"
      >
        {detailAlert && (
          <div className="space-y-4 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={detailAlert.severity} />
              <StatusBadge status={detailAlert.status} />
            </div>
            <div className="soc-inset p-3.5 text-slate-700 dark:text-slate-300 leading-relaxed">
              {detailAlert.description}
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 font-mono">
              <div className="soc-inset p-3">
                <div className="text-[10px] text-slate-400">SOURCE IP / ACCOUNT</div>
                <div className="text-slate-900 dark:text-slate-100 mt-0.5">
                  {detailAlert.sourceIp} • {detailAlert.username}
                </div>
              </div>
              <div className="soc-inset p-3">
                <div className="text-[10px] text-slate-400">CLASSIFICATION &amp; RISK</div>
                <div className="text-slate-900 dark:text-slate-100 mt-0.5">
                  {detailAlert.threatClassification} ({detailAlert.riskScore}/100)
                </div>
              </div>
              <div className="soc-inset p-3">
                <div className="text-[10px] text-slate-400">EVM ANCHOR TX HASH</div>
                <div className="text-blue-700 dark:text-blue-400 mt-0.5 truncate">
                  {detailAlert.txHash || 'Not anchored separately'}
                </div>
              </div>
              <div className="soc-inset p-3">
                <div className="text-[10px] text-slate-400">TRIAGE AUDIT</div>
                <div className="text-slate-700 dark:text-slate-300 mt-0.5">
                  {detailAlert.resolvedBy
                    ? `Resolved by ${detailAlert.resolvedBy}`
                    : detailAlert.acknowledgedBy
                    ? `Acknowledged by ${detailAlert.acknowledgedBy}`
                    : 'Awaiting security review'}
                  {detailAlert.updatedAt && (detailAlert.resolvedBy || detailAlert.acknowledgedBy)
                    ? ` • ${formatISTDateTime(detailAlert.updatedAt)}`
                    : ''}
                </div>
              </div>
            </div>
          </div>
        )}
      </Modal>

      <ConfirmDialog
        open={Boolean(confirmResolve)}
        title="Resolve Security Alert"
        message={`Mark alert ${confirmResolve?.id} (${confirmResolve?.title}) as RESOLVED?`}
        confirmLabel="Resolve Alert"
        busy={Boolean(busyId)}
        onConfirm={() => updateAlert(confirmResolve.id, 'resolve')}
        onCancel={() => setConfirmResolve(null)}
      />
    </div>
  );
}
