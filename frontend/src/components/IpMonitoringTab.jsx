import React, { useEffect, useMemo, useState } from 'react';
import { Globe, Search, Ban, CheckCircle2, Eye, ArrowUpDown } from 'lucide-react';
import { apiRequest } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { formatISTDateTime, formatRelativeTime, isFutureTimestamp } from '../utils/dateTime';
import { SeverityBadge, StatusBadge } from './SeverityBadge';
import { ConfirmDialog, EmptyState, Modal, RiskBar, StatusBanner } from './ui/CommonUI';

export default function IpMonitoringTab({ ips = [], initialSearch = '', onRefresh }) {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const [search, setSearch] = useState(initialSearch);
  const [reputationFilter, setReputationFilter] = useState('ALL');
  const [sortBy, setSortBy] = useState('risk_desc');
  const [busyIp, setBusyIp] = useState(null);
  const [confirmItem, setConfirmItem] = useState(null);
  const [investigated, setInvestigated] = useState(null);
  const [banner, setBanner] = useState({ type: '', message: '' });

  useEffect(() => {
    if (initialSearch !== undefined) setSearch(initialSearch);
  }, [initialSearch]);

  const filtered = useMemo(() => {
    return ips
      .filter((item) => {
        const matchSearch = !search || item.ip.toLowerCase().includes(search.toLowerCase());
        const matchRep = reputationFilter === 'ALL' || item.reputation === reputationFilter;
        return matchSearch && matchRep;
      })
      .sort((a, b) => {
        if (sortBy === 'events_desc') return Number(b.eventCount) - Number(a.eventCount);
        if (sortBy === 'suspicious_desc') return Number(b.suspiciousCount) - Number(a.suspiciousCount);
        if (sortBy === 'ip_asc') return a.ip.localeCompare(b.ip);
        return Number(b.maxRiskScore) - Number(a.maxRiskScore);
      });
  }, [ips, search, reputationFilter, sortBy]);

  async function inspectIp(ip) {
    setBanner({ type: '', message: '' });
    try {
      const data = await apiRequest(`/ips/${encodeURIComponent(ip)}`);
      setInvestigated(data);
    } catch (err) {
      setBanner({ type: 'error', message: err.message });
    }
  }

  async function toggleBlock(item) {
    setBusyIp(item.ip);
    setBanner({ type: '', message: '' });
    try {
      const action = item.blocked ? 'unblock' : 'block';
      await apiRequest(`/ips/${encodeURIComponent(item.ip)}/${action}`, {
        method: 'POST',
        body: JSON.stringify({ reason: 'Administrator IP restriction control' }),
      });
      setBanner({
        type: 'success',
        message: `IP ${item.ip} ${item.blocked ? 'unblocked' : 'blocked'} successfully.`,
      });
      if (onRefresh) await onRefresh();
      if (investigated?.ipRecord?.ip === item.ip) {
        await inspectIp(item.ip);
      }
    } catch (err) {
      setBanner({ type: 'error', message: err.message });
    } finally {
      setBusyIp(null);
      setConfirmItem(null);
    }
  }

  return (
    <div className="space-y-4">
      <div className="soc-card p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
          <Globe className="w-4 h-4 text-blue-600 dark:text-blue-400" />
          <span>Monitored IP Addresses ({filtered.length})</span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search IP address..."
              className="soc-input pl-8 w-44 font-mono"
            />
          </div>

          <button
            type="button"
            onClick={() =>
              setSortBy((prev) =>
                prev === 'risk_desc'
                  ? 'events_desc'
                  : prev === 'events_desc'
                  ? 'suspicious_desc'
                  : prev === 'suspicious_desc'
                  ? 'ip_asc'
                  : 'risk_desc'
              )
            }
            className="soc-btn-secondary"
          >
            <ArrowUpDown className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400" />
            {sortBy === 'risk_desc'
              ? 'Highest Risk'
              : sortBy === 'events_desc'
              ? 'Most Events'
              : sortBy === 'suspicious_desc'
              ? 'Most Suspicious'
              : 'IP A–Z'}
          </button>

          <div className="flex flex-wrap gap-1">
            {['ALL', 'MALICIOUS', 'SUSPICIOUS', 'NEUTRAL', 'TRUSTED'].map((rep) => (
              <button
                key={rep}
                type="button"
                onClick={() => setReputationFilter(rep)}
                className={`px-2.5 py-1.5 rounded-lg text-xs font-semibold border transition-colors ${
                  reputationFilter === rep
                    ? 'bg-blue-600 text-white border-blue-600'
                    : 'bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-400 border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800'
                }`}
              >
                {rep}
              </button>
            ))}
          </div>
        </div>
      </div>

      <StatusBanner
        type={banner.type}
        message={banner.message}
        onDismiss={() => setBanner({ type: '', message: '' })}
      />

      {filtered.length === 0 ? (
        <EmptyState
          icon={Globe}
          title="No IP records match your filters"
          description="Adjust your search query or status filter to inspect monitored IP addresses."
        />
      ) : (
        <div className="soc-card overflow-hidden">
          <div className="hidden md:block overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr>
                  <th className="soc-th">Source IP</th>
                  <th className="soc-th">Events</th>
                  <th className="soc-th">Suspicious</th>
                  <th className="soc-th">Max Risk Score</th>
                  <th className="soc-th">Derived Classification</th>
                  <th className="soc-th">Monitoring Status</th>
                  <th className="soc-th text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {filtered.map((item) => (
                  <tr key={item.ip} className="hover:bg-slate-50/80 dark:hover:bg-slate-800/40">
                    <td className="soc-td font-mono font-semibold text-slate-900 dark:text-slate-100">
                      {item.ip}
                    </td>
                    <td className="soc-td font-mono">{item.eventCount}</td>
                    <td className="soc-td font-mono text-amber-600 dark:text-amber-400 font-medium">
                      {item.suspiciousCount}
                    </td>
                    <td className="soc-td">
                      <RiskBar score={item.maxRiskScore} />
                    </td>
                    <td className="soc-td">
                      <StatusBadge status={item.reputation} />
                    </td>
                    <td className="soc-td">
                      {item.blocked ? (
                        <StatusBadge status="ADMIN_BLOCKED" />
                      ) : isFutureTimestamp(item.temporaryRestrictedUntil) ? (
                        <div className="space-y-1">
                          <StatusBadge status="TEMP_RESTRICTED" />
                          <div className="text-[10px] font-mono text-amber-700 dark:text-amber-300 whitespace-nowrap">
                            Until {formatISTDateTime(item.temporaryRestrictedUntil)}
                          </div>
                        </div>
                      ) : (
                        <StatusBadge status="ALLOWED" />
                      )}
                    </td>
                    <td className="soc-td text-right space-x-2 whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => inspectIp(item.ip)}
                        className="soc-btn-secondary py-1 px-2.5"
                      >
                        <Eye className="w-3.5 h-3.5" /> Details
                      </button>
                      {isAdmin && (
                        <button
                          type="button"
                          disabled={busyIp === item.ip}
                          onClick={() => setConfirmItem(item)}
                          className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border text-xs font-medium ${
                            item.blocked
                              ? 'bg-emerald-50 hover:bg-emerald-100 dark:bg-emerald-500/15 border-emerald-200 dark:border-emerald-500/30 text-emerald-700 dark:text-emerald-300'
                              : 'bg-rose-50 hover:bg-rose-100 dark:bg-rose-500/15 border-rose-200 dark:border-rose-500/30 text-rose-700 dark:text-rose-300'
                          }`}
                        >
                          {item.blocked ? (
                            <>
                              <CheckCircle2 className="w-3.5 h-3.5" /> Unblock
                            </>
                          ) : (
                            <>
                              <Ban className="w-3.5 h-3.5" /> Block IP
                            </>
                          )}
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {/* Mobile Cards */}
          <div className="md:hidden divide-y divide-slate-100 dark:divide-slate-800">
            {filtered.map((item) => (
              <div key={item.ip} className="p-4 space-y-2.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs font-semibold text-slate-900 dark:text-slate-100">
                    {item.ip}
                  </span>
                  <StatusBadge status={item.reputation} />
                </div>
                <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                  <span>Events: {item.eventCount} (Suspicious: {item.suspiciousCount})</span>
                  <RiskBar score={item.maxRiskScore} />
                </div>
                <div className="flex items-center justify-between gap-2 pt-1">
                  <button type="button" onClick={() => inspectIp(item.ip)} className="soc-btn-secondary py-1 px-3">
                    <Eye className="w-3.5 h-3.5" /> Details
                  </button>
                  {isAdmin && (
                    <button
                      type="button"
                      onClick={() => setConfirmItem(item)}
                      className="soc-btn-secondary py-1 px-3"
                    >
                      {item.blocked ? 'Unblock' : 'Block IP'}
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* IP Details & Related Event History Modal */}
      <Modal
        open={Boolean(investigated)}
        onClose={() => setInvestigated(null)}
        title={investigated ? `IP Details: ${investigated.ipRecord.ip}` : ''}
        subtitle={
          investigated
            ? `Events: ${investigated.ipRecord.eventCount} • Suspicious: ${investigated.ipRecord.suspiciousCount} • Max Risk: ${investigated.ipRecord.maxRiskScore}`
            : ''
        }
      >
        {investigated && (
          <div className="space-y-4">
            <div className="soc-inset p-3.5 flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="space-y-1">
                <div>
                  <span className="text-slate-500 dark:text-slate-400">Reason / Notes: </span>
                  <span className="text-slate-900 dark:text-slate-100 font-medium">
                    {investigated.ipRecord.blockReason || 'Observed local application telemetry'}
                  </span>
                </div>
                <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                  Last Seen: {formatISTDateTime(investigated.ipRecord.lastSeen)}
                  {isFutureTimestamp(investigated.ipRecord.temporaryRestrictedUntil)
                    ? ` • Temp Restricted Until: ${formatISTDateTime(investigated.ipRecord.temporaryRestrictedUntil)}`
                    : ''}
                </div>
              </div>
              <StatusBadge status={investigated.ipRecord.reputation} />
            </div>

            {investigated.events.length === 0 ? (
              <p className="text-xs text-slate-500 dark:text-slate-400 text-center py-6">
                No related security events recorded for this IP address.
              </p>
            ) : (
              <div className="space-y-2">
                {investigated.events.map((ev) => (
                  <div
                    key={ev.id}
                    className="soc-inset p-3 flex flex-wrap items-center justify-between gap-2 text-xs"
                  >
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-slate-900 dark:text-slate-100">
                          {ev.threatClassification}
                        </span>
                        <SeverityBadge severity={ev.severity} />
                      </div>
                      <div className="text-slate-500 dark:text-slate-400 font-mono mt-0.5">
                        {ev.id} • {formatISTDateTime(ev.timestamp)}
                        {formatRelativeTime(ev.timestamp) ? ` (${formatRelativeTime(ev.timestamp)})` : ''} • {ev.username}
                      </div>
                    </div>
                    <div className="text-right font-mono">
                      <div className="text-slate-900 dark:text-slate-100 font-bold">Risk {ev.riskScore}</div>
                      <div className="text-blue-700 dark:text-blue-400">{ev.adaptiveAction}</div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </Modal>

      <ConfirmDialog
        open={Boolean(confirmItem)}
        title={confirmItem?.blocked ? 'Unblock IP Address' : 'Block IP Address'}
        message={
          confirmItem?.blocked
            ? `Unblock ${confirmItem?.ip} and lift its application-level access restriction?`
            : `Block ${confirmItem?.ip} at the application level? Requests from this IP will be denied until unblocked.`
        }
        confirmLabel={confirmItem?.blocked ? 'Unblock IP' : 'Block IP'}
        tone={confirmItem?.blocked ? 'primary' : 'danger'}
        busy={Boolean(busyIp)}
        onConfirm={() => toggleBlock(confirmItem)}
        onCancel={() => setConfirmItem(null)}
      />
    </div>
  );
}
