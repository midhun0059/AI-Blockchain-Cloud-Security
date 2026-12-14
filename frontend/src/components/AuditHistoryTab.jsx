import React, { useEffect, useState } from 'react';
import {
  FileCheck2,
  Search,
  Eye,
  ShieldCheck,
  AlertTriangle,
  Link2,
  ArrowUpDown,
  ClipboardList,
  RefreshCw,
} from 'lucide-react';
import { apiRequest } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { formatISTDateTime, formatRelativeTime, getTimestampMs } from '../utils/dateTime';
import { SeverityBadge, StatusBadge } from './SeverityBadge';
import { EmptyState, Modal, RiskBar, StatusBanner } from './ui/CommonUI';
import XaiBreakdown from './XaiBreakdown';

export default function AuditHistoryTab({
  events = [],
  blockchainStatus,
  onRefresh,
}) {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [sortBy, setSortBy] = useState('timestamp_desc');
  const [selectedEvent, setSelectedEvent] = useState(null);
  const [verifying, setVerifying] = useState(false);
  const [verifyReport, setVerifyReport] = useState(null);
  const [verifyError, setVerifyError] = useState('');
  const [adminLogs, setAdminLogs] = useState([]);
  const [loadingLogs, setLoadingLogs] = useState(isAdmin);

  async function loadAdminLogs() {
    if (!isAdmin) {
      setAdminLogs([]);
      setLoadingLogs(false);
      return;
    }
    setLoadingLogs(true);
    try {
      const res = await apiRequest('/admin/audit-logs');
      setAdminLogs(res.logs || []);
    } catch {
      setAdminLogs([]);
    } finally {
      setLoadingLogs(false);
    }
  }

  useEffect(() => {
    loadAdminLogs();
  }, [events.length, isAdmin]);

  const filtered = events
    .filter((ev) => {
      const matchSev = severityFilter === 'ALL' || ev.severity === severityFilter;
      const q = search.trim().toLowerCase();
      const matchQ =
        !q ||
        ev.id.toLowerCase().includes(q) ||
        ev.sourceIp.toLowerCase().includes(q) ||
        (ev.username || '').toLowerCase().includes(q) ||
        (ev.deviceId || '').toLowerCase().includes(q) ||
        (ev.eventType || '').toLowerCase().includes(q) ||
        ev.threatClassification.toLowerCase().includes(q);
      return matchSev && matchQ;
    })
    .sort((a, b) => {
      if (sortBy === 'risk_desc') return Number(b.riskScore) - Number(a.riskScore);
      if (sortBy === 'risk_asc') return Number(a.riskScore) - Number(b.riskScore);
      return getTimestampMs(b.timestamp) - getTimestampMs(a.timestamp);
    });

  async function verifyOnChain(eventId, simulatedTamperRiskScore) {
    setVerifying(true);
    setVerifyError('');
    try {
      const body =
        simulatedTamperRiskScore !== undefined ? { simulatedTamperRiskScore } : {};
      const data = await apiRequest(`/blockchain/verify/${eventId}`, {
        method: 'POST',
        body: JSON.stringify(body),
      });
      setVerifyReport(data);
      if (data.event) setSelectedEvent(data.event);
      if (onRefresh) await onRefresh();
    } catch (err) {
      setVerifyError(err.message || 'Verification failed');
    } finally {
      setVerifying(false);
    }
  }

  return (
    <div className="space-y-6">
      {blockchainStatus && (
        <div className="soc-card p-4 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex items-center gap-2.5">
            <Link2 className="w-5 h-5 text-blue-600 dark:text-blue-400 shrink-0" />
            <div>
              <div className="font-semibold text-slate-900 dark:text-slate-100">
                Smart Contract:{' '}
                <span className="font-mono text-blue-700 dark:text-blue-400">
                  {blockchainStatus.contractName}
                </span>{' '}
                <span className="font-mono text-slate-500 dark:text-slate-400">
                  ({blockchainStatus.contractAddress})
                </span>
              </div>
              <div className="text-slate-500 dark:text-slate-400 mt-0.5">{blockchainStatus.engine}</div>
            </div>
          </div>
          <div className="font-mono text-blue-700 dark:text-blue-400 font-semibold">
            On-Chain Records: {blockchainStatus.totalOnChainEvents}
          </div>
        </div>
      )}

      {/* Administrative Activity History (Admin Only) */}
      {isAdmin && (
        <div className="soc-card p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ClipboardList className="w-5 h-5 text-blue-600 dark:text-blue-400" />
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Administrative Audit History ({adminLogs.length})
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Account restorations, role changes, IP blocks, policy updates, and model retraining logs
              </p>
            </div>
          </div>
          <button type="button" onClick={loadAdminLogs} className="soc-btn-secondary">
            <RefreshCw className="w-3.5 h-3.5" /> Refresh Logs
          </button>
        </div>

        <div className="space-y-2 max-h-64 overflow-y-auto scrollbar-thin text-xs">
          {loadingLogs ? (
            <p className="text-slate-500 dark:text-slate-400 py-2">Loading administrative audit logs...</p>
          ) : adminLogs.length === 0 ? (
            <p className="text-slate-500 dark:text-slate-400 py-2">No administrative actions recorded yet.</p>
          ) : (
            adminLogs.map((l) => (
              <div key={l.id} className="soc-inset p-3 flex flex-wrap justify-between gap-2">
                <div className="min-w-0 flex-1">
                  <span className="font-mono font-semibold text-blue-700 dark:text-blue-400 mr-2">
                    {l.action}
                  </span>
                  <span className="text-slate-900 dark:text-slate-100 font-mono">{l.target}</span>
                  <div className="text-slate-600 dark:text-slate-400 mt-0.5">{l.details}</div>
                </div>
                <div className="text-right font-mono text-[11px] text-slate-500 dark:text-slate-400 shrink-0">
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
      )}

      {/* Filter & Sort Bar for Event Audit History */}
      <div className="soc-card p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
          <FileCheck2 className="w-4 h-4 text-blue-600 dark:text-blue-400" />
          <span>Complete Security Event Audit History ({filtered.length})</span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Event, IP, device, user..."
              className="soc-input pl-8 w-52 font-mono"
            />
          </div>

          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            aria-label="Filter audit events by severity"
            className="soc-input w-auto"
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
          </select>

          <button
            type="button"
            onClick={() =>
              setSortBy((prev) =>
                prev === 'timestamp_desc'
                  ? 'risk_desc'
                  : prev === 'risk_desc'
                  ? 'risk_asc'
                  : 'timestamp_desc'
              )
            }
            className="soc-btn-secondary"
          >
            <ArrowUpDown className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400" />
            {sortBy === 'timestamp_desc' ? 'Newest' : sortBy === 'risk_desc' ? 'Highest Risk' : 'Lowest Risk'}
          </button>
        </div>
      </div>

      {/* Audit Table */}
      {filtered.length === 0 ? (
        <EmptyState
          icon={FileCheck2}
          title="No security audit records match your filters"
          description="Try clearing the search query or changing the severity filter."
        />
      ) : (
        <div className="soc-card overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr>
                  <th className="soc-th">Event ID / Time (IST)</th>
                  <th className="soc-th">Source IP / Device</th>
                  <th className="soc-th">Classification</th>
                  <th className="soc-th">Risk / Severity</th>
                  <th className="soc-th">Zero Trust</th>
                  <th className="soc-th">Adaptive Action</th>
                  <th className="soc-th">EVM Tx</th>
                  <th className="soc-th text-right">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {filtered.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-50/80 dark:hover:bg-slate-800/40">
                    <td className="soc-td font-mono">
                      <div className="text-slate-900 dark:text-slate-100 font-semibold">{ev.id}</div>
                      <div className="text-[11px] text-blue-600 dark:text-blue-400">{ev.eventType}</div>
                      <div className="text-[10px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
                        {formatISTDateTime(ev.timestamp)}
                        {formatRelativeTime(ev.timestamp) ? ` (${formatRelativeTime(ev.timestamp)})` : ''}
                      </div>
                    </td>
                    <td className="soc-td font-mono">
                      <div className="text-slate-900 dark:text-slate-100">{ev.sourceIp}</div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">{ev.deviceId || '—'}</div>
                      <div className="text-[10px] text-slate-400 dark:text-slate-500">{ev.username}</div>
                    </td>
                    <td className="soc-td font-medium text-slate-900 dark:text-slate-100">
                      {ev.threatClassification}
                    </td>
                    <td className="soc-td">
                      <div className="space-y-1">
                        <RiskBar score={ev.riskScore} />
                        <SeverityBadge severity={ev.severity} />
                      </div>
                    </td>
                    <td className="soc-td">
                      <StatusBadge status={ev.zeroTrustDecision || 'ALLOW'} />
                    </td>
                    <td className="soc-td font-mono text-[11px] text-blue-700 dark:text-blue-400">
                      {ev.adaptiveAction}
                    </td>
                    <td className="soc-td font-mono text-[11px] text-slate-600 dark:text-slate-300">
                      {ev.txHash ? `${ev.txHash.slice(0, 10)}...` : '—'}
                    </td>
                    <td className="soc-td text-right">
                      <button
                        type="button"
                        onClick={() => {
                          setVerifyReport(null);
                          setVerifyError('');
                          setSelectedEvent(ev);
                        }}
                        className="soc-btn-secondary py-1 px-2.5"
                      >
                        <Eye className="w-3.5 h-3.5" /> Investigate
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Investigation Modal */}
      <Modal
        open={Boolean(selectedEvent)}
        onClose={() => {
          setVerifyReport(null);
          setVerifyError('');
          setSelectedEvent(null);
        }}
        title={selectedEvent?.threatClassification || 'Audit Event Investigation'}
        subtitle={
          selectedEvent
            ? `${selectedEvent.id} • ${selectedEvent.eventType} • ${selectedEvent.sourceIp} • ${formatISTDateTime(
                selectedEvent.timestamp
              )}`
            : ''
        }
        maxWidth="max-w-4xl"
      >
        {selectedEvent && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={selectedEvent.severity} />
              <StatusBadge status={selectedEvent.zeroTrustDecision || 'ALLOW'} />
              <StatusBadge status={selectedEvent.blockchainStatus} />
            </div>

            <div className="soc-inset p-3.5 text-xs space-y-1">
              <div>
                <strong className="text-slate-900 dark:text-slate-100">Zero Trust Decision:</strong>{' '}
                <span className="text-slate-600 dark:text-slate-300">{selectedEvent.zeroTrustReason}</span>
              </div>
              <div>
                <strong className="text-slate-900 dark:text-slate-100">Adaptive Security Action:</strong>{' '}
                <span className="text-blue-700 dark:text-blue-400 font-mono">
                  {selectedEvent.adaptiveAction}
                </span>{' '}
                — <span className="text-slate-600 dark:text-slate-300">{selectedEvent.adaptiveDetails}</span>
              </div>
              {selectedEvent.requestInfo && Object.keys(selectedEvent.requestInfo).length > 0 && (
                <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 pt-1 break-all">
                  Request Info: {JSON.stringify(selectedEvent.requestInfo)}
                </div>
              )}
            </div>

            <div className="soc-inset p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="text-xs font-semibold uppercase tracking-wider text-blue-700 dark:text-blue-400 flex items-center gap-2">
                  <Link2 className="w-4 h-4" />
                  On-Chain Hash Verification
                </div>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    disabled={verifying}
                    onClick={() => verifyOnChain(selectedEvent.id)}
                    className="soc-btn-primary py-1.5 px-3"
                  >
                    {verifying ? 'Verifying...' : 'Verify On-Chain Hash'}
                  </button>
                  <button
                    type="button"
                    disabled={verifying}
                    onClick={() => verifyOnChain(selectedEvent.id, 1.0)}
                    className="px-3 py-1.5 rounded-lg bg-rose-50 hover:bg-rose-100 dark:bg-rose-500/15 border border-rose-200 dark:border-rose-500/30 text-rose-700 dark:text-rose-300 text-xs font-semibold"
                  >
                    Test Tamper Detection
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px] font-mono">
                <div className="p-2.5 rounded-lg bg-white dark:bg-[#111827] border border-slate-200 dark:border-slate-800 truncate">
                  <span className="text-slate-400 block">
                    EVM TRANSACTION HASH (Block #{selectedEvent.blockNumber ?? '—'})
                  </span>
                  <span className="text-blue-700 dark:text-blue-400">{selectedEvent.txHash || 'N/A'}</span>
                </div>
                <div className="p-2.5 rounded-lg bg-white dark:bg-[#111827] border border-slate-200 dark:border-slate-800 truncate">
                  <span className="text-slate-400 block">SHA-256 EVENT HASH</span>
                  <span className="text-emerald-700 dark:text-emerald-400">{selectedEvent.eventHash}</span>
                </div>
              </div>

              <StatusBanner type="error" message={verifyError} onDismiss={() => setVerifyError('')} />

              {verifyReport && (
                <div
                  className={`p-3 rounded-lg border text-xs flex items-start gap-2.5 ${
                    verifyReport.verification.verified
                      ? 'bg-emerald-50 dark:bg-emerald-500/10 border-emerald-200 dark:border-emerald-500/30 text-emerald-800 dark:text-emerald-200'
                      : 'bg-rose-50 dark:bg-rose-500/10 border-rose-200 dark:border-rose-500/30 text-rose-800 dark:text-rose-200'
                  }`}
                >
                  {verifyReport.verification.verified ? (
                    <ShieldCheck className="w-5 h-5 text-emerald-600 dark:text-emerald-400 shrink-0" />
                  ) : (
                    <AlertTriangle className="w-5 h-5 text-rose-600 dark:text-rose-400 shrink-0" />
                  )}
                  <div className="font-mono space-y-1 min-w-0">
                    <div className="font-sans font-semibold">
                      {verifyReport.verification.verified
                        ? 'HASH MATCH: Recomputed SHA-256 matches immutable on-chain record.'
                        : verifyReport.simulatedTamperTest
                        ? 'TAMPER DETECTED (Simulation): Modified data altered SHA-256 and failed verification.'
                        : 'TAMPER DETECTED: Recomputed hash does not match on-chain record!'}
                    </div>
                    <div className="truncate text-[11px]">
                      On-Chain: {verifyReport.verification.storedHash}
                    </div>
                    <div className="truncate text-[11px]">
                      Recomputed: {verifyReport.verification.recomputedHash}
                    </div>
                  </div>
                </div>
              )}
            </div>

            <XaiBreakdown event={selectedEvent} />
          </div>
        )}
      </Modal>
    </div>
  );
}
