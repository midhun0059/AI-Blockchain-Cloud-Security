import React, { useEffect, useMemo, useState } from 'react';
import {
  ShieldAlert,
  Search,
  Eye,
  ShieldCheck,
  AlertTriangle,
  Link2,
  ArrowUpDown,
  Brain,
} from 'lucide-react';
import { apiRequest } from '../api/client';
import { formatISTDateTime, formatRelativeTime, getTimestampMs } from '../utils/dateTime';
import { SeverityBadge, StatusBadge } from './SeverityBadge';
import { EmptyState, Modal, Pagination, RiskBar, StatusBanner } from './ui/CommonUI';
import XaiBreakdown from './XaiBreakdown';

const PAGE_SIZE = 10;

export default function ThreatDetectionTab({
  events = [],
  selectedEvent,
  onSelectEvent,
  onExplainEvent,
  initialSearch = '',
  onRefresh,
}) {
  const [search, setSearch] = useState(initialSearch);
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [eventTypeFilter, setEventTypeFilter] = useState('ALL');
  const [sortBy, setSortBy] = useState('timestamp_desc');
  const [page, setPage] = useState(1);
  const [verifying, setVerifying] = useState(false);
  const [verifyReport, setVerifyReport] = useState(null);
  const [verifyError, setVerifyError] = useState('');

  useEffect(() => {
    if (initialSearch !== undefined) {
      setSearch(initialSearch);
      setPage(1);
    }
  }, [initialSearch]);

  const supportedEventTypes = useMemo(() => {
    const types = new Set(events.map((e) => e.eventType).filter(Boolean));
    return ['ALL', ...Array.from(types).sort()];
  }, [events]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return events
      .filter((ev) => {
        const matchSev = severityFilter === 'ALL' || ev.severity === severityFilter;
        const matchType = eventTypeFilter === 'ALL' || ev.eventType === eventTypeFilter;
        const matchQ =
          !q ||
          ev.id.toLowerCase().includes(q) ||
          ev.sourceIp.toLowerCase().includes(q) ||
          (ev.username || '').toLowerCase().includes(q) ||
          (ev.deviceId || '').toLowerCase().includes(q) ||
          (ev.eventType || '').toLowerCase().includes(q) ||
          ev.threatClassification.toLowerCase().includes(q);
        return matchSev && matchType && matchQ;
      })
      .sort((a, b) => {
        if (sortBy === 'risk_desc') return Number(b.riskScore) - Number(a.riskScore);
        if (sortBy === 'risk_asc') return Number(a.riskScore) - Number(b.riskScore);
        if (sortBy === 'timestamp_asc') return getTimestampMs(a.timestamp) - getTimestampMs(b.timestamp);
        return getTimestampMs(b.timestamp) - getTimestampMs(a.timestamp);
      });
  }, [events, search, severityFilter, eventTypeFilter, sortBy]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const paginated = filtered.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE);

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
      if (data.event && onSelectEvent) {
        onSelectEvent(data.event);
      }
      if (onRefresh) await onRefresh();
    } catch (err) {
      setVerifyError(err.message || 'Verification failed');
    } finally {
      setVerifying(false);
    }
  }

  return (
    <div className="space-y-4">
      {/* Filter & Search Bar */}
      <div className="soc-card p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
          <ShieldAlert className="w-4 h-4 text-blue-600 dark:text-blue-400" />
          <span>Detected Security Events ({filtered.length})</span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
            <input
              type="search"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              placeholder="Search ID, IP, user, type..."
              className="soc-input pl-8 w-52 font-mono"
            />
          </div>

          <select
            value={eventTypeFilter}
            onChange={(e) => {
              setEventTypeFilter(e.target.value);
              setPage(1);
            }}
            aria-label="Filter by event type"
            className="soc-input w-auto"
          >
            {supportedEventTypes.map((t) => (
              <option key={t} value={t}>
                {t === 'ALL' ? 'All Event Types' : t}
              </option>
            ))}
          </select>

          <select
            value={severityFilter}
            onChange={(e) => {
              setSeverityFilter(e.target.value);
              setPage(1);
            }}
            aria-label="Filter by severity"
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
                  ? 'timestamp_asc'
                  : prev === 'timestamp_asc'
                  ? 'risk_desc'
                  : prev === 'risk_desc'
                  ? 'risk_asc'
                  : 'timestamp_desc'
              )
            }
            className="soc-btn-secondary"
          >
            <ArrowUpDown className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400" />
            {sortBy === 'timestamp_desc'
              ? 'Newest'
              : sortBy === 'timestamp_asc'
              ? 'Oldest'
              : sortBy === 'risk_desc'
              ? 'Highest Risk'
              : 'Lowest Risk'}
          </button>
        </div>
      </div>

      {/* Events Table + Mobile Cards */}
      {filtered.length === 0 ? (
        <EmptyState
          icon={ShieldAlert}
          title="No security events match your filters"
          description="Try clearing the search query or selecting a different severity or event type."
        />
      ) : (
        <div className="soc-card overflow-hidden">
          <div className="hidden md:block overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr>
                  <th className="soc-th">Event ID / Type</th>
                  <th className="soc-th">Timestamp</th>
                  <th className="soc-th">Source IP / User</th>
                  <th className="soc-th">Classification</th>
                  <th className="soc-th">Risk Score</th>
                  <th className="soc-th">Severity</th>
                  <th className="soc-th">Adaptive Decision</th>
                  <th className="soc-th text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {paginated.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-50/80 dark:hover:bg-slate-800/40 transition-colors">
                    <td className="soc-td font-mono">
                      <div className="text-slate-900 dark:text-slate-100 font-semibold">{ev.id}</div>
                      <div className="text-[11px] text-blue-600 dark:text-blue-400">{ev.eventType}</div>
                    </td>
                    <td className="soc-td font-mono text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      <div>{formatISTDateTime(ev.timestamp)}</div>
                      {formatRelativeTime(ev.timestamp) && (
                        <div className="text-[10px] font-sans text-slate-400 dark:text-slate-500">
                          {formatRelativeTime(ev.timestamp)}
                        </div>
                      )}
                    </td>
                    <td className="soc-td font-mono">
                      <div className="text-slate-900 dark:text-slate-100">{ev.sourceIp}</div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">{ev.username}</div>
                    </td>
                    <td className="soc-td font-medium text-slate-900 dark:text-slate-100">
                      {ev.threatClassification}
                    </td>
                    <td className="soc-td">
                      <RiskBar score={ev.riskScore} />
                    </td>
                    <td className="soc-td">
                      <SeverityBadge severity={ev.severity} />
                    </td>
                    <td className="soc-td">
                      <StatusBadge status={ev.zeroTrustDecision || 'ALLOW'} />
                    </td>
                    <td className="soc-td text-right whitespace-nowrap space-x-1.5">
                      <button
                        type="button"
                        onClick={() => {
                          setVerifyReport(null);
                          setVerifyError('');
                          onSelectEvent(ev);
                        }}
                        className="soc-btn-secondary py-1 px-2.5"
                      >
                        <Eye className="w-3.5 h-3.5" /> Details
                      </button>
                      {onExplainEvent && (
                        <button
                          type="button"
                          onClick={() => onExplainEvent(ev)}
                          className="soc-btn-secondary py-1 px-2.5"
                          title="Inspect XAI Explanation"
                        >
                          <Brain className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400" />
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {/* Mobile Responsive Cards */}
          <div className="md:hidden divide-y divide-slate-100 dark:divide-slate-800">
            {paginated.map((ev) => (
              <div key={ev.id} className="p-4 space-y-2.5">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="font-mono text-xs font-semibold text-slate-900 dark:text-slate-100">
                      {ev.id}
                    </div>
                    <div className="text-[11px] font-mono text-blue-600 dark:text-blue-400">
                      {ev.eventType}
                    </div>
                  </div>
                  <SeverityBadge severity={ev.severity} />
                </div>
                <div className="text-xs font-medium text-slate-900 dark:text-slate-100">
                  {ev.threatClassification}
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                  <span>{ev.sourceIp} • {ev.username}</span>
                  <span>{formatISTDateTime(ev.timestamp)}</span>
                </div>
                <div className="flex items-center justify-between gap-3 pt-1">
                  <RiskBar score={ev.riskScore} />
                  <button
                    type="button"
                    onClick={() => {
                      setVerifyReport(null);
                      setVerifyError('');
                      onSelectEvent(ev);
                    }}
                    className="soc-btn-secondary py-1 px-3"
                  >
                    <Eye className="w-3.5 h-3.5" /> Details
                  </button>
                </div>
              </div>
            ))}
          </div>

          <Pagination
            page={safePage}
            totalPages={totalPages}
            totalItems={filtered.length}
            pageSize={PAGE_SIZE}
            onPageChange={setPage}
          />
        </div>
      )}

      {/* Event Details Modal */}
      <Modal
        open={Boolean(selectedEvent)}
        onClose={() => {
          setVerifyReport(null);
          setVerifyError('');
          onSelectEvent(null);
        }}
        title={selectedEvent?.threatClassification || 'Event Details'}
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
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={selectedEvent.severity} />
                <StatusBadge status={selectedEvent.zeroTrustDecision || 'ALLOW'} />
                <StatusBadge status={selectedEvent.blockchainStatus} />
              </div>
              {onExplainEvent && (
                <button
                  type="button"
                  onClick={() => onExplainEvent(selectedEvent)}
                  className="soc-btn-secondary"
                >
                  <Brain className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400" />
                  Open in XAI Page
                </button>
              )}
            </div>

            <div className="soc-inset p-3.5 text-xs space-y-1.5">
              <div>
                <strong className="text-slate-900 dark:text-slate-100">Zero Trust Decision:</strong>{' '}
                <span className="text-slate-600 dark:text-slate-300">{selectedEvent.zeroTrustReason}</span>
              </div>
              <div>
                <strong className="text-slate-900 dark:text-slate-100">Adaptive Security Action:</strong>{' '}
                <span className="text-blue-700 dark:text-blue-400 font-mono">{selectedEvent.adaptiveAction}</span> —{' '}
                <span className="text-slate-600 dark:text-slate-300">{selectedEvent.adaptiveDetails}</span>
              </div>
              <div>
                <strong className="text-slate-900 dark:text-slate-100">Device &amp; Account:</strong>{' '}
                <span className="font-mono text-slate-600 dark:text-slate-300">
                  {selectedEvent.deviceId || 'N/A'} • {selectedEvent.username} • Alert:{' '}
                  {selectedEvent.alertId || 'None'}
                </span>
              </div>
              {selectedEvent.requestInfo && Object.keys(selectedEvent.requestInfo).length > 0 && (
                <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 pt-1 break-all">
                  Request Info: {JSON.stringify(selectedEvent.requestInfo)}
                </div>
              )}
            </div>

            {/* On-chain Hash Verification */}
            <div className="soc-inset p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-xs font-semibold uppercase tracking-wider text-blue-700 dark:text-blue-400 flex items-center gap-2">
                  <Link2 className="w-4 h-4" />
                  Local EVM On-Chain Hash Verification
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
                    className="px-3 py-1.5 rounded-lg bg-rose-50 hover:bg-rose-100 dark:bg-rose-500/15 dark:hover:bg-rose-500/25 border border-rose-200 dark:border-rose-500/30 text-rose-700 dark:text-rose-300 text-xs font-semibold transition-colors"
                  >
                    Simulate Tamper Check
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px] font-mono">
                <div className="p-2.5 rounded-lg bg-white dark:bg-[#111827] border border-slate-200 dark:border-slate-800 truncate">
                  <span className="text-slate-400 block">
                    EVM TX HASH (Block #{selectedEvent.blockNumber ?? '—'})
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
                        ? 'HASH MATCH: Recomputed SHA-256 matches local EVM on-chain record.'
                        : verifyReport.simulatedTamperTest
                        ? 'TAMPER DETECTED (Simulation): Modified score altered SHA-256 and failed verification.'
                        : 'TAMPER DETECTED: Recomputed hash does not match on-chain record.'}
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
