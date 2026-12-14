import React, { useEffect, useState } from 'react';
import { Link2, ShieldCheck, AlertTriangle, RefreshCw, Search, Eye } from 'lucide-react';
import { apiRequest } from '../api/client';
import { formatISTDateTime, formatRelativeTime } from '../utils/dateTime';
import { StatusBadge } from './SeverityBadge';
import { EmptyState, Modal, StatusBanner } from './ui/CommonUI';

export default function BlockchainVerificationTab({ events = [], initialSearch = '', onRefresh }) {
  const [chainData, setChainData] = useState(null);
  const [selectedEventId, setSelectedEventId] = useState('');
  const [verifyReport, setVerifyReport] = useState(null);
  const [verifying, setVerifying] = useState(false);
  const [filterType, setFilterType] = useState('ALL');
  const [search, setSearch] = useState(initialSearch);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [inspectedRecord, setInspectedRecord] = useState(null);

  useEffect(() => {
    if (initialSearch !== undefined) setSearch(initialSearch);
  }, [initialSearch]);

  async function loadBlockchain() {
    setLoading(true);
    setError('');
    try {
      const data = await apiRequest('/blockchain/records');
      setChainData(data);
      if (!selectedEventId && events.length > 0) {
        setSelectedEventId(events[0].id);
      }
    } catch (err) {
      setError(err.message || 'Failed to load blockchain state');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadBlockchain();
  }, [events.length]);

  async function runVerification(tamperScore) {
    if (!selectedEventId) return;
    setVerifying(true);
    setError('');
    try {
      const body = tamperScore !== undefined ? { simulatedTamperRiskScore: tamperScore } : {};
      const data = await apiRequest(`/blockchain/verify/${selectedEventId}`, {
        method: 'POST',
        body: JSON.stringify(body),
      });
      setVerifyReport(data);
      await loadBlockchain();
      if (onRefresh) await onRefresh();
    } catch (err) {
      setError(err.message || 'Verification failed');
    } finally {
      setVerifying(false);
    }
  }

  const records = (chainData?.records || []).filter((r) => {
    const typeOk = filterType === 'ALL' || r.recordType === filterType;
    const q = search.trim().toLowerCase();
    const qOk =
      !q ||
      r.recordId.toLowerCase().includes(q) ||
      (r.txHash || '').toLowerCase().includes(q) ||
      (r.hash || '').toLowerCase().includes(q) ||
      r.summary.toLowerCase().includes(q);
    return typeOk && qOk;
  });

  if (loading) {
    return (
      <div className="soc-card p-8 text-center text-xs text-slate-500 dark:text-slate-400">
        Loading Local EVM audit state...
      </div>
    );
  }

  const status = chainData?.status;

  return (
    <div className="space-y-6">
      <StatusBanner type="error" message={error} onDismiss={() => setError('')} />

      {/* Local EVM Network & Contract Overview */}
      <div className="soc-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-blue-50 dark:bg-blue-500/15 border border-blue-200 dark:border-blue-500/30 flex items-center justify-center">
              <Link2 className="w-5 h-5 text-blue-600 dark:text-blue-400" />
            </div>
            <div>
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                {status?.contractName || 'SecureXAuditLog'} — Local EVM Audit Network
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">{status?.engine}</p>
            </div>
          </div>
          <button type="button" onClick={loadBlockchain} className="soc-btn-secondary">
            <RefreshCw className="w-3.5 h-3.5" /> Refresh Local EVM
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs font-mono">
          <div className="soc-inset p-3 truncate">
            <span className="text-slate-400 block text-[10px]">CONTRACT ADDRESS (LOCAL EVM)</span>
            <span className="text-blue-700 dark:text-blue-400 font-semibold">{status?.contractAddress}</span>
          </div>
          <div className="soc-inset p-3 truncate">
            <span className="text-slate-400 block text-[10px]">DEPLOY TX HASH</span>
            <span className="text-slate-800 dark:text-slate-200">
              {status?.deployTxHash || 'Replayed from local EVM journal'}
            </span>
          </div>
          <div className="soc-inset p-3">
            <span className="text-slate-400 block text-[10px]">ON-CHAIN RECORDS / NETWORK</span>
            <span className="text-emerald-700 dark:text-emerald-400 font-bold">
              {status?.totalOnChainEvents ?? 0} records • Local EVM Chain #{status?.chainId}
            </span>
          </div>
        </div>

        {status?.hardhatLimitationNote && (
          <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
            {status.hardhatLimitationNote}
          </p>
        )}
      </div>

      {/* Interactive Hash Verification & Tamper Check */}
      <div className="soc-card p-5 space-y-4">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Verify SQLite Record Against Local EVM On-Chain Hash
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Recomputes the canonical SHA-256 event hash and checks immutable smart-contract storage
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <select
            value={selectedEventId}
            onChange={(e) => {
              setSelectedEventId(e.target.value);
              setVerifyReport(null);
            }}
            aria-label="Select event to verify on-chain"
            className="soc-input flex-1 min-w-[240px] font-mono"
          >
            {events.map((ev) => (
              <option key={ev.id} value={ev.id}>
                {ev.id} — {ev.threatClassification} (Risk {ev.riskScore})
              </option>
            ))}
          </select>

          <button
            type="button"
            disabled={verifying || !selectedEventId}
            onClick={() => runVerification()}
            className="soc-btn-primary"
          >
            {verifying ? 'Verifying...' : 'Verify On-Chain Hash'}
          </button>

          <button
            type="button"
            disabled={verifying || !selectedEventId}
            onClick={() => runVerification(1.0)}
            className="px-4 py-2 rounded-lg bg-rose-50 hover:bg-rose-100 dark:bg-rose-500/15 dark:hover:bg-rose-500/25 border border-rose-200 dark:border-rose-500/30 text-rose-700 dark:text-rose-300 text-xs font-semibold transition-colors"
          >
            Test Tamper Detection
          </button>
        </div>

        {verifyReport && (
          <div
            className={`p-4 rounded-xl border text-xs flex items-start gap-3 ${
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
              <div className="font-sans font-semibold text-sm">
                {verifyReport.verification.verified
                  ? 'VERIFIED: Local SQLite payload hash matches SecureXAuditLog on-chain storage.'
                  : verifyReport.simulatedTamperTest
                  ? 'TAMPER DETECTED (Simulated): Modified risk score changed SHA-256 hash and failed on-chain verification.'
                  : 'TAMPER DETECTED: Database record hash does not match immutable on-chain record.'}
              </div>
              <div className="truncate">Stored On-Chain: {verifyReport.verification.storedHash}</div>
              <div className="truncate">Recomputed SHA-256: {verifyReport.verification.recomputedHash}</div>
              <div>
                Block #{verifyReport.verification.blockNumber ?? '—'} • Contract:{' '}
                {verifyReport.verification.contractAddress}
                {verifyReport.verification.recordedAt
                  ? ` • Recorded: ${formatISTDateTime(verifyReport.verification.recordedAt)}`
                  : ''}
              </div>
            </div>
          </div>
        )}
      </div>

      {/* On-Chain Transactions History */}
      <div className="soc-card overflow-hidden">
        <div className="p-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Local EVM Transaction History ({records.length})
          </h3>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search record, hash, tx..."
                className="soc-input pl-8 w-52 font-mono"
              />
            </div>
            <select
              value={filterType}
              onChange={(e) => setFilterType(e.target.value)}
              aria-label="Filter blockchain records by type"
              className="soc-input w-auto"
            >
              <option value="ALL">All Record Types</option>
              <option value="SECURITY_EVENT">Security Events</option>
              <option value="CRITICAL_ALERT">Critical Alerts</option>
              <option value="ZERO_TRUST_DECISION">Zero Trust Decisions</option>
            </select>
          </div>
        </div>

        {records.length === 0 ? (
          <EmptyState
            icon={Link2}
            title="No blockchain records match your filter"
            description="Adjust your search query or record type filter."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr>
                  <th className="soc-th">Type</th>
                  <th className="soc-th">Record ID</th>
                  <th className="soc-th">Summary</th>
                  <th className="soc-th">Block #</th>
                  <th className="soc-th">Tx Hash</th>
                  <th className="soc-th">Timestamp</th>
                  <th className="soc-th">Status</th>
                  <th className="soc-th text-right">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {records.map((r) => (
                  <tr
                    key={`${r.recordType}-${r.recordId}`}
                    className="hover:bg-slate-50/80 dark:hover:bg-slate-800/40"
                  >
                    <td className="soc-td font-mono text-blue-700 dark:text-blue-400">{r.recordType}</td>
                    <td className="soc-td font-mono font-semibold text-slate-900 dark:text-slate-100">
                      {r.recordId}
                    </td>
                    <td className="soc-td text-slate-600 dark:text-slate-300">{r.summary}</td>
                    <td className="soc-td font-mono text-slate-900 dark:text-slate-100">#{r.blockNumber}</td>
                    <td className="soc-td font-mono text-slate-600 dark:text-slate-400">
                      {r.txHash.slice(0, 16)}...
                    </td>
                    <td className="soc-td font-mono text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      <div>{formatISTDateTime(r.timestamp)}</div>
                      {formatRelativeTime(r.timestamp) && (
                        <div className="text-[10px] font-sans text-slate-400 dark:text-slate-500">
                          {formatRelativeTime(r.timestamp)}
                        </div>
                      )}
                    </td>
                    <td className="soc-td">
                      <StatusBadge status={r.status} />
                    </td>
                    <td className="soc-td text-right">
                      <button
                        type="button"
                        onClick={() => setInspectedRecord(r)}
                        className="soc-btn-secondary py-1 px-2.5"
                      >
                        <Eye className="w-3.5 h-3.5" /> Details
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Transaction Inspection Modal */}
      <Modal
        open={Boolean(inspectedRecord)}
        onClose={() => setInspectedRecord(null)}
        title={inspectedRecord ? `Transaction Inspection: ${inspectedRecord.recordId}` : ''}
        subtitle={
          inspectedRecord
            ? `${inspectedRecord.recordType} • Local EVM Block #${inspectedRecord.blockNumber}`
            : ''
        }
        maxWidth="max-w-2xl"
      >
        {inspectedRecord && (
          <div className="space-y-3 text-xs">
            <div className="flex items-center gap-2">
              <StatusBadge status={inspectedRecord.status} />
              <span className="font-mono text-slate-500 dark:text-slate-400">
                {formatISTDateTime(inspectedRecord.timestamp)}
              </span>
            </div>
            <div className="soc-inset p-3.5">
              <div className="text-[10px] font-semibold uppercase text-slate-400 mb-1">Summary</div>
              <div className="text-slate-900 dark:text-slate-100 font-medium">{inspectedRecord.summary}</div>
            </div>
            <div className="soc-inset p-3.5 font-mono space-y-2 break-all">
              <div>
                <span className="text-slate-400 block text-[10px]">EVM TRANSACTION HASH</span>
                <span className="text-blue-700 dark:text-blue-400">{inspectedRecord.txHash}</span>
              </div>
              {inspectedRecord.hash && (
                <div>
                  <span className="text-slate-400 block text-[10px]">SHA-256 EVENT PAYLOAD HASH</span>
                  <span className="text-emerald-700 dark:text-emerald-400">{inspectedRecord.hash}</span>
                </div>
              )}
              <div>
                <span className="text-slate-400 block text-[10px]">CONTRACT &amp; NETWORK</span>
                <span className="text-slate-800 dark:text-slate-200">
                  {status?.contractAddress} (Local EthereumJS EVM, Chain #{status?.chainId})
                </span>
              </div>
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}
