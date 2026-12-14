import React, { useState } from 'react';
import { Laptop, ShieldCheck, Search, Play, CheckCircle2 } from 'lucide-react';
import { apiRequest } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { StatusBadge } from './SeverityBadge';

export default function ZeroTrustDevicesTab({ devices = [], decisions = [], onRefresh }) {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const [search, setSearch] = useState('');
  const [decisionFilter, setDecisionFilter] = useState('ALL');
  const [busyId, setBusyId] = useState(null);
  const [evalForm, setEvalForm] = useState({
    username: user?.email || '',
    sourceIp: '198.51.100.77',
    forceUnknownDevice: true,
    failed_login_attempts: 4,
    login_frequency_per_min: 14,
    unusual_hour_or_geo_score: 0.72,
  });
  const [evalResult, setEvalResult] = useState(null);
  const [evaluating, setEvaluating] = useState(false);
  const [error, setError] = useState('');

  const filteredDevices = devices.filter(
    (d) =>
      !search ||
      d.deviceId.toLowerCase().includes(search.toLowerCase()) ||
      d.label.toLowerCase().includes(search.toLowerCase())
  );

  const filteredDecisions = decisions.filter(
    (z) => decisionFilter === 'ALL' || z.decision === decisionFilter
  );

  async function trustDevice(deviceId) {
    setBusyId(deviceId);
    setError('');
    try {
      await apiRequest(`/devices/${deviceId}/trust`, { method: 'POST' });
      if (onRefresh) await onRefresh();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusyId(null);
    }
  }

  async function runEvaluation(e) {
    e.preventDefault();
    setEvaluating(true);
    setError('');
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
      if (onRefresh) await onRefresh();
    } catch (err) {
      setError(err.message);
    } finally {
      setEvaluating(false);
    }
  }

  return (
    <div className="space-y-6">
      {error && (
        <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/40 text-xs text-rose-300">
          {error}
        </div>
      )}

      {/* Interactive Zero Trust Evaluator */}
      <div className="p-5 rounded-xl bg-slate-900/80 border border-slate-800 space-y-4">
        <div className="flex items-center gap-2">
          <ShieldCheck className="w-5 h-5 text-cyan-400" />
          <div>
            <h3 className="text-sm font-semibold text-white">Zero Trust Access Control Evaluator</h3>
            <p className="text-xs text-slate-400">
              Evaluates user identity, device reputation, IP history, and AI risk score → ALLOW, CHALLENGE, or DENY
            </p>
          </div>
        </div>

        <form onSubmit={runEvaluation} className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3 items-end text-xs">
          <div>
            <label className="block text-slate-400 mb-1">User Email</label>
            <input
              type="text"
              value={evalForm.username}
              onChange={(e) => setEvalForm({ ...evalForm, username: e.target.value })}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-white font-mono"
            />
          </div>
          <div>
            <label className="block text-slate-400 mb-1">Source IP</label>
            <input
              type="text"
              value={evalForm.sourceIp}
              onChange={(e) => setEvalForm({ ...evalForm, sourceIp: e.target.value })}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-white font-mono"
            />
          </div>
          <div>
            <label className="block text-slate-400 mb-1">Failed Logins</label>
            <input
              type="number"
              min="0"
              value={evalForm.failed_login_attempts}
              onChange={(e) => setEvalForm({ ...evalForm, failed_login_attempts: e.target.value })}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-white font-mono"
            />
          </div>
          <div>
            <label className="block text-slate-400 mb-1">Unusual Geo/Time</label>
            <input
              type="number"
              min="0"
              max="1"
              step="0.05"
              value={evalForm.unusual_hour_or_geo_score}
              onChange={(e) => setEvalForm({ ...evalForm, unusual_hour_or_geo_score: e.target.value })}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-white font-mono"
            />
          </div>
          <label className="flex items-center gap-2 px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={evalForm.forceUnknownDevice}
              onChange={(e) => setEvalForm({ ...evalForm, forceUnknownDevice: e.target.checked })}
            />
            Unknown Device
          </label>
          <button
            type="submit"
            disabled={evaluating}
            className="py-2 px-4 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-semibold inline-flex items-center justify-center gap-1.5"
          >
            <Play className="w-3.5 h-3.5" />
            {evaluating ? 'Evaluating...' : 'Evaluate'}
          </button>
        </form>

        {evalResult && (
          <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 text-xs flex flex-wrap items-center justify-between gap-3">
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <StatusBadge status={evalResult.decision.decision} />
                <span className="font-semibold text-white">{evalResult.decision.reason}</span>
              </div>
              <div className="font-mono text-slate-400">
                Device: {evalResult.device.deviceId} ({evalResult.device.reputation}) • AI Risk: {evalResult.event.riskScore}
              </div>
            </div>
            {evalResult.decision.txHash && (
              <span className="font-mono text-[11px] text-indigo-300">
                EVM Tx: {evalResult.decision.txHash.slice(0, 16)}...
              </span>
            )}
          </div>
        )}
      </div>

      {/* Recognized & Unfamiliar Devices */}
      <div className="rounded-xl bg-slate-900/80 border border-slate-800 overflow-hidden">
        <div className="p-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <Laptop className="w-4 h-4 text-cyan-400" />
            <span>Device Fingerprint Registry ({filteredDevices.length})</span>
          </div>
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search device ID or OS..."
              className="pl-8 pr-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-white font-mono"
            />
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-950/70 text-[11px] uppercase text-slate-400">
                <th className="py-3 px-4">Device Identifier</th>
                <th className="py-3 px-4">Client Label</th>
                <th className="py-3 px-4">Events / Suspicious</th>
                <th className="py-3 px-4">Max Risk</th>
                <th className="py-3 px-4">Reputation</th>
                <th className="py-3 px-4">Recognized</th>
                <th className="py-3 px-4 text-right">Controls</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {filteredDevices.map((d) => (
                <tr key={d.deviceId} className="hover:bg-slate-800/35">
                  <td className="py-3 px-4 font-mono text-white">{d.deviceId}</td>
                  <td className="py-3 px-4 text-slate-200">{d.label}</td>
                  <td className="py-3 px-4 font-mono text-slate-300">
                    {d.eventCount} / <span className="text-amber-300">{d.suspiciousCount}</span>
                  </td>
                  <td className="py-3 px-4 font-mono font-bold text-white">{d.maxRiskScore}</td>
                  <td className="py-3 px-4">
                    <StatusBadge status={d.reputation} />
                  </td>
                  <td className="py-3 px-4 font-mono">
                    {d.recognized ? (
                      <span className="text-emerald-400">YES</span>
                    ) : (
                      <span className="text-amber-300">UNFAMILIAR</span>
                    )}
                  </td>
                  <td className="py-3 px-4 text-right">
                    {isAdmin && d.reputation !== 'TRUSTED' && (
                      <button
                        type="button"
                        disabled={busyId === d.deviceId}
                        onClick={() => trustDevice(d.deviceId)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-emerald-500/15 border border-emerald-500/30 text-emerald-300"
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
      </div>

      {/* Zero Trust Decisions History */}
      <div className="rounded-xl bg-slate-900/80 border border-slate-800 overflow-hidden">
        <div className="p-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <h3 className="text-sm font-semibold text-white">Zero Trust Access Decisions ({filteredDecisions.length})</h3>
          <div className="flex gap-1.5">
            {['ALL', 'ALLOW', 'CHALLENGE', 'DENY'].map((dec) => (
              <button
                key={dec}
                type="button"
                onClick={() => setDecisionFilter(dec)}
                className={`px-2.5 py-1 rounded-lg text-xs font-semibold border ${
                  decisionFilter === dec
                    ? 'bg-cyan-500 text-slate-950 border-cyan-400'
                    : 'bg-slate-950 text-slate-400 border-slate-800'
                }`}
              >
                {dec}
              </button>
            ))}
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-950/70 text-[11px] uppercase text-slate-400">
                <th className="py-3 px-4">Decision</th>
                <th className="py-3 px-4">User / IP / Device</th>
                <th className="py-3 px-4">Risk</th>
                <th className="py-3 px-4">Rationale</th>
                <th className="py-3 px-4">EVM Anchor</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {filteredDecisions.map((z) => (
                <tr key={z.id} className="hover:bg-slate-800/35">
                  <td className="py-3 px-4">
                    <StatusBadge status={z.decision} />
                  </td>
                  <td className="py-3 px-4 font-mono">
                    <div className="text-white">{z.username || 'anonymous'}</div>
                    <div className="text-[11px] text-slate-400">
                      {z.sourceIp} • {z.deviceId}
                    </div>
                  </td>
                  <td className="py-3 px-4 font-mono font-bold text-white">{z.riskScore}</td>
                  <td className="py-3 px-4 text-slate-300 max-w-md">{z.reason}</td>
                  <td className="py-3 px-4 font-mono text-indigo-300">
                    {z.txHash ? `${z.txHash.slice(0, 12)}... (#${z.blockNumber})` : '—'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
