import React, { useEffect, useState } from 'react';
import { Cloud, Play, Power, Info } from 'lucide-react';
import { apiRequest } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { formatISTDateTime } from '../utils/dateTime';
import { SeverityBadge, StatusBadge } from './SeverityBadge';

export default function CloudIntegrationsTab({ onRefresh }) {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const [integrations, setIntegrations] = useState([]);
  const [samples, setSamples] = useState({});
  const [selectedProvider, setSelectedProvider] = useState('aws_cloudtrail');
  const [payloadText, setPayloadText] = useState('');
  const [loading, setLoading] = useState(true);
  const [ingesting, setIngesting] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');

  async function loadCloud() {
    setLoading(true);
    try {
      const [intRes, sampRes] = await Promise.all([
        apiRequest('/cloud/integrations'),
        apiRequest('/cloud/samples'),
      ]);
      setIntegrations(intRes.integrations);
      setSamples(sampRes.samples);
      if (!payloadText && sampRes.samples.aws_cloudtrail) {
        setPayloadText(JSON.stringify(sampRes.samples.aws_cloudtrail, null, 2));
      }
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadCloud();
  }, []);

  function selectProvider(provider) {
    setSelectedProvider(provider);
    setError('');
    setResult(null);
    if (samples[provider]) {
      setPayloadText(JSON.stringify(samples[provider], null, 2));
    }
  }

  async function toggleIntegration(item) {
    setError('');
    try {
      await apiRequest(`/cloud/integrations/${item.provider}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled: !item.enabled }),
      });
      await loadCloud();
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleIngest(e) {
    e.preventDefault();
    setIngesting(true);
    setError('');
    setResult(null);
    try {
      const parsed = JSON.parse(payloadText);
      const res = await apiRequest(`/cloud/ingest/${selectedProvider}`, {
        method: 'POST',
        body: JSON.stringify(parsed),
      });
      setResult(res);
      await loadCloud();
      if (onRefresh) await onRefresh();
    } catch (err) {
      setError(err.message);
    } finally {
      setIngesting(false);
    }
  }

  if (loading) {
    return (
      <div className="soc-card p-8 text-center text-xs text-slate-500 dark:text-slate-400">
        Loading cloud adapters...
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="p-4 rounded-xl bg-amber-50 dark:bg-amber-500/10 border border-amber-200 dark:border-amber-500/30 text-xs text-amber-800 dark:text-amber-200 flex items-start gap-2.5">
        <Info className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
        <span>
          <strong>Cloud Adapter Status:</strong> Authenticated ingestion adapters for AWS CloudTrail, Microsoft Azure
          Activity Logs, and Google Cloud Audit Logs are active and tested with standardized sample payloads. Live
          external cloud accounts require configuring provider log-forwarding credentials.
        </span>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 text-xs text-rose-700 dark:text-rose-300">
          {error}
        </div>
      )}

      {/* Provider Cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {integrations.map((item) => (
          <div key={item.provider} className="soc-card p-4 space-y-3">
            <div className="flex items-start justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <div className="w-8 h-8 rounded-lg bg-blue-50 dark:bg-blue-500/15 border border-blue-100 dark:border-blue-500/30 flex items-center justify-center">
                  <Cloud className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    {item.displayName}
                  </h3>
                  <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                    {item.accountOrProjectId}
                  </div>
                </div>
              </div>
              {isAdmin && (
                <button
                  type="button"
                  onClick={() => toggleIntegration(item)}
                  className={`p-1.5 rounded-lg border transition-colors ${
                    item.enabled
                      ? 'bg-emerald-50 dark:bg-emerald-500/15 border-emerald-200 dark:border-emerald-500/30 text-emerald-700 dark:text-emerald-300'
                      : 'bg-slate-50 dark:bg-slate-900 border-slate-200 dark:border-slate-700 text-slate-400'
                  }`}
                  title={item.enabled ? 'Disable Adapter' : 'Enable Adapter'}
                >
                  <Power className="w-4 h-4" />
                </button>
              )}
            </div>

            <div className="soc-inset text-[11px] font-mono text-slate-700 dark:text-slate-300 px-2.5 py-2 truncate">
              POST {item.endpointPath}
            </div>

            <div className="flex items-center justify-between text-xs">
              <div className="text-slate-500 dark:text-slate-400">
                <div>
                  Ingested: <strong className="text-slate-900 dark:text-slate-100 font-mono">{item.ingestedCount}</strong>
                </div>
                {item.lastIngestedAt && (
                  <div className="text-[10px] font-mono text-slate-400 dark:text-slate-500">
                    Last: {formatISTDateTime(item.lastIngestedAt)}
                  </div>
                )}
              </div>
              <button
                type="button"
                onClick={() => selectProvider(item.provider)}
                className={
                  selectedProvider === item.provider ? 'soc-btn-primary py-1 px-3' : 'soc-btn-secondary py-1 px-3'
                }
              >
                Test Sample
              </button>
            </div>
          </div>
        ))}
      </div>

      {/* Interactive Cloud Ingestion Tester */}
      <div className="soc-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Standardized Cloud Event Ingestion ({selectedProvider})
          </h3>
          <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
            Endpoint: /api/cloud/ingest/{selectedProvider}
          </span>
        </div>

        <form onSubmit={handleIngest} className="space-y-3">
          <textarea
            rows={10}
            value={payloadText}
            onChange={(e) => setPayloadText(e.target.value)}
            className="soc-input p-3 font-mono"
          />
          {isAdmin ? (
            <button type="submit" disabled={ingesting} className="soc-btn-primary">
              <Play className="w-3.5 h-3.5" />
              {ingesting ? 'Normalizing & Analyzing...' : 'Ingest Cloud Event'}
            </button>
          ) : (
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              View-only mode: administrator privileges are required to toggle adapters or ingest organization cloud logs.
            </p>
          )}
        </form>

        {result?.normalizedEvent && (
          <div className="soc-inset p-4 space-y-2 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-semibold text-slate-900 dark:text-slate-100">
                {result.normalizedEvent.scenario}
              </span>
              <SeverityBadge severity={result.normalizedEvent.severity} />
              <StatusBadge status={result.normalizedEvent.zeroTrustDecision} />
              <StatusBadge status={result.normalizedEvent.blockchainStatus} />
            </div>
            <p className="text-slate-600 dark:text-slate-300">{result.normalizedEvent.explanation?.summary}</p>
            <div className="font-mono text-[11px] text-blue-700 dark:text-blue-400 truncate">
              Event ID: {result.normalizedEvent.id}
              {result.normalizedEvent.timestamp ? ` • ${formatISTDateTime(result.normalizedEvent.timestamp)}` : ''} • Tx:{' '}
              {result.normalizedEvent.txHash}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
