import React, { useMemo } from 'react';
import { Brain, TrendingUp, TrendingDown, Info } from 'lucide-react';
import { formatISTDateTime } from '../utils/dateTime';
import { SeverityBadge, StatusBadge } from './SeverityBadge';
import { EmptyState, RiskBar } from './ui/CommonUI';
import XaiBreakdown from './XaiBreakdown';

export default function XaiExplanationTab({ events = [], selectedEvent, onSelectEvent }) {
  const activeEvent = useMemo(() => {
    if (selectedEvent && selectedEvent.explanation) return selectedEvent;
    return events.find((e) => e.explanation) || events[0] || null;
  }, [events, selectedEvent]);

  if (!activeEvent) {
    return (
      <EmptyState
        icon={Brain}
        title="No events available for XAI inspection"
        description="Ingest or trigger a security event first to inspect Logistic Regression feature contributions."
      />
    );
  }

  const factors = activeEvent.explanation?.feature_contributions || [];
  const increasing = factors
    .filter((f) => Number(f.logit_contribution) > 0)
    .sort((a, b) => Number(b.logit_contribution) - Number(a.logit_contribution));
  const decreasing = factors
    .filter((f) => Number(f.logit_contribution) <= 0)
    .sort((a, b) => Number(a.logit_contribution) - Number(b.logit_contribution));

  return (
    <div className="space-y-6">
      {/* Event Selector Header */}
      <div className="soc-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-lg bg-blue-50 dark:bg-blue-500/15 border border-blue-100 dark:border-blue-500/30 flex items-center justify-center">
              <Brain className="w-4 h-4 text-blue-600 dark:text-blue-400" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Explainable AI (XAI) Attribution Inspector
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Exact standardized Logistic Regression feature contributions from the Python AI engine
              </p>
            </div>
          </div>

          <select
            value={activeEvent.id}
            onChange={(e) => {
              const found = events.find((ev) => ev.id === e.target.value);
              if (found && onSelectEvent) onSelectEvent(found);
            }}
            aria-label="Select event for XAI explanation"
            className="soc-input w-full sm:w-96 font-mono"
          >
            {events.map((ev) => (
              <option key={ev.id} value={ev.id}>
                {ev.id} — {ev.threatClassification} (Risk {ev.riskScore}, {ev.sourceIp})
              </option>
            ))}
          </select>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          <div className="soc-inset p-3">
            <div className="text-[11px] text-slate-500 dark:text-slate-400">Classification</div>
            <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 mt-1">
              {activeEvent.threatClassification}
            </div>
          </div>
          <div className="soc-inset p-3">
            <div className="text-[11px] text-slate-500 dark:text-slate-400">Risk Score (0–100)</div>
            <div className="mt-1.5">
              <RiskBar score={activeEvent.riskScore} />
            </div>
          </div>
          <div className="soc-inset p-3">
            <div className="text-[11px] text-slate-500 dark:text-slate-400">Severity &amp; Decision</div>
            <div className="flex items-center gap-1.5 mt-1">
              <SeverityBadge severity={activeEvent.severity} />
              <StatusBadge status={activeEvent.zeroTrustDecision || 'ALLOW'} />
            </div>
          </div>
          <div className="soc-inset p-3">
            <div className="text-[11px] text-slate-500 dark:text-slate-400">Source IP, Account &amp; Time (IST)</div>
            <div className="text-xs font-mono text-slate-800 dark:text-slate-200 mt-1 truncate">
              {activeEvent.sourceIp} • {activeEvent.username}
            </div>
            <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 mt-0.5">
              {formatISTDateTime(activeEvent.timestamp)}
            </div>
          </div>
        </div>
      </div>

      {/* Increasing vs Decreasing Risk Factors */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="soc-card p-5 space-y-3">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-rose-600 dark:text-rose-400">
            <TrendingUp className="w-4 h-4" />
            Factors Increasing Risk ({increasing.length})
          </div>
          {increasing.length === 0 ? (
            <p className="text-xs text-slate-500 dark:text-slate-400 py-4">
              No features pushed the log-odds risk above baseline for this event.
            </p>
          ) : (
            <div className="space-y-2">
              {increasing.map((f) => (
                <div
                  key={f.feature}
                  className="soc-inset px-3 py-2.5 flex items-center justify-between gap-2 text-xs"
                >
                  <div className="min-w-0">
                    <div className="font-medium text-slate-900 dark:text-slate-100 truncate">{f.label}</div>
                    <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                      Observed {f.observed_value} vs mean {f.baseline_mean} (z={f.z_score > 0 ? `+${f.z_score}` : f.z_score})
                    </div>
                  </div>
                  <div className="text-right font-mono shrink-0">
                    <div className="font-semibold text-rose-600 dark:text-rose-400">
                      +{f.logit_contribution}
                    </div>
                    <div className="text-[10px] text-slate-500 dark:text-slate-400">{f.risk_share_pct}% share</div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="soc-card p-5 space-y-3">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-emerald-600 dark:text-emerald-400">
            <TrendingDown className="w-4 h-4" />
            Factors Decreasing / Mitigating Risk ({decreasing.length})
          </div>
          {decreasing.length === 0 ? (
            <p className="text-xs text-slate-500 dark:text-slate-400 py-4">
              No features reduced risk for this event.
            </p>
          ) : (
            <div className="space-y-2">
              {decreasing.map((f) => (
                <div
                  key={f.feature}
                  className="soc-inset px-3 py-2.5 flex items-center justify-between gap-2 text-xs"
                >
                  <div className="min-w-0">
                    <div className="font-medium text-slate-900 dark:text-slate-100 truncate">{f.label}</div>
                    <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                      Observed {f.observed_value} vs mean {f.baseline_mean} (z={f.z_score > 0 ? `+${f.z_score}` : f.z_score})
                    </div>
                  </div>
                  <div className="text-right font-mono shrink-0">
                    <div className="font-semibold text-emerald-600 dark:text-emerald-400">
                      {f.logit_contribution}
                    </div>
                    <div className="text-[10px] text-slate-500 dark:text-slate-400">{f.risk_share_pct}% share</div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Exact Methodology Transparency Notice */}
      <div className="p-3.5 rounded-xl bg-blue-50/70 dark:bg-blue-500/10 border border-blue-200/80 dark:border-blue-500/30 flex items-start gap-2.5 text-xs text-blue-900 dark:text-blue-200">
        <Info className="w-4 h-4 text-blue-600 dark:text-blue-400 shrink-0 mt-0.5" />
        <span>
          <strong>Attribution Method:</strong> Each risk score is computed by passing the sum of standardized
          feature log-odds contributions (<code className="font-mono">w_i × (x_i - μ_i) / σ_i</code>) plus the
          model bias through the logistic sigmoid function. This view reflects exact model math from{' '}
          <code className="font-mono">ai-engine/detector.py</code>—not post-hoc SHAP or LIME approximations.
        </span>
      </div>

      <XaiBreakdown event={activeEvent} />
    </div>
  );
}
