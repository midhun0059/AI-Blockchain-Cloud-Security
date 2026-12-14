import React from 'react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  Cell,
  ReferenceLine,
} from 'recharts';
import { Brain, Info } from 'lucide-react';
import { useTheme } from '../context/ThemeContext';

export default function XaiBreakdown({ event }) {
  const { chartPalette } = useTheme();
  if (!event || !event.explanation) return null;

  const { explanation } = event;
  const factors = explanation.feature_contributions || [];
  const chartData = factors.map((f) => ({
    name: f.label,
    contribution: f.logit_contribution,
    observed: f.observed_value,
    baseline: f.baseline_mean,
    zScore: f.z_score,
    weight: f.model_weight,
    share: f.risk_share_pct,
  }));

  return (
    <div className="space-y-4">
      <div className="soc-inset p-4">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-1.5">
          <div className="flex items-center gap-2 text-blue-700 dark:text-blue-400 text-xs font-semibold uppercase tracking-wider">
            <Brain className="w-4 h-4" />
            Explainable AI Detection Rationale
          </div>
          <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
            {explanation.method}
          </span>
        </div>
        <p className="text-sm text-slate-800 dark:text-slate-200 leading-relaxed">{explanation.summary}</p>
        <div className="mt-2.5 flex flex-wrap gap-4 text-[11px] font-mono text-slate-600 dark:text-slate-400">
          <span>
            Risk Score: <strong className="text-slate-900 dark:text-slate-100">{event.riskScore}/100</strong>
          </span>
          <span>
            Model Confidence:{' '}
            <strong className="text-blue-700 dark:text-blue-400">
              {Math.round((event.confidence || 0) * 100)}%
            </strong>
          </span>
          <span>
            Log-Odds Total:{' '}
            <strong className="text-slate-900 dark:text-slate-100">{explanation.total_logit}</strong> (bias{' '}
            {explanation.logit_bias})
          </span>
        </div>
      </div>

      <div className="soc-card p-4">
        <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400 mb-3">
          Model Feature Log-Odds Contributions (w_i × z_i)
        </h4>
        <div className="h-60 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={chartData} layout="vertical" margin={{ top: 4, right: 20, left: 10, bottom: 4 }}>
              <XAxis type="number" stroke={chartPalette.axis} tick={{ fill: chartPalette.axis, fontSize: 11 }} />
              <YAxis
                type="category"
                dataKey="name"
                width={175}
                stroke={chartPalette.axis}
                tick={{ fill: chartPalette.categoryTick, fontSize: 11 }}
              />
              <Tooltip
                contentStyle={chartPalette.tooltip}
                formatter={(value, _name, props) => [
                  `${value > 0 ? '+' : ''}${value} log-odds (observed: ${props.payload.observed}, mean: ${props.payload.baseline}, z=${props.payload.zScore})`,
                  'Model Factor',
                ]}
              />
              <ReferenceLine x={0} stroke={chartPalette.refLine} />
              <Bar dataKey="contribution" radius={[0, 4, 4, 0]}>
                {chartData.map((entry, idx) => (
                  <Cell
                    key={`cell-${idx}`}
                    fill={entry.contribution > 0 ? '#e11d48' : entry.contribution < 0 ? '#10b981' : '#94a3b8'}
                  />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Transparent Feature Table */}
      <div className="soc-card overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead>
            <tr>
              <th className="soc-th py-2.5 px-3">Feature</th>
              <th className="soc-th py-2.5 px-3">Observed</th>
              <th className="soc-th py-2.5 px-3">Train Mean</th>
              <th className="soc-th py-2.5 px-3">Z-Score</th>
              <th className="soc-th py-2.5 px-3">Weight</th>
              <th className="soc-th py-2.5 px-3">Log-Odds</th>
              <th className="soc-th py-2.5 px-3">Risk Share</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 font-mono">
            {factors.map((f) => (
              <tr key={f.feature} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                <td className="py-2 px-3 font-sans font-medium text-slate-800 dark:text-slate-200">{f.label}</td>
                <td className="py-2 px-3 text-slate-900 dark:text-slate-100">{f.observed_value}</td>
                <td className="py-2 px-3 text-slate-500 dark:text-slate-400">{f.baseline_mean}</td>
                <td
                  className={`py-2 px-3 ${
                    f.z_score > 1 ? 'text-rose-600 dark:text-rose-400 font-semibold' : 'text-slate-600 dark:text-slate-300'
                  }`}
                >
                  {f.z_score > 0 ? '+' : ''}{f.z_score}
                </td>
                <td className="py-2 px-3 text-slate-500 dark:text-slate-400">{f.model_weight}</td>
                <td
                  className={`py-2 px-3 font-semibold ${
                    f.logit_contribution > 0.1
                      ? 'text-rose-600 dark:text-rose-400'
                      : f.logit_contribution < -0.1
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : 'text-slate-500 dark:text-slate-400'
                  }`}
                >
                  {f.logit_contribution > 0 ? '+' : ''}{f.logit_contribution}
                </td>
                <td className="py-2 px-3 text-blue-700 dark:text-blue-400 font-semibold">{f.risk_share_pct}%</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="soc-inset p-3 flex items-center gap-2 text-[11px] text-slate-600 dark:text-slate-400">
        <Info className="w-4 h-4 text-blue-600 dark:text-blue-400 shrink-0" />
        <span>
          Exact linear attribution from the trained Python Logistic Regression weights and standardized feature values (not SHAP or LIME approximations).
        </span>
      </div>
    </div>
  );
}
