import React from 'react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  BarChart,
  Bar,
  PieChart,
  Pie,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Cell,
} from 'recharts';
import {
  Activity,
  ShieldAlert,
  AlertOctagon,
  Link2,
  Database,
  Server,
  Cpu,
  Eye,
  Plus,
  ArrowRight,
  CheckCircle2,
  AlertCircle,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useTheme } from '../context/ThemeContext';
import { formatISTDateTime, formatRelativeTime } from '../utils/dateTime';
import { SeverityBadge, StatusBadge } from './SeverityBadge';
import { EmptyState, RiskBar } from './ui/CommonUI';

const SEVERITY_COLORS = {
  LOW: '#10b981',
  MEDIUM: '#f59e0b',
  HIGH: '#f97316',
  CRITICAL: '#e11d48',
};

export default function OverviewTab({ overview, health, onNavigate, onInspectEvent }) {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const { chartPalette } = useTheme();
  if (!overview) {
    return (
      <EmptyState
        icon={Activity}
        title="Overview telemetry unavailable"
        description="Unable to load SOC dashboard metrics from the backend."
      />
    );
  }

  const {
    kpis,
    riskDistribution = [],
    threatCategories = [],
    riskTrend = [],
    recentActivity = [],
    blockchainStatus,
    storage,
  } = overview;

  const cards = [
    {
      label: 'Total Security Events',
      value: kpis.totalEvents,
      sub: `${kpis.successfulLogins ?? 0} normal / ${kpis.failedLogins ?? 0} failed logins`,
      icon: Activity,
      iconBox:
        'bg-blue-50 text-blue-600 border-blue-100 dark:bg-blue-500/15 dark:text-blue-400 dark:border-blue-500/30',
    },
    {
      label: 'Threats Detected',
      value: kpis.detectedThreats,
      sub: `${kpis.suspiciousIps ?? 0} suspicious IPs • ${kpis.unfamiliarDevices ?? 0} unfamiliar devices`,
      icon: ShieldAlert,
      iconBox:
        'bg-amber-50 text-amber-600 border-amber-100 dark:bg-amber-500/15 dark:text-amber-400 dark:border-amber-500/30',
    },
    {
      label: 'Critical Alerts',
      value: kpis.criticalAlerts,
      sub: `${kpis.openAlerts ?? 0} total open alerts • ${kpis.activeRestrictions ?? 0} active restrictions`,
      icon: AlertOctagon,
      iconBox:
        kpis.criticalAlerts > 0
          ? 'bg-rose-50 text-rose-600 border-rose-100 dark:bg-rose-500/15 dark:text-rose-400 dark:border-rose-500/30'
          : 'bg-emerald-50 text-emerald-600 border-emerald-100 dark:bg-emerald-500/15 dark:text-emerald-400 dark:border-emerald-500/30',
    },
    {
      label: 'Blockchain Records',
      value: kpis.totalOnChainEvents ?? 0,
      sub: `${kpis.verifiedOnChain ?? 0} verified events on local EVM`,
      icon: Link2,
      iconBox:
        'bg-slate-100 text-slate-700 border-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:border-slate-700',
    },
  ];

  // Build Normal vs Suspicious comparative trend directly from real chronological events
  const activitySeries = riskTrend.map((pt) => {
    const isSuspicious = pt.severity && pt.severity !== 'LOW';
    return {
      ...pt,
      normalScore: !isSuspicious ? Number(pt.riskScore || 0) : null,
      suspiciousScore: isSuspicious ? Number(pt.riskScore || 0) : null,
      activityType: isSuspicious ? 'Suspicious' : 'Normal',
    };
  });

  const avgRisk = kpis.avgRiskScore ?? 0;
  const riskGaugeData = [
    { name: 'Risk', value: avgRisk },
    { name: 'Headroom', value: Math.max(0, 100 - avgRisk) },
  ];
  const avgColor =
    avgRisk >= 85 ? '#e11d48' : avgRisk >= 60 ? '#f97316' : avgRisk >= 30 ? '#f59e0b' : '#10b981';

  const latestAnchored = recentActivity.find((ev) => ev.blockNumber != null);
  const backendOnline = health?.status === 'ok';
  const dbReady = Boolean(storage?.driver);
  const aiReady = kpis.totalEvents > 0 || backendOnline;
  const evmOnline = Boolean(blockchainStatus?.contractAddress && !blockchainStatus?.error);

  const healthItems = [
    {
      name: 'Backend API',
      status: backendOnline ? 'Operational' : 'Unavailable',
      detail: backendOnline ? 'Express REST + SSE active' : 'Health check pending',
      ok: backendOnline,
      icon: Server,
    },
    {
      name: 'Database',
      status: dbReady ? 'Connected' : 'Unavailable',
      detail: dbReady ? `${storage.driver} (${storage.location})` : 'No adapter detected',
      ok: dbReady,
      icon: Database,
    },
    {
      name: 'AI Detection Engine',
      status: aiReady ? 'Ready' : 'Unavailable',
      detail: 'Python Logistic Regression + XAI',
      ok: aiReady,
      icon: Cpu,
    },
    {
      name: 'Blockchain Service',
      status: evmOnline ? 'Active' : 'Unavailable',
      detail: evmOnline ? `Local EVM (Chain #${blockchainStatus.chainId})` : 'Not initialized',
      ok: evmOnline,
      icon: Link2,
    },
  ];

  return (
    <div className="space-y-6">
      {/* KPI Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        {cards.map((c) => {
          const Icon = c.icon;
          return (
            <div key={c.label} className="soc-card p-5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
                  {c.label}
                </span>
                <div className={`w-8 h-8 rounded-lg border flex items-center justify-center ${c.iconBox}`}>
                  <Icon className="w-4 h-4" />
                </div>
              </div>
              <div className="mt-3 text-2xl font-bold text-slate-900 dark:text-slate-100 tracking-tight tabular-nums">
                {c.value}
              </div>
              <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">{c.sub}</div>
            </div>
          );
        })}
      </div>

      {/* Threat Activity Chart + Severity Distribution */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div className="lg:col-span-7 soc-card p-5">
          <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Threat Activity Over Time
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Normal vs. suspicious security event risk scores across recent telemetry
              </p>
            </div>
            <div className="flex items-center gap-3">
              <div className="hidden sm:flex items-center gap-3 text-[11px] text-slate-500 dark:text-slate-400">
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-2 h-2 rounded-full bg-blue-600" /> Risk Trajectory
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-2 h-2 rounded-full bg-rose-500" /> Suspicious
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="w-2 h-2 rounded-full bg-emerald-500" /> Normal
                </span>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('ai-analysis')}
                className="soc-btn-primary px-3 py-1.5"
              >
                <Plus className="w-3.5 h-3.5" />
                Analyze
              </button>
            </div>
          </div>

          {activitySeries.length === 0 ? (
            <div className="h-60 flex items-center justify-center text-xs text-slate-500 dark:text-slate-400">
              No telemetry events recorded yet.
            </div>
          ) : (
            <div className="h-60">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={activitySeries}>
                  <defs>
                    <linearGradient id="riskFillTheme" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#2563eb" stopOpacity={0.18} />
                      <stop offset="95%" stopColor="#2563eb" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke={chartPalette.grid} vertical={false} />
                  <XAxis
                    dataKey="label"
                    stroke={chartPalette.axis}
                    tick={{ fill: chartPalette.axis, fontSize: 11 }}
                    tickLine={false}
                  />
                  <YAxis
                    domain={[0, 100]}
                    stroke={chartPalette.axis}
                    tick={{ fill: chartPalette.axis, fontSize: 11 }}
                    tickLine={false}
                    axisLine={false}
                  />
                  <Tooltip
                    contentStyle={chartPalette.tooltip}
                    labelFormatter={(label, payload) => {
                      const ts = payload?.[0]?.payload?.timestamp;
                      return ts ? `${label} • ${formatISTDateTime(ts)}` : label;
                    }}
                    formatter={(val, name, props) => {
                      if (name === 'Risk Score') {
                        return [
                          `${val}/100 (${props.payload.activityType} • ${props.payload.classification})`,
                          'AI Risk Score',
                        ];
                      }
                      return [val, name];
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="riskScore"
                    name="Risk Score"
                    stroke="#2563eb"
                    strokeWidth={2}
                    fill="url(#riskFillTheme)"
                    dot={(props) => {
                      const { cx, cy, payload, index } = props;
                      if (cx == null || cy == null) return null;
                      const isSusp = payload.severity !== 'LOW';
                      return (
                        <circle
                          key={`dot-${index}`}
                          cx={cx}
                          cy={cy}
                          r={3.5}
                          fill={isSusp ? '#e11d48' : '#10b981'}
                          stroke="#ffffff"
                          strokeWidth={1.2}
                        />
                      );
                    }}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        {/* Threat Severity Distribution + Mean Risk Gauge */}
        <div className="lg:col-span-5 grid grid-cols-1 sm:grid-cols-2 gap-5">
          <div className="soc-card p-5 flex flex-col justify-between">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Mean Risk Score</h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">Overall threat posture (0–100)</p>
            </div>
            <div className="h-40 relative flex items-center justify-center">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={riskGaugeData}
                    innerRadius={48}
                    outerRadius={66}
                    startAngle={180}
                    endAngle={0}
                    dataKey="value"
                    stroke="none"
                  >
                    <Cell fill={avgColor} />
                    <Cell fill={chartPalette.track} />
                  </Pie>
                </PieChart>
              </ResponsiveContainer>
              <div className="absolute bottom-5 text-center">
                <div className="text-2xl font-bold tabular-nums text-slate-900 dark:text-slate-100">
                  {avgRisk}
                </div>
                <div className="text-[10px] font-medium text-slate-500 dark:text-slate-400 uppercase tracking-wider">
                  Avg Risk
                </div>
              </div>
            </div>
            <div className="grid grid-cols-4 gap-1 text-center text-[10px] border-t border-slate-100 dark:border-slate-800 pt-3">
              {riskDistribution.map((r) => (
                <div key={r.severity}>
                  <div className="text-slate-500 dark:text-slate-400 font-medium">{r.severity}</div>
                  <div className="text-slate-900 dark:text-slate-100 font-semibold text-xs tabular-nums mt-0.5">
                    {r.count}
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="soc-card p-5">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Severity Distribution
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mb-3">
              Critical, High, Medium, Low
            </p>
            <div className="h-52">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={riskDistribution}>
                  <CartesianGrid strokeDasharray="3 3" stroke={chartPalette.grid} vertical={false} />
                  <XAxis
                    dataKey="severity"
                    stroke={chartPalette.axis}
                    tick={{ fill: chartPalette.axis, fontSize: 10 }}
                    tickLine={false}
                  />
                  <YAxis
                    allowDecimals={false}
                    stroke={chartPalette.axis}
                    tick={{ fill: chartPalette.axis, fontSize: 11 }}
                    tickLine={false}
                    axisLine={false}
                  />
                  <Tooltip contentStyle={chartPalette.tooltip} />
                  <Bar dataKey="count" name="Events" radius={[4, 4, 0, 0]}>
                    {riskDistribution.map((entry, idx) => (
                      <Cell key={idx} fill={SEVERITY_COLORS[entry.severity] || '#64748b'} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>
      </div>

      {/* System Health + Blockchain Status + Threat Categories */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* System Health */}
        <div className="lg:col-span-4 soc-card p-5 space-y-3">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">System Health</h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">Core framework services</p>
            </div>
            <span
              className={`px-2 py-0.5 rounded-full text-[11px] font-medium border ${
                backendOnline && dbReady && evmOnline
                  ? 'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-500/15 dark:text-emerald-300 dark:border-emerald-500/30'
                  : 'bg-amber-50 text-amber-700 border-amber-200 dark:bg-amber-500/15 dark:text-amber-300 dark:border-amber-500/30'
              }`}
            >
              {backendOnline && dbReady && evmOnline ? 'Healthy' : 'Degraded'}
            </span>
          </div>

          <div className="space-y-2">
            {healthItems.map((item) => {
              const Icon = item.icon;
              return (
                <div
                  key={item.name}
                  className="soc-inset px-3 py-2.5 flex items-center justify-between gap-2"
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <Icon className="w-4 h-4 text-slate-500 dark:text-slate-400 shrink-0" />
                    <div className="min-w-0">
                      <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                        {item.name}
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                        {item.detail}
                      </div>
                    </div>
                  </div>
                  <span
                    className={`inline-flex items-center gap-1 text-[11px] font-medium shrink-0 ${
                      item.ok
                        ? 'text-emerald-600 dark:text-emerald-400'
                        : 'text-rose-600 dark:text-rose-400'
                    }`}
                  >
                    {item.ok ? (
                      <CheckCircle2 className="w-3.5 h-3.5" />
                    ) : (
                      <AlertCircle className="w-3.5 h-3.5" />
                    )}
                    {item.status}
                  </span>
                </div>
              );
            })}
          </div>
        </div>

        {/* Blockchain Status */}
        <div className="lg:col-span-4 soc-card p-5 flex flex-col justify-between space-y-4">
          <div className="flex items-start justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Blockchain Status
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {blockchainStatus?.contractName || 'SecureXAuditLog'} integrity ledger
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('blockchain')}
              className="inline-flex items-center gap-1 text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline"
            >
              Audit <ArrowRight className="w-3 h-3" />
            </button>
          </div>

          <div className="space-y-2.5 text-xs">
            <div className="soc-inset p-3 flex items-center justify-between gap-2">
              <span className="text-slate-500 dark:text-slate-400">Network Type</span>
              <span className="font-mono font-medium text-slate-900 dark:text-slate-100">
                Local EthereumJS EVM (#{blockchainStatus?.chainId ?? '—'})
              </span>
            </div>
            <div className="soc-inset p-3 flex items-center justify-between gap-2">
              <span className="text-slate-500 dark:text-slate-400">Total Recorded Events</span>
              <span className="font-mono font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                {blockchainStatus?.totalOnChainEvents ?? 0}
              </span>
            </div>
            <div className="soc-inset p-3 flex items-center justify-between gap-2">
              <span className="text-slate-500 dark:text-slate-400">Latest Anchored Block</span>
              <span className="font-mono font-medium text-blue-600 dark:text-blue-400 truncate">
                {latestAnchored
                  ? `#${latestAnchored.blockNumber} (${latestAnchored.id})`
                  : 'No records yet'}
              </span>
            </div>
            <div className="soc-inset p-3 flex items-center justify-between gap-2">
              <span className="text-slate-500 dark:text-slate-400">Verification Status</span>
              <StatusBadge
                status={
                  kpis.verifiedOnChain > 0
                    ? 'VERIFIED_ON_CHAIN'
                    : evmOnline
                    ? 'ACTIVE'
                    : 'NOT_RECORDED'
                }
              />
            </div>
          </div>
        </div>

        {/* Threat Category Breakdown */}
        <div className="lg:col-span-4 soc-card p-5">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Threat Categories
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 mb-3">
            Nearest-centroid classifications
          </p>
          {threatCategories.length === 0 ? (
            <div className="h-52 flex items-center justify-center text-xs text-slate-500 dark:text-slate-400">
              No categorized events available.
            </div>
          ) : (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={threatCategories.slice(0, 6)} layout="vertical" margin={{ left: 4, right: 12 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke={chartPalette.grid} horizontal={false} />
                  <XAxis
                    type="number"
                    allowDecimals={false}
                    stroke={chartPalette.axis}
                    tick={{ fill: chartPalette.axis, fontSize: 11 }}
                    tickLine={false}
                  />
                  <YAxis
                    type="category"
                    dataKey="category"
                    width={130}
                    stroke={chartPalette.axis}
                    tick={{ fill: chartPalette.categoryTick, fontSize: 10 }}
                    tickLine={false}
                  />
                  <Tooltip contentStyle={chartPalette.tooltip} />
                  <Bar dataKey="count" name="Events" fill="#2563eb" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      {/* Recent Security Events Table */}
      <div className="soc-card overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Recent Security Events
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Latest telemetry with AI risk scores, decisions, and on-chain status
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('threat-detection')}
            className="inline-flex items-center gap-1 text-xs text-blue-600 dark:text-blue-400 hover:underline font-medium"
          >
            All Threat Events <ArrowRight className="w-3 h-3" />
          </button>
        </div>

        {recentActivity.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500 dark:text-slate-400">
            No security events recorded yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr>
                  <th className="soc-th">Event ID</th>
                  <th className="soc-th">Timestamp</th>
                  <th className="soc-th">Event Type</th>
                  <th className="soc-th">IP Address</th>
                  <th className="soc-th">Risk Score</th>
                  <th className="soc-th">Severity</th>
                  <th className="soc-th">AI Decision</th>
                  <th className="soc-th text-right">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {recentActivity.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-50/80 dark:hover:bg-slate-800/40 transition-colors">
                    <td className="soc-td font-mono font-semibold text-slate-900 dark:text-slate-100">
                      {ev.id}
                    </td>
                    <td className="soc-td font-mono text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      <div>{formatISTDateTime(ev.timestamp)}</div>
                      {formatRelativeTime(ev.timestamp) && (
                        <div className="text-[10px] font-sans text-slate-400 dark:text-slate-500">
                          {formatRelativeTime(ev.timestamp)}
                        </div>
                      )}
                    </td>
                    <td className="soc-td font-mono text-slate-700 dark:text-slate-300">{ev.eventType}</td>
                    <td className="soc-td font-mono text-slate-800 dark:text-slate-200">{ev.sourceIp}</td>
                    <td className="soc-td">
                      <RiskBar score={ev.riskScore} />
                    </td>
                    <td className="soc-td">
                      <SeverityBadge severity={ev.severity} />
                    </td>
                    <td className="soc-td">
                      <div className="font-medium text-slate-900 dark:text-slate-100">
                        {ev.threatClassification}
                      </div>
                      <div className="text-[11px] font-mono text-blue-600 dark:text-blue-400">
                        ZT: {ev.zeroTrustDecision || 'ALLOW'}
                      </div>
                    </td>
                    <td className="soc-td text-right">
                      <button
                        type="button"
                        onClick={() => onInspectEvent(ev)}
                        className="soc-btn-secondary py-1 px-2.5"
                      >
                        <Eye className="w-3.5 h-3.5" /> View
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
