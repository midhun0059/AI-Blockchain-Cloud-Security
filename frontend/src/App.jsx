import React, { useCallback, useEffect, useState } from 'react';
import {
  LayoutDashboard,
  ShieldAlert,
  Cpu,
  Brain,
  ShieldCheck,
  Globe,
  Bell,
  Link2,
  Upload,
  Cloud,
  Settings,
  FileCheck2,
  SlidersHorizontal,
  LogOut,
  Menu,
  X,
  RefreshCw,
  Radio,
  Search,
  PanelLeftClose,
  PanelLeftOpen,
  ChevronRight,
} from 'lucide-react';
import { AuthProvider, useAuth } from './context/AuthContext';
import { ThemeProvider } from './context/ThemeContext';
import { apiRequest, getToken } from './api/client';
import { formatISTDateTime, formatRelativeTime } from './utils/dateTime';
import BrandLogo from './components/BrandLogo';
import AuthPage from './components/AuthPage';
import OverviewTab from './components/OverviewTab';
import ThreatDetectionTab from './components/ThreatDetectionTab';
import ThreatAnalyzer from './components/ThreatAnalyzer';
import XaiExplanationTab from './components/XaiExplanationTab';
import AdaptiveSecurityTab from './components/AdaptiveSecurityTab';
import IpMonitoringTab from './components/IpMonitoringTab';
import AlertsTab from './components/AlertsTab';
import BlockchainVerificationTab from './components/BlockchainVerificationTab';
import FileUploadsTab from './components/FileUploadsTab';
import CloudIntegrationsTab from './components/CloudIntegrationsTab';
import AuditHistoryTab from './components/AuditHistoryTab';
import AdminTab from './components/AdminTab';
import SettingsTab from './components/SettingsTab';
import { SeverityBadge } from './components/SeverityBadge';

const OFFICIAL_TITLE =
  'AI & Blockchain-Enabled Adaptive Security Framework for Secure Cloud Applications';

function SocDashboard() {
  const { user, storageMeta, logout } = useAuth();
  const isAdmin = user?.role === 'admin';
  const [activeTab, setActiveTab] = useState(() => {
    const p = window.location.pathname.replace(/\/+$/, '');
    if (p === '/admin') return 'admin';
    return 'overview';
  });
  const [sidebarCollapsed, setSidebarCollapsed] = useState(() => {
    try {
      return localStorage.getItem('securex_sidebar_collapsed') === 'true';
    } catch {
      return false;
    }
  });
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [globalSearch, setGlobalSearch] = useState('');

  const [health, setHealth] = useState(null);
  const [overview, setOverview] = useState(null);
  const [events, setEvents] = useState([]);
  const [ips, setIps] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [devices, setDevices] = useState([]);
  const [decisions, setDecisions] = useState([]);
  const [uploads, setUploads] = useState([]);
  const [selectedEvent, setSelectedEvent] = useState(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [loadError, setLoadError] = useState('');
  const [sseConnected, setSseConnected] = useState(false);

  const loadAll = useCallback(async () => {
    setRefreshing(true);
    setLoadError('');
    try {
      const [hl, ov, evRes, ipRes, alRes, devRes, ztRes, upRes] = await Promise.all([
        apiRequest('/health').catch(() => null),
        apiRequest('/dashboard/overview'),
        apiRequest('/events?limit=150'),
        apiRequest('/ips'),
        apiRequest('/alerts?limit=150'),
        apiRequest('/devices'),
        apiRequest('/zerotrust/decisions?limit=100'),
        apiRequest('/uploads?limit=100'),
      ]);
      setHealth(hl);
      setOverview(ov);
      setEvents(evRes.events);
      setIps(ipRes.ips);
      setAlerts(alRes.alerts);
      setDevices(devRes.devices);
      setDecisions(ztRes.decisions);
      setUploads(upRes.uploads);
    } catch (err) {
      setLoadError(err.message || 'Failed to load telemetry from backend.');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [isAdmin]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  useEffect(() => {
    const currentPath = window.location.pathname.replace(/\/+$/, '') || '/';
    if (activeTab === 'admin' && user?.role === 'admin' && currentPath !== '/admin') {
      window.history.replaceState(null, '', '/admin');
    } else if (activeTab !== 'admin' && currentPath === '/admin') {
      window.history.replaceState(null, '', '/');
    }
  }, [activeTab, user?.role]);

  useEffect(() => {
    const token = getToken();
    if (!token) return undefined;
    const es = new EventSource(`/api/stream?token=${encodeURIComponent(token)}`);
    es.addEventListener('connected', () => setSseConnected(true));
    es.addEventListener('security_update', () => {
      loadAll();
    });
    es.onerror = () => {
      setSseConnected(false);
    };
    return () => {
      es.close();
      setSseConnected(false);
    };
  }, [loadAll]);

  function toggleSidebarCollapse() {
    setSidebarCollapsed((prev) => {
      const next = !prev;
      try {
        localStorage.setItem('securex_sidebar_collapsed', String(next));
      } catch {
        // Ignore storage error
      }
      return next;
    });
  }

  const openAlerts = alerts.filter((a) => a.status === 'OPEN');

  const navSections = [
    {
      heading: 'SOC & Detection',
      items: [
        { id: 'overview', label: 'Overview', section: 'SOC & Detection', icon: LayoutDashboard },
        { id: 'threat-detection', label: 'Threat Detection', section: 'SOC & Detection', icon: ShieldAlert },
        { id: 'ai-analysis', label: 'AI Analysis', section: 'SOC & Detection', icon: Cpu },
        { id: 'xai', label: 'XAI Explanations', section: 'SOC & Detection', icon: Brain },
      ],
    },
    {
      heading: 'Response & Telemetry',
      items: [
        { id: 'adaptive', label: 'Adaptive Security', section: 'Response & Telemetry', icon: ShieldCheck },
        { id: 'ips', label: 'IP Monitoring', section: 'Response & Telemetry', icon: Globe },
        {
          id: 'alerts',
          label: 'Security Alerts',
          section: 'Response & Telemetry',
          icon: Bell,
          badge: openAlerts.length,
        },
        { id: 'uploads', label: 'File Upload Security', section: 'Response & Telemetry', icon: Upload },
        { id: 'cloud', label: 'Cloud Integrations', section: 'Response & Telemetry', icon: Cloud },
      ],
    },
    {
      heading: 'Governance & Audit',
      items: [
        { id: 'blockchain', label: 'Blockchain Audit', section: 'Governance & Audit', icon: Link2 },
        { id: 'audit-history', label: 'Audit History', section: 'Governance & Audit', icon: FileCheck2 },
        ...(isAdmin
          ? [{ id: 'admin', label: 'Admin Panel', section: 'Governance & Audit', icon: Settings }]
          : []),
        { id: 'settings', label: 'Settings', section: 'Governance & Audit', icon: SlidersHorizontal },
      ],
    },
  ];

  const allNavItems = navSections.flatMap((s) => s.items);
  const currentNav = allNavItems.find((n) => n.id === activeTab) || allNavItems[0];

  function handleInspectEvent(ev) {
    setSelectedEvent(ev);
    setActiveTab('threat-detection');
  }

  function handleExplainEvent(ev) {
    setSelectedEvent(ev);
    setActiveTab('xai');
  }

  function handleGlobalSearchSubmit(e) {
    e.preventDefault();
    if (!['threat-detection', 'ips', 'alerts', 'blockchain', 'audit-history'].includes(activeTab)) {
      setActiveTab('threat-detection');
    }
  }

  function renderNavList(collapsed, onSelect) {
    return (
      <div className="space-y-5">
        {navSections.map((section) => (
          <div key={section.heading}>
            {!collapsed && (
              <div className="px-3 mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400 dark:text-slate-500">
                {section.heading}
              </div>
            )}
            <div className="space-y-0.5">
              {section.items.map((item) => {
                const Icon = item.icon;
                const active = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    title={collapsed ? item.label : undefined}
                    onClick={() => {
                      setActiveTab(item.id);
                      if (onSelect) onSelect();
                    }}
                    className={`w-full flex items-center ${
                      collapsed ? 'justify-center px-2 py-2.5' : 'justify-between px-3 py-2'
                    } rounded-lg text-xs font-medium transition-colors ${
                      active
                        ? 'bg-blue-50 dark:bg-blue-500/15 text-blue-700 dark:text-blue-300 border border-blue-200/80 dark:border-blue-500/30'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100/70 dark:hover:bg-slate-800/70 border border-transparent'
                    }`}
                  >
                    <span className="flex items-center gap-2.5 min-w-0">
                      <Icon
                        className={`w-4 h-4 shrink-0 ${
                          active ? 'text-blue-600 dark:text-blue-400' : 'text-slate-400 dark:text-slate-500'
                        }`}
                      />
                      {!collapsed && <span className="truncate">{item.label}</span>}
                    </span>
                    {!collapsed && item.badge > 0 && (
                      <span className="px-1.5 py-0.5 rounded-full bg-rose-50 dark:bg-rose-500/15 text-rose-700 dark:text-rose-300 border border-rose-200 dark:border-rose-500/30 font-mono text-[10px] font-semibold">
                        {item.badge}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-[#0b1120] text-slate-900 dark:text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside
        className={`hidden lg:flex lg:flex-col lg:sticky lg:top-0 lg:h-screen border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] transition-all duration-200 ${
          sidebarCollapsed ? 'lg:w-20' : 'lg:w-72'
        }`}
      >
        <div
          className={`px-4 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center ${
            sidebarCollapsed ? 'justify-center' : 'justify-between gap-2.5'
          }`}
        >
          <div className="flex items-center gap-2.5 min-w-0">
            <BrandLogo />
            {!sidebarCollapsed && (
              <div className="min-w-0">
                <div className="font-semibold text-[11px] leading-snug text-slate-900 dark:text-slate-100">
                  {OFFICIAL_TITLE}
                </div>
              </div>
            )}
          </div>
          {!sidebarCollapsed && (
            <button
              type="button"
              onClick={toggleSidebarCollapse}
              title="Collapse sidebar"
              aria-label="Collapse sidebar"
              className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 shrink-0"
            >
              <PanelLeftClose className="w-4 h-4" />
            </button>
          )}
        </div>

        {sidebarCollapsed && (
          <div className="px-2 pt-3 flex justify-center">
            <button
              type="button"
              onClick={toggleSidebarCollapse}
              title="Expand sidebar"
              aria-label="Expand sidebar"
              className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <PanelLeftOpen className="w-4 h-4" />
            </button>
          </div>
        )}

        <nav className="flex-1 p-3 overflow-y-auto scrollbar-thin">
          {renderNavList(sidebarCollapsed)}
        </nav>

        <div className="p-3 border-t border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0f172a]">
          {!sidebarCollapsed ? (
            <div className="space-y-2.5">
              <div className="px-1">
                <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                  {user?.name}
                </div>
                <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 truncate">
                  {user?.email}
                </div>
              </div>
              <button
                type="button"
                onClick={logout}
                className="w-full soc-btn-secondary py-1.5"
              >
                <LogOut className="w-3.5 h-3.5" /> Sign Out
              </button>
            </div>
          ) : (
            <button
              type="button"
              onClick={logout}
              title="Sign Out"
              aria-label="Sign Out"
              className="w-full p-2 rounded-lg text-slate-500 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800 flex justify-center"
            >
              <LogOut className="w-4 h-4" />
            </button>
          )}
        </div>
      </aside>

      {/* Mobile Slide-Out Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden bg-slate-900/50 backdrop-blur-[1px] flex">
          <div className="w-72 bg-white dark:bg-[#111827] border-r border-slate-200 dark:border-slate-800 p-4 flex flex-col justify-between overflow-y-auto shadow-elevated">
            <div>
              <div className="flex items-start justify-between gap-2 pb-4 border-b border-slate-200 dark:border-slate-800 mb-4">
                <div className="flex items-start gap-2.5 min-w-0">
                  <BrandLogo />
                  <span className="font-semibold text-[11px] leading-snug text-slate-900 dark:text-slate-100">
                    {OFFICIAL_TITLE}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => setMobileMenuOpen(false)}
                  aria-label="Close navigation menu"
                  className="p-1.5 rounded-lg bg-slate-100 dark:bg-slate-800 text-slate-500 dark:text-slate-300"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
              {renderNavList(false, () => setMobileMenuOpen(false))}
            </div>
            <div className="pt-4 mt-4 border-t border-slate-200 dark:border-slate-800 space-y-2.5">
              <div className="px-1">
                <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                  {user?.name}
                </div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400 uppercase font-mono">
                  {user?.role}
                </div>
              </div>
              <button type="button" onClick={logout} className="w-full soc-btn-secondary py-2">
                <LogOut className="w-3.5 h-3.5" /> Sign Out
              </button>
            </div>
          </div>
          <div className="flex-1" onClick={() => setMobileMenuOpen(false)} />
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="min-h-16 py-2.5 border-b border-slate-200 dark:border-slate-800 bg-white/95 dark:bg-[#111827]/95 backdrop-blur-sm px-4 sm:px-6 flex flex-wrap items-center justify-between gap-3 sticky top-0 z-30">
          {/* Left: Mobile drawer + Breadcrumb + Current Page Title */}
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-2 rounded-lg bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-200"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="min-w-0">
              <div className="flex items-center gap-1 text-[11px] text-slate-500 dark:text-slate-400 truncate">
                <span className="hidden md:inline truncate max-w-[260px]">{OFFICIAL_TITLE}</span>
                <ChevronRight className="hidden md:inline w-3 h-3 shrink-0 text-slate-400" />
                <span className="truncate">{currentNav?.section}</span>
                <ChevronRight className="w-3 h-3 shrink-0 text-slate-400" />
                <span className="font-medium text-blue-600 dark:text-blue-400 truncate">
                  {currentNav?.label}
                </span>
              </div>
              <h1 className="text-base font-semibold text-slate-900 dark:text-slate-100 tracking-tight truncate">
                {currentNav?.label}
              </h1>
            </div>
          </div>

          {/* Right: Search + SSE + Notifications + Refresh + Profile + Logout */}
          <div className="flex items-center gap-2 sm:gap-2.5">
            <form onSubmit={handleGlobalSearchSubmit} className="hidden md:block relative w-52">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
              <input
                type="search"
                value={globalSearch}
                onChange={(e) => setGlobalSearch(e.target.value)}
                placeholder="Search IP, event, alert..."
                aria-label="Global telemetry search"
                className="soc-input pl-8 py-1.5"
              />
            </form>

            <span
              className={`hidden sm:inline-flex items-center gap-1.5 text-[11px] font-medium px-2.5 py-1 rounded-full border ${
                sseConnected
                  ? 'text-emerald-700 bg-emerald-50 border-emerald-200 dark:text-emerald-300 dark:bg-emerald-500/15 dark:border-emerald-500/30'
                  : 'text-amber-700 bg-amber-50 border-amber-200 dark:text-amber-300 dark:bg-amber-500/15 dark:border-amber-500/30'
              }`}
            >
              <Radio className="w-3 h-3" />
              {sseConnected ? 'Live' : 'Connecting'}
            </span>

            {/* Notification Indicator */}
            <div className="relative">
              <button
                type="button"
                onClick={() => setNotificationsOpen((prev) => !prev)}
                aria-label="Open security notifications"
                className="soc-btn-secondary p-2 relative"
              >
                <Bell className="w-4 h-4 text-slate-600 dark:text-slate-300" />
                {openAlerts.length > 0 && (
                  <span className="absolute -top-1 -right-1 min-w-[18px] h-[18px] px-1 rounded-full bg-rose-600 text-white text-[10px] font-bold flex items-center justify-center">
                    {openAlerts.length > 9 ? '9+' : openAlerts.length}
                  </span>
                )}
              </button>

              {notificationsOpen && (
                <div className="absolute right-0 mt-2 w-80 rounded-xl bg-white dark:bg-[#111827] border border-slate-200 dark:border-slate-800 shadow-elevated z-40 overflow-hidden">
                  <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
                    <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                      Open Security Alerts ({openAlerts.length})
                    </span>
                    <button
                      type="button"
                      onClick={() => {
                        setNotificationsOpen(false);
                        setActiveTab('alerts');
                      }}
                      className="text-[11px] font-medium text-blue-600 dark:text-blue-400 hover:underline"
                    >
                      View all
                    </button>
                  </div>
                  <div className="max-h-72 overflow-y-auto divide-y divide-slate-100 dark:divide-slate-800">
                    {openAlerts.length === 0 ? (
                      <div className="p-5 text-center text-xs text-slate-500 dark:text-slate-400">
                        No unread or open security alerts.
                      </div>
                    ) : (
                      openAlerts.slice(0, 5).map((al) => (
                        <button
                          key={al.id}
                          type="button"
                          onClick={() => {
                            setNotificationsOpen(false);
                            setActiveTab('alerts');
                          }}
                          className="w-full text-left px-4 py-3 hover:bg-slate-50 dark:hover:bg-slate-800/60 space-y-1 transition-colors"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <SeverityBadge severity={al.severity} />
                            <span className="text-[10px] font-mono text-slate-400">
                              {formatISTDateTime(al.createdAt)}
                            </span>
                          </div>
                          <div className="text-xs font-medium text-slate-900 dark:text-slate-100 truncate">
                            {al.title}
                          </div>
                          {formatRelativeTime(al.createdAt) && (
                            <div className="text-[10px] text-slate-400">
                              {formatRelativeTime(al.createdAt)}
                            </div>
                          )}
                        </button>
                      ))
                    )}
                  </div>
                </div>
              )}
            </div>

            <button
              type="button"
              onClick={loadAll}
              disabled={refreshing}
              className="soc-btn-secondary p-2"
              title="Refresh Telemetry"
              aria-label="Refresh Telemetry"
            >
              <RefreshCw className={`w-4 h-4 text-slate-600 dark:text-slate-300 ${refreshing ? 'animate-spin' : ''}`} />
            </button>

            <button
              type="button"
              onClick={() => setActiveTab('settings')}
              className="hidden sm:flex items-center gap-2 pl-2 pr-2.5 py-1 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800/70 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
              title="Account & Settings"
            >
              <span className="w-6 h-6 rounded-full bg-blue-600 text-white text-[11px] font-semibold flex items-center justify-center uppercase">
                {(user?.name || user?.email || 'U').slice(0, 1)}
              </span>
              <span className="text-left leading-tight">
                <span className="block text-[11px] font-semibold text-slate-900 dark:text-slate-100 max-w-[110px] truncate">
                  {user?.name}
                </span>
                <span className="block text-[10px] font-mono uppercase text-blue-600 dark:text-blue-400">
                  {user?.role}
                </span>
              </span>
            </button>

            <button
              type="button"
              onClick={logout}
              title="Sign Out"
              aria-label="Sign Out"
              className="soc-btn-secondary p-2"
            >
              <LogOut className="w-4 h-4 text-slate-600 dark:text-slate-300" />
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 max-w-7xl w-full mx-auto">
          {loadError && (
            <div className="mb-4 p-3 rounded-xl bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 text-xs text-rose-700 dark:text-rose-300">
              {loadError}
            </div>
          )}

          {loading ? (
            <div className="soc-card p-12 text-center text-sm text-slate-500 dark:text-slate-400">
              Loading {OFFICIAL_TITLE} telemetry &amp; EVM audit state...
            </div>
          ) : (
            <>
              {activeTab === 'overview' && (
                <OverviewTab
                  overview={overview}
                  health={health}
                  onNavigate={setActiveTab}
                  onInspectEvent={handleInspectEvent}
                />
              )}
              {activeTab === 'threat-detection' && (
                <ThreatDetectionTab
                  events={events}
                  selectedEvent={selectedEvent}
                  onSelectEvent={setSelectedEvent}
                  onExplainEvent={handleExplainEvent}
                  initialSearch={globalSearch}
                  onRefresh={loadAll}
                />
              )}
              {activeTab === 'ai-analysis' && (
                <ThreatAnalyzer
                  onIngested={loadAll}
                  onExplainEvent={handleExplainEvent}
                />
              )}
              {activeTab === 'xai' && (
                <XaiExplanationTab
                  events={events}
                  selectedEvent={selectedEvent}
                  onSelectEvent={setSelectedEvent}
                />
              )}
              {activeTab === 'adaptive' && (
                <AdaptiveSecurityTab
                  devices={devices}
                  decisions={decisions}
                  events={events}
                  overview={overview}
                  onRefresh={loadAll}
                />
              )}
              {activeTab === 'ips' && (
                <IpMonitoringTab
                  ips={ips}
                  initialSearch={globalSearch}
                  onRefresh={loadAll}
                />
              )}
              {activeTab === 'alerts' && (
                <AlertsTab
                  alerts={alerts}
                  initialSearch={globalSearch}
                  onRefresh={loadAll}
                />
              )}
              {activeTab === 'uploads' && (
                <FileUploadsTab uploads={uploads} onRefresh={loadAll} />
              )}
              {activeTab === 'cloud' && <CloudIntegrationsTab onRefresh={loadAll} />}
              {activeTab === 'blockchain' && (
                <BlockchainVerificationTab
                  events={events}
                  initialSearch={globalSearch}
                  onRefresh={loadAll}
                />
              )}
              {activeTab === 'audit-history' && (
                <AuditHistoryTab
                  events={events}
                  blockchainStatus={overview?.blockchainStatus || health?.blockchain}
                  onRefresh={loadAll}
                />
              )}
              {activeTab === 'admin' && isAdmin && (
                <AdminTab events={events} onRefreshAll={loadAll} />
              )}
              {activeTab === 'admin' && !isAdmin && (
                <div className="soc-card p-8 max-w-xl mx-auto text-center space-y-3">
                  <div className="inline-flex items-center justify-center w-12 h-12 rounded-full bg-rose-50 dark:bg-rose-500/15 border border-rose-200 dark:border-rose-500/30 text-rose-600 dark:text-rose-400 mx-auto">
                    <ShieldAlert className="w-6 h-6" />
                  </div>
                  <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                    Administrator Access Denied
                  </h2>
                  <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                    Account <span className="font-mono font-semibold">{user?.email}</span> holds role{' '}
                    <span className="font-mono uppercase">{user?.role || 'user'}</span>. Only authenticated{' '}
                    <span className="font-mono">admin</span> accounts may access Admin Panel controls.
                  </p>
                  <button
                    type="button"
                    onClick={() => setActiveTab('overview')}
                    className="soc-btn-primary"
                  >
                    Return to Security Overview
                  </button>
                </div>
              )}
              {activeTab === 'settings' && (
                <SettingsTab
                  user={user}
                  storageMeta={storageMeta}
                  health={health}
                  overview={overview}
                  onRefreshAll={loadAll}
                />
              )}
            </>
          )}
        </main>
      </div>
    </div>
  );
}

function AppContent() {
  const { user, loading } = useAuth();
  if (loading) {
    return (
      <div className="min-h-screen bg-slate-50 dark:bg-[#0b1120] flex items-center justify-center text-sm text-slate-500 dark:text-slate-400">
        Initializing {OFFICIAL_TITLE}...
      </div>
    );
  }
  return user ? <SocDashboard /> : <AuthPage />;
}

export default function App() {
  return (
    <ThemeProvider>
      <AuthProvider>
        <AppContent />
      </AuthProvider>
    </ThemeProvider>
  );
}
