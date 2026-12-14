import React, { useEffect, useState } from 'react';
import {
  Lock,
  Cpu,
  Link2,
  ArrowRight,
  AlertCircle,
  ShieldCheck,
  CheckCircle2,
  Eye,
  EyeOff,
  Sun,
  Moon,
  Monitor,
  KeyRound,
  Terminal,
  UserCheck,
  ShieldAlert,
} from 'lucide-react';
import { apiRequest } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useTheme } from '../context/ThemeContext';
import { formatISTDateTime, formatIsoTimestampsInText } from '../utils/dateTime';
import BrandLogo from './BrandLogo';
import { StatusBadge } from './SeverityBadge';

const OFFICIAL_TITLE =
  'AI & Blockchain-Enabled Adaptive Security Framework for Secure Cloud Applications';

function getInitialMode() {
  const path = window.location.pathname.replace(/\/+$/, '');
  return path === '/admin' ? 'admin' : 'login';
}

export default function AuthPage() {
  const { login, register } = useAuth();
  const { theme, setTheme } = useTheme();
  const [mode, setMode] = useState(getInitialMode);
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState('');
  const [restrictionNotice, setRestrictionNotice] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  // Secure Admin Recovery state (in-memory only; never persisted to localStorage)
  const [recoveryOpen, setRecoveryOpen] = useState(false);
  const [peerEmail, setPeerEmail] = useState('');
  const [peerPassword, setPeerPassword] = useState('');
  const [showPeerPassword, setShowPeerPassword] = useState(false);
  const [peerToken, setPeerToken] = useState('');
  const [peerAdminEmail, setPeerAdminEmail] = useState('');
  const [restrictedAccounts, setRestrictedAccounts] = useState([]);
  const [confirmRestoreId, setConfirmRestoreId] = useState(null);
  const [recoveryBusy, setRecoveryBusy] = useState(false);
  const [recoveryError, setRecoveryError] = useState('');
  const [recoverySuccess, setRecoverySuccess] = useState('');

  useEffect(() => {
    const onPopState = () => {
      setMode(getInitialMode());
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  function switchMode(nextMode) {
    setMode(nextMode);
    setError('');
    setRestrictionNotice(false);
    const currentPath = window.location.pathname.replace(/\/+$/, '') || '/';
    if (nextMode === 'admin' && currentPath !== '/admin') {
      window.history.replaceState(null, '', '/admin');
    } else if (nextMode !== 'admin' && currentPath === '/admin') {
      window.history.replaceState(null, '', '/');
    }
  }

  function resetPeerRecoverySession() {
    setPeerToken('');
    setPeerAdminEmail('');
    setPeerPassword('');
    setRestrictedAccounts([]);
    setConfirmRestoreId(null);
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setError('');
    setRestrictionNotice(false);
    const trimmedEmail = email.trim();
    if (!trimmedEmail || !trimmedEmail.includes('@')) {
      setError('Please enter a valid work or institutional email address.');
      return;
    }
    if (password.length < 6) {
      setError('Password must be at least 6 characters.');
      return;
    }
    if (mode === 'register' && name.trim().length < 2) {
      setError('Please enter your full name (at least 2 characters).');
      return;
    }

    setSubmitting(true);
    try {
      if (mode === 'login') {
        await login(trimmedEmail, password);
      } else if (mode === 'admin') {
        await login(trimmedEmail, password, { requireAdmin: true });
      } else {
        await register(name.trim(), trimmedEmail, password);
      }
    } catch (err) {
      let msg = formatIsoTimestampsInText(
        err.message || 'Authentication failed. Verify your credentials and try again.'
      );
      const restrictedUntil = err.data?.restrictedUntil;
      if (restrictedUntil) {
        const formattedUntil = formatISTDateTime(restrictedUntil, '');
        if (formattedUntil && !msg.includes(formattedUntil)) {
          msg = `${msg} (Restriction expires: ${formattedUntil})`;
        }
      }
      setError(msg);
      if (err.status === 403 || /restricted/i.test(msg)) {
        setRestrictionNotice(true);
      }
    } finally {
      setSubmitting(false);
    }
  }

  async function handlePeerVerify(e) {
    e.preventDefault();
    setRecoveryError('');
    setRecoverySuccess('');
    const trimmed = peerEmail.trim();
    if (!trimmed || !trimmed.includes('@') || peerPassword.length < 6) {
      setRecoveryError('Enter a valid active administrator email and password.');
      return;
    }

    setRecoveryBusy(true);
    try {
      const loginData = await apiRequest('/auth/login', {
        method: 'POST',
        body: JSON.stringify({ email: trimmed, password: peerPassword }),
      });

      if (loginData.user?.role !== 'admin') {
        setRecoveryError(
          `Recovery denied: ${loginData.user?.email || trimmed} holds role "${loginData.user?.role || 'user'}". Only an active administrator can authorize recovery.`
        );
        return;
      }

      const raData = await apiRequest('/admin/restricted-accounts', {
        headers: { Authorization: `Bearer ${loginData.token}` },
      });

      setPeerToken(loginData.token);
      setPeerAdminEmail(loginData.user.email);
      setPeerPassword('');
      setRestrictedAccounts(raData.restrictedAccounts || []);
    } catch (err) {
      setRecoveryError(err.message || 'Administrator verification failed.');
    } finally {
      setRecoveryBusy(false);
    }
  }

  async function handlePeerRestore(account) {
    if (!peerToken) return;
    setRecoveryBusy(true);
    setRecoveryError('');
    setRecoverySuccess('');
    try {
      const res = await apiRequest(`/admin/users/${account.id}/restore`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${peerToken}` },
      });

      const raData = await apiRequest('/admin/restricted-accounts', {
        headers: { Authorization: `Bearer ${peerToken}` },
      });
      setRestrictedAccounts(raData.restrictedAccounts || []);
      setConfirmRestoreId(null);
      setRecoverySuccess(
        res.message ||
          `Restored account access for ${account.email}. You may now sign in with your existing credentials.`
      );
      if (!email) {
        setEmail(account.email);
      }
      setError('');
      setRestrictionNotice(false);
    } catch (err) {
      setRecoveryError(err.message || 'Account restoration failed.');
    } finally {
      setRecoveryBusy(false);
    }
  }

  const modeHeading =
    mode === 'admin'
      ? 'Administrator Panel Sign In'
      : mode === 'register'
      ? 'Create User Account'
      : 'Sign in to Operations Console';

  const modeSubtitle =
    mode === 'admin'
      ? 'Dedicated entry to Admin Dashboard controls. Verified administrator role and Zero Trust adaptive policies are enforced.'
      : mode === 'register'
      ? 'Register a user account protected with bcrypt hashing and JWT.'
      : 'Authenticate with your assigned credentials to access SOC monitoring and audit logs.';

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-[#0b1120] flex flex-col transition-colors">
      {/* Top Landing Navigation Bar */}
      <header className="w-full bg-white dark:bg-[#111827] border-b border-slate-200 dark:border-slate-800 px-4 sm:px-8 py-3">
        <div className="max-w-7xl mx-auto flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <BrandLogo />
            <span className="text-xs sm:text-sm font-semibold text-slate-900 dark:text-slate-100 truncate max-w-[240px] sm:max-w-md">
              {OFFICIAL_TITLE}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <nav aria-label="Primary landing navigation" className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => switchMode('login')}
                className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition ${
                  mode === 'login'
                    ? 'bg-blue-50 dark:bg-blue-500/15 text-blue-700 dark:text-blue-300 border border-blue-200 dark:border-blue-500/30'
                    : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 border border-transparent'
                }`}
              >
                Sign In
              </button>
              <button
                type="button"
                onClick={() => switchMode('register')}
                className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition ${
                  mode === 'register'
                    ? 'bg-blue-50 dark:bg-blue-500/15 text-blue-700 dark:text-blue-300 border border-blue-200 dark:border-blue-500/30'
                    : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 border border-transparent'
                }`}
              >
                Register
              </button>
              <button
                type="button"
                onClick={() => switchMode('admin')}
                className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition inline-flex items-center gap-1.5 ${
                  mode === 'admin'
                    ? 'bg-blue-600 text-white shadow-sm border border-blue-600'
                    : 'text-blue-700 dark:text-blue-300 bg-blue-50/70 dark:bg-blue-500/10 hover:bg-blue-100 dark:hover:bg-blue-500/20 border border-blue-200/80 dark:border-blue-500/30'
                }`}
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                Admin Panel
              </button>
            </nav>

            <div className="inline-flex items-center rounded-lg bg-slate-100 dark:bg-slate-800 p-0.5 border border-slate-200 dark:border-slate-700">
              {[
                { id: 'light', icon: Sun, label: 'Light theme' },
                { id: 'dark', icon: Moon, label: 'Dark theme' },
                { id: 'system', icon: Monitor, label: 'System theme' },
              ].map((item) => {
                const Icon = item.icon;
                const active = theme === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setTheme(item.id)}
                    title={item.label}
                    aria-label={item.label}
                    className={`p-1.5 rounded-md transition-colors ${
                      active
                        ? 'bg-white dark:bg-slate-700 text-blue-600 dark:text-blue-300 shadow-sm'
                        : 'text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                    }`}
                  >
                    <Icon className="w-3.5 h-3.5" />
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      </header>

      <div className="flex-1 flex flex-col lg:flex-row">
        {/* Left Enterprise Overview Panel */}
        <div className="lg:w-1/2 p-8 lg:p-14 flex flex-col justify-between bg-white dark:bg-[#111827] border-b lg:border-b-0 lg:border-r border-slate-200 dark:border-slate-800">
          <div>
            <div className="flex flex-wrap items-center gap-3 mb-7">
              <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-blue-50 dark:bg-blue-500/10 border border-blue-200 dark:border-blue-500/30 text-blue-700 dark:text-blue-300 text-xs font-semibold">
                <ShieldCheck className="w-3.5 h-3.5" />
                Enterprise Cloud Security Operations
              </span>
            </div>

            <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 dark:text-slate-100 leading-snug max-w-xl">
              {OFFICIAL_TITLE}
            </h1>
            <p className="mt-3.5 text-slate-600 dark:text-slate-300 text-sm max-w-xl leading-relaxed">
              Unified cloud telemetry monitoring, Zero Trust risk-based access evaluation,
              explainable machine-learning threat detection, adaptive policy enforcement, and
              tamper-evident local EVM smart-contract audit verification.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 my-10">
            <div className="p-4 rounded-xl bg-slate-50 dark:bg-[#0f172a] border border-slate-200/80 dark:border-slate-800">
              <div className="w-8 h-8 rounded-lg bg-blue-50 dark:bg-blue-500/10 border border-blue-100 dark:border-blue-500/20 flex items-center justify-center mb-3">
                <Cpu className="w-4 h-4 text-blue-600 dark:text-blue-400" />
              </div>
              <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">Explainable AI Engine</h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 leading-relaxed">
                Standardized Logistic Regression classifier with transparent log-odds feature attribution.
              </p>
            </div>
            <div className="p-4 rounded-xl bg-slate-50 dark:bg-[#0f172a] border border-slate-200/80 dark:border-slate-800">
              <div className="w-8 h-8 rounded-lg bg-blue-50 dark:bg-blue-500/10 border border-blue-100 dark:border-blue-500/20 flex items-center justify-center mb-3">
                <Link2 className="w-4 h-4 text-blue-600 dark:text-blue-400" />
              </div>
              <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">Local EVM Audit Ledger</h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 leading-relaxed">
                Solidity smart contract storing SHA-256 event hashes for integrity &amp; tamper checks.
              </p>
            </div>
            <div className="p-4 rounded-xl bg-slate-50 dark:bg-[#0f172a] border border-slate-200/80 dark:border-slate-800">
              <div className="w-8 h-8 rounded-lg bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-100 dark:border-emerald-500/20 flex items-center justify-center mb-3">
                <Lock className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
              </div>
              <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">Risk-Based Adaptive</h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 leading-relaxed">
                Automated ALLOW, CHALLENGE, and DENY controls with time-bounded restriction expiry.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-4 text-xs text-slate-500 dark:text-slate-400">
            <span className="inline-flex items-center gap-1.5">
              <CheckCircle2 className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400" />
              JWT + bcrypt Authentication
            </span>
            <span className="inline-flex items-center gap-1.5">
              <CheckCircle2 className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400" />
              SQLite Persistence
            </span>
            <span className="inline-flex items-center gap-1.5">
              <CheckCircle2 className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400" />
              Real-Time SSE Telemetry
            </span>
          </div>
        </div>

        {/* Right Auth Form */}
        <div className="lg:w-1/2 flex items-center justify-center p-6 sm:p-12">
          <div className="w-full max-w-md bg-white dark:bg-[#111827] border border-slate-200 dark:border-slate-800 rounded-2xl p-7 shadow-elevated">
            <div className="mb-6">
              <div className="flex items-center gap-2.5 mb-2">
                <BrandLogo />
                <div className="text-[11px] font-semibold uppercase tracking-wider text-blue-600 dark:text-blue-400 leading-tight">
                  {OFFICIAL_TITLE}
                </div>
              </div>
              <h2 className="text-xl font-bold text-slate-900 dark:text-slate-100 tracking-tight mt-3">
                {modeHeading}
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">{modeSubtitle}</p>
            </div>

            <div className="grid grid-cols-3 rounded-lg bg-slate-100 dark:bg-[#0b1120] p-1 border border-slate-200/80 dark:border-slate-800 mb-5 gap-1">
              <button
                type="button"
                onClick={() => switchMode('login')}
                className={`py-1.5 text-xs font-semibold rounded-md transition ${
                  mode === 'login'
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                Sign In
              </button>
              <button
                type="button"
                onClick={() => switchMode('register')}
                className={`py-1.5 text-xs font-semibold rounded-md transition ${
                  mode === 'register'
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-sm'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                Register
              </button>
              <button
                type="button"
                onClick={() => switchMode('admin')}
                className={`py-1.5 text-xs font-semibold rounded-md transition inline-flex items-center justify-center gap-1 ${
                  mode === 'admin'
                    ? 'bg-blue-600 text-white shadow-sm'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                Admin Panel
              </button>
            </div>

            {error && (
              <div
                role="alert"
                className="mb-4 p-3 rounded-lg bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 text-rose-700 dark:text-rose-300 text-xs space-y-2"
              >
                <div className="flex items-start gap-2">
                  <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{error}</span>
                </div>
                {restrictionNotice && (
                  <button
                    type="button"
                    onClick={() => setRecoveryOpen(true)}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-white dark:bg-slate-900 border border-rose-200 dark:border-rose-500/40 text-rose-700 dark:text-rose-300 font-semibold hover:bg-rose-100/60 dark:hover:bg-rose-500/20"
                  >
                    <KeyRound className="w-3.5 h-3.5" />
                    Open Administrator Recovery
                  </button>
                )}
              </div>
            )}

            {recoverySuccess && (
              <div className="mb-4 p-3 rounded-lg bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/30 text-emerald-700 dark:text-emerald-300 text-xs flex items-start gap-2">
                <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{recoverySuccess}</span>
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-4" noValidate>
              {mode === 'register' && (
                <div>
                  <label htmlFor="auth-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                    Full Name
                  </label>
                  <input
                    id="auth-name"
                    type="text"
                    required
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="Enter your full name"
                    className="soc-input py-2.5 text-sm"
                  />
                </div>
              )}

              <div>
                <label htmlFor="auth-email" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  {mode === 'admin' ? 'Administrator Email Address' : 'Email Address'}
                </label>
                <input
                  id="auth-email"
                  type="email"
                  required
                  autoComplete="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder={mode === 'admin' ? 'admin@organization.com' : 'name@organization.com'}
                  className="soc-input py-2.5 text-sm"
                />
              </div>

              <div>
                <label htmlFor="auth-password" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Password
                </label>
                <div className="relative">
                  <input
                    id="auth-password"
                    type={showPassword ? 'text' : 'password'}
                    required
                    minLength={6}
                    autoComplete={mode === 'register' ? 'new-password' : 'current-password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Enter your password"
                    className="soc-input py-2.5 pr-10 text-sm"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((prev) => !prev)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    className="absolute inset-y-0 right-0 px-3 flex items-center text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                  >
                    {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>

              <button
                type="submit"
                disabled={submitting}
                className="w-full py-2.5 px-4 rounded-lg bg-blue-600 hover:bg-blue-700 dark:bg-blue-600 dark:hover:bg-blue-500 disabled:opacity-50 text-white font-semibold text-sm flex items-center justify-center gap-2 shadow-sm transition-colors"
              >
                {submitting
                  ? 'Authenticating...'
                  : mode === 'admin'
                  ? 'Sign In to Admin Panel'
                  : mode === 'login'
                  ? 'Sign In'
                  : 'Create User Account'}
                <ArrowRight className="w-4 h-4" />
              </button>
            </form>

            {/* Administrator Recovery Trigger & Panel */}
            <div className="mt-5 pt-4 border-t border-slate-200 dark:border-slate-800">
              <div className="flex items-center justify-between gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setRecoveryOpen((prev) => !prev);
                    setRecoveryError('');
                  }}
                  className="inline-flex items-center gap-1.5 text-xs font-semibold text-blue-600 dark:text-blue-400 hover:underline"
                >
                  <KeyRound className="w-3.5 h-3.5" />
                  {recoveryOpen ? 'Hide Administrator Recovery' : 'Administrator Recovery'}
                </button>
                <span className="text-[10px] font-mono text-slate-400">Role-Protected</span>
              </div>

              {recoveryOpen && (
                <div className="mt-3 p-3.5 rounded-xl bg-slate-50 dark:bg-[#0b1120] border border-slate-200 dark:border-slate-800 space-y-3 text-xs">
                  <div className="flex items-start gap-2">
                    <ShieldAlert className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
                    <p className="text-[11px] text-slate-600 dark:text-slate-300 leading-relaxed">
                      Recovery strictly verifies administrator authority. No unauthenticated bypass or universal password is permitted.
                    </p>
                  </div>

                  {recoveryError && (
                    <div className="p-2.5 rounded-lg bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 text-rose-700 dark:text-rose-300 text-[11px]">
                      {recoveryError}
                    </div>
                  )}

                  {!peerToken ? (
                    <form onSubmit={handlePeerVerify} className="space-y-2.5">
                      <div className="font-semibold text-slate-900 dark:text-slate-100 text-[11px] uppercase tracking-wider">
                        1. Peer Administrator Recovery (Authenticated)
                      </div>
                      <input
                        type="email"
                        required
                        value={peerEmail}
                        onChange={(e) => setPeerEmail(e.target.value)}
                        placeholder="Active peer admin email"
                        className="soc-input py-1.5 text-xs"
                      />
                      <div className="relative">
                        <input
                          type={showPeerPassword ? 'text' : 'password'}
                          required
                          value={peerPassword}
                          onChange={(e) => setPeerPassword(e.target.value)}
                          placeholder="Peer admin password"
                          className="soc-input py-1.5 pr-9 text-xs"
                        />
                        <button
                          type="button"
                          onClick={() => setShowPeerPassword((p) => !p)}
                          aria-label="Toggle peer admin password visibility"
                          className="absolute inset-y-0 right-0 px-2.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                        >
                          {showPeerPassword ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                        </button>
                      </div>
                      <button
                        type="submit"
                        disabled={recoveryBusy}
                        className="w-full soc-btn-primary py-1.5 text-xs"
                      >
                        {recoveryBusy ? 'Verifying Admin Authority...' : 'Verify Admin & View Restricted Accounts'}
                      </button>
                    </form>
                  ) : (
                    <div className="space-y-2.5">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[11px] font-semibold text-emerald-700 dark:text-emerald-400">
                          Verified Admin: {peerAdminEmail}
                        </span>
                        <button
                          type="button"
                          onClick={resetPeerRecoverySession}
                          className="text-[11px] text-slate-500 hover:text-slate-900 dark:hover:text-slate-200 underline"
                        >
                          Close Session
                        </button>
                      </div>

                      {restrictedAccounts.length === 0 ? (
                        <p className="text-[11px] text-slate-500 dark:text-slate-400 py-2">
                          No restricted or flagged accounts found.
                        </p>
                      ) : (
                        <div className="space-y-2 max-h-48 overflow-y-auto scrollbar-thin">
                          {restrictedAccounts.map((acc) => (
                            <div
                              key={acc.id}
                              className="p-2.5 rounded-lg bg-white dark:bg-[#111827] border border-slate-200 dark:border-slate-800 space-y-1.5"
                            >
                              <div className="flex items-center justify-between gap-2">
                                <span className="font-mono font-semibold text-slate-900 dark:text-slate-100 truncate">
                                  {acc.email}
                                </span>
                                <StatusBadge status={acc.accountRestrictionStatus} />
                              </div>
                              <div className="text-[11px] text-slate-500 dark:text-slate-400">
                                Role: <span className="font-mono uppercase">{acc.role}</span> • {acc.restrictionReason}
                              </div>
                              <div className="text-[10px] font-mono text-slate-500 dark:text-slate-400">
                                Restricted: {formatISTDateTime(acc.restrictedAt)} • Expires:{' '}
                                {acc.restrictedUntil ? formatISTDateTime(acc.restrictedUntil) : 'Manual Review'}
                              </div>
                              {confirmRestoreId === acc.id ? (
                                <div className="flex items-center justify-end gap-1.5 pt-1">
                                  <button
                                    type="button"
                                    disabled={recoveryBusy}
                                    onClick={() => setConfirmRestoreId(null)}
                                    className="soc-btn-secondary py-1 px-2 text-[11px]"
                                  >
                                    Cancel
                                  </button>
                                  <button
                                    type="button"
                                    disabled={recoveryBusy}
                                    onClick={() => handlePeerRestore(acc)}
                                    className="px-2.5 py-1 rounded-md bg-emerald-600 hover:bg-emerald-700 text-white text-[11px] font-semibold"
                                  >
                                    Confirm Restore
                                  </button>
                                </div>
                              ) : (
                                <div className="flex justify-end">
                                  <button
                                    type="button"
                                    onClick={() => setConfirmRestoreId(acc.id)}
                                    className="inline-flex items-center gap-1 px-2 py-1 rounded-md bg-emerald-50 hover:bg-emerald-100 dark:bg-emerald-500/15 border border-emerald-200 dark:border-emerald-500/30 text-emerald-700 dark:text-emerald-300 text-[11px] font-semibold"
                                  >
                                    <UserCheck className="w-3 h-3" />
                                    Restore Access
                                  </button>
                                </div>
                              )}
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}

                  <div className="pt-2 border-t border-slate-200 dark:border-slate-800 space-y-1">
                    <div className="flex items-center gap-1.5 font-semibold text-slate-900 dark:text-slate-100 text-[11px] uppercase tracking-wider">
                      <Terminal className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400" />
                      2. Local Server CLI Recovery (Account or Localhost IP Lockout)
                    </div>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                      Run locally on the server host with filesystem access (verifies admin role &amp; bcrypt password, clears account or localhost adaptive locks, preserves events/EVM logs):
                    </p>
                    <code className="block p-2 rounded-lg bg-slate-900 text-emerald-300 font-mono text-[11px] overflow-x-auto">
                      npm run recover:admin -- --email your-admin@email.com
                    </code>
                  </div>
                </div>
              )}
            </div>

            <p className="mt-5 text-[11px] text-slate-500 dark:text-slate-400 text-center">
              Protected by JWT session tokens, bcrypt password hashing, and adaptive access monitoring.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
