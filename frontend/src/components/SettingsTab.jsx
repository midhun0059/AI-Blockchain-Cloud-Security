import React, { useState } from 'react';
import {
  Sun,
  Moon,
  Monitor,
  User,
  KeyRound,
  Shield,
  Info,
  Eye,
  EyeOff,
  CheckCircle2,
} from 'lucide-react';
import { apiRequest } from '../api/client';
import { useTheme } from '../context/ThemeContext';
import { formatISTDateTime } from '../utils/dateTime';
import { StatusBadge } from './SeverityBadge';
import { StatusBanner } from './ui/CommonUI';

const OFFICIAL_TITLE =
  'AI & Blockchain-Enabled Adaptive Security Framework for Secure Cloud Applications';

const THEME_OPTIONS = [
  {
    id: 'light',
    label: 'Light Theme',
    badge: 'Default',
    description: 'Clean white surfaces with cool grey secondary canvas and enterprise blue accents.',
    icon: Sun,
    previewClass: 'bg-slate-50 border-slate-200',
    previewInner: 'bg-white border-slate-200',
  },
  {
    id: 'dark',
    label: 'Dark Theme',
    badge: 'Navy & Charcoal',
    description: 'Low-glare navy and charcoal SOC surfaces with balanced contrast for dark rooms.',
    icon: Moon,
    previewClass: 'bg-[#0b1120] border-slate-700',
    previewInner: 'bg-[#111827] border-slate-800',
  },
  {
    id: 'system',
    label: 'System Theme',
    badge: 'Auto',
    description: 'Automatically matches your operating system or browser appearance preference.',
    icon: Monitor,
    previewClass: 'bg-gradient-to-r from-slate-50 to-[#0b1120] border-slate-300 dark:border-slate-700',
    previewInner: 'bg-white/90 dark:bg-[#111827]/90 border-slate-200 dark:border-slate-700',
  },
];

export default function SettingsTab({ user, storageMeta, health, overview, onRefreshAll }) {
  const { theme, resolvedTheme, setTheme } = useTheme();
  const [pwForm, setPwForm] = useState({ currentPassword: '', newPassword: '' });
  const [showCurrent, setShowCurrent] = useState(false);
  const [showNew, setShowNew] = useState(false);
  const [savingPw, setSavingPw] = useState(false);
  const [banner, setBanner] = useState({ type: '', message: '' });

  async function handlePasswordSubmit(e) {
    e.preventDefault();
    setBanner({ type: '', message: '' });
    if (pwForm.newPassword.length < 6) {
      setBanner({ type: 'error', message: 'New password must be at least 6 characters.' });
      return;
    }
    setSavingPw(true);
    try {
      const res = await apiRequest('/auth/change-password', {
        method: 'POST',
        body: JSON.stringify(pwForm),
      });
      setBanner({
        type: 'success',
        message: res.message || 'Password updated and audited on-chain.',
      });
      setPwForm({ currentPassword: '', newPassword: '' });
      if (onRefreshAll) await onRefreshAll();
    } catch (err) {
      setBanner({ type: 'error', message: err.message || 'Password update failed.' });
    } finally {
      setSavingPw(false);
    }
  }

  return (
    <div className="space-y-6">
      {/* Appearance & Theme Management */}
      <div className="soc-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Appearance &amp; Theme Preference
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Switches immediately across all views, charts, tables, and modals. Saved automatically in localStorage.
            </p>
          </div>
          <span className="px-2.5 py-1 rounded-full bg-blue-50 dark:bg-blue-500/15 border border-blue-200 dark:border-blue-500/30 text-blue-700 dark:text-blue-300 text-[11px] font-mono">
            Active: {theme} ({resolvedTheme})
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {THEME_OPTIONS.map((opt) => {
            const Icon = opt.icon;
            const selected = theme === opt.id;
            return (
              <button
                key={opt.id}
                type="button"
                onClick={() => setTheme(opt.id)}
                className={`text-left p-4 rounded-xl border transition-all ${
                  selected
                    ? 'border-blue-600 ring-2 ring-blue-600/15 bg-blue-50/40 dark:bg-blue-500/10'
                    : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] hover:border-slate-300 dark:hover:border-slate-700'
                }`}
              >
                <div className={`h-14 rounded-lg border p-2 mb-3 flex items-center gap-2 ${opt.previewClass}`}>
                  <div className={`w-10 h-full rounded border ${opt.previewInner}`} />
                  <div className={`flex-1 h-full rounded border ${opt.previewInner}`} />
                </div>
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Icon
                      className={`w-4 h-4 ${
                        selected ? 'text-blue-600 dark:text-blue-400' : 'text-slate-500 dark:text-slate-400'
                      }`}
                    />
                    <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                      {opt.label}
                    </span>
                  </div>
                  {selected ? (
                    <CheckCircle2 className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                  ) : (
                    <span className="text-[10px] font-medium text-slate-400">{opt.badge}</span>
                  )}
                </div>
                <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-1.5 leading-relaxed">
                  {opt.description}
                </p>
              </button>
            );
          })}
        </div>
      </div>

      {/* Profile & Account Password */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="soc-card p-5 space-y-4">
          <div className="flex items-center gap-2">
            <User className="w-4 h-4 text-blue-600 dark:text-blue-400" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Profile Information
            </h3>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            <div className="soc-inset p-3">
              <div className="text-[10px] font-semibold uppercase text-slate-400">Name</div>
              <div className="font-semibold text-slate-900 dark:text-slate-100 mt-1">{user?.name}</div>
            </div>
            <div className="soc-inset p-3">
              <div className="text-[10px] font-semibold uppercase text-slate-400">Email</div>
              <div className="font-mono text-slate-800 dark:text-slate-200 mt-1 truncate">{user?.email}</div>
            </div>
            <div className="soc-inset p-3">
              <div className="text-[10px] font-semibold uppercase text-slate-400">Role</div>
              <div className="font-mono font-semibold uppercase text-blue-700 dark:text-blue-400 mt-1">
                {user?.role}
              </div>
            </div>
            <div className="soc-inset p-3">
              <div className="text-[10px] font-semibold uppercase text-slate-400">Account Status</div>
              <div className="mt-1">
                <StatusBadge status={user?.status || 'active'} />
              </div>
            </div>
            {user?.createdAt && (
              <div className="soc-inset p-3 sm:col-span-2">
                <div className="text-[10px] font-semibold uppercase text-slate-400">Account Created (IST)</div>
                <div className="font-mono text-slate-800 dark:text-slate-200 mt-1">
                  {formatISTDateTime(user.createdAt)}
                </div>
              </div>
            )}
          </div>
        </div>

        <div className="soc-card p-5 space-y-4">
          <div className="flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-blue-600 dark:text-blue-400" />
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Account Security — Change Password
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Password updates are hashed with bcrypt and logged as a security audit event
              </p>
            </div>
          </div>

          <StatusBanner
            type={banner.type}
            message={banner.message}
            onDismiss={() => setBanner({ type: '', message: '' })}
          />

          <form onSubmit={handlePasswordSubmit} className="space-y-3 text-xs">
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                Current Password
              </label>
              <div className="relative">
                <input
                  type={showCurrent ? 'text' : 'password'}
                  required
                  value={pwForm.currentPassword}
                  onChange={(e) => setPwForm({ ...pwForm, currentPassword: e.target.value })}
                  className="soc-input pr-9"
                />
                <button
                  type="button"
                  onClick={() => setShowCurrent((p) => !p)}
                  aria-label="Toggle current password visibility"
                  className="absolute inset-y-0 right-0 px-2.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                >
                  {showCurrent ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                New Password (minimum 6 characters)
              </label>
              <div className="relative">
                <input
                  type={showNew ? 'text' : 'password'}
                  required
                  minLength={6}
                  value={pwForm.newPassword}
                  onChange={(e) => setPwForm({ ...pwForm, newPassword: e.target.value })}
                  className="soc-input pr-9"
                />
                <button
                  type="button"
                  onClick={() => setShowNew((p) => !p)}
                  aria-label="Toggle new password visibility"
                  className="absolute inset-y-0 right-0 px-2.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                >
                  {showNew ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            <button type="submit" disabled={savingPw} className="soc-btn-primary">
              {savingPw ? 'Updating Password...' : 'Update Password'}
            </button>
          </form>
        </div>
      </div>

      {/* Application & Security Configuration Info */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="soc-card p-5 space-y-3">
          <div className="flex items-center gap-2">
            <Info className="w-4 h-4 text-blue-600 dark:text-blue-400" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Application Information
            </h3>
          </div>
          <div className="space-y-2 text-xs">
            <div className="soc-inset p-3">
              <div className="text-[10px] font-semibold uppercase text-slate-400">Platform Name</div>
              <div className="font-semibold text-slate-900 dark:text-slate-100 mt-0.5">{OFFICIAL_TITLE}</div>
            </div>
            <div className="soc-inset p-3 flex justify-between gap-2">
              <span className="text-slate-500 dark:text-slate-400">Backend Status</span>
              <span className="font-mono font-semibold text-emerald-700 dark:text-emerald-400">
                {health?.status === 'ok' ? 'ONLINE' : 'UNAVAILABLE'}
              </span>
            </div>
            <div className="soc-inset p-3 flex justify-between gap-2">
              <span className="text-slate-500 dark:text-slate-400">Persistence Engine</span>
              <span className="font-mono text-slate-800 dark:text-slate-200">
                {storageMeta?.driver || overview?.storage?.driver || 'sqlite'}
              </span>
            </div>
            <div className="soc-inset p-3 flex justify-between gap-2">
              <span className="text-slate-500 dark:text-slate-400">Blockchain Network</span>
              <span className="font-mono text-blue-700 dark:text-blue-400">
                Local EthereumJS EVM (Chain #{overview?.blockchainStatus?.chainId ?? 31337})
              </span>
            </div>
          </div>
        </div>

        <div className="soc-card p-5 space-y-3">
          <div className="flex items-center gap-2">
            <Shield className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Security Configuration Summary
            </h3>
          </div>
          <div className="space-y-2 text-xs text-slate-600 dark:text-slate-300">
            <div className="soc-inset p-3">
              <strong className="text-slate-900 dark:text-slate-100">Authentication:</strong> JWT bearer tokens
              with bcrypt-hashed credentials. Role-based access control enforces <code className="font-mono">admin</code>{' '}
              vs. <code className="font-mono">user</code> privileges.
            </div>
            <div className="soc-inset p-3">
              <strong className="text-slate-900 dark:text-slate-100">Adaptive Controls:</strong> Risk-based Zero
              Trust enforcement (ALLOW / CHALLENGE / DENY) with automatic temporary restriction expiry and no MFA/OTP.
            </div>
            <div className="soc-inset p-3">
              <strong className="text-slate-900 dark:text-slate-100">Audit Integrity:</strong> Canonical SHA-256
              event hashes anchored to the <code className="font-mono">SecureXAuditLog</code> Solidity contract on
              the local EVM with persisted transaction journal.
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
