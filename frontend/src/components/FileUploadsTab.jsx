import React, { useState } from 'react';
import { Upload, ShieldAlert, FileCheck } from 'lucide-react';
import { apiRequest } from '../api/client';
import { formatISTDateTime, formatIsoTimestampsInText } from '../utils/dateTime';
import { StatusBadge } from './SeverityBadge';

export default function FileUploadsTab({ uploads = [], onRefresh }) {
  const [filename, setFilename] = useState('cloud-audit.log');
  const [mimeType, setMimeType] = useState('text/plain');
  const [contentText, setContentText] = useState('2026-12-11T19:25:00Z INFO gateway healthcheck OK');
  const [contentBase64, setContentBase64] = useState('');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [submitting, setSubmitting] = useState(false);
  const [lastOutcome, setLastOutcome] = useState(null);
  const [error, setError] = useState('');

  const filtered = uploads.filter(
    (u) => statusFilter === 'ALL' || u.uploadStatus === statusFilter
  );

  function handleFilePick(e) {
    const file = e.target.files?.[0];
    if (!file) return;
    setFilename(file.name);
    setMimeType(file.type || 'application/octet-stream');
    const reader = new FileReader();
    reader.onload = () => {
      const result = String(reader.result || '');
      const b64 = result.includes(',') ? result.split(',')[1] : '';
      setContentBase64(b64);
      setContentText('');
    };
    reader.readAsDataURL(file);
  }

  function loadTestSample(kind) {
    setContentBase64('');
    setError('');
    if (kind === 'safe') {
      setFilename('compliance-summary.txt');
      setMimeType('text/plain');
      setContentText('Quarterly security controls passed verification.');
    } else if (kind === 'exe') {
      setFilename('invoice.pdf.exe');
      setMimeType('application/x-msdownload');
      setContentBase64(btoa('MZ_SIMULATED_PE_HEADER_NEVER_EXECUTED'));
      setContentText('');
    } else {
      setFilename('deploy.sh');
      setMimeType('application/x-sh');
      setContentText('#!/bin/bash\necho "simulated script signature"');
    }
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setSubmitting(true);
    setError('');
    setLastOutcome(null);
    try {
      const body = contentBase64
        ? { filename, mimeType, contentBase64 }
        : { filename, mimeType, contentText };
      const res = await fetch('/api/uploads', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${localStorage.getItem('securex_ai_pro_token')}`,
        },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      if (!res.ok && res.status !== 422) {
        throw new Error(formatIsoTimestampsInText(data.error || 'Upload failed'));
      }
      setLastOutcome(data);
      if (onRefresh) await onRefresh();
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="soc-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-lg bg-blue-50 dark:bg-blue-500/15 border border-blue-100 dark:border-blue-500/30 flex items-center justify-center">
              <Upload className="w-4 h-4 text-blue-600 dark:text-blue-400" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Secure File Upload Inspection
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Validates extension, MIME, size (max 2 MB), magic bytes, computes SHA-256, and never executes uploads
              </p>
            </div>
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => loadTestSample('safe')}
              className="px-2.5 py-1 rounded-lg bg-emerald-50 dark:bg-emerald-500/15 border border-emerald-200 dark:border-emerald-500/30 text-xs font-medium text-emerald-700 dark:text-emerald-300"
            >
              Sample: Safe .txt
            </button>
            <button
              type="button"
              onClick={() => loadTestSample('exe')}
              className="px-2.5 py-1 rounded-lg bg-rose-50 dark:bg-rose-500/15 border border-rose-200 dark:border-rose-500/30 text-xs font-medium text-rose-700 dark:text-rose-300"
            >
              Sample: Double-Ext .pdf.exe
            </button>
            <button
              type="button"
              onClick={() => loadTestSample('sh')}
              className="px-2.5 py-1 rounded-lg bg-amber-50 dark:bg-amber-500/15 border border-amber-200 dark:border-amber-500/30 text-xs font-medium text-amber-700 dark:text-amber-300"
            >
              Sample: Script .sh
            </button>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="space-y-3 text-xs">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                Choose Local File (optional)
              </label>
              <input
                type="file"
                onChange={handleFilePick}
                className="w-full text-xs text-slate-600 dark:text-slate-300 file:mr-3 file:py-1.5 file:px-3 file:rounded-lg file:border file:border-slate-200 dark:file:border-slate-700 file:bg-slate-50 dark:file:bg-slate-800 file:text-blue-700 dark:file:text-blue-300 file:font-medium"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">Filename</label>
              <input
                type="text"
                required
                value={filename}
                onChange={(e) => setFilename(e.target.value)}
                className="soc-input font-mono"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">MIME Type</label>
              <input
                type="text"
                value={mimeType}
                onChange={(e) => setMimeType(e.target.value)}
                className="soc-input font-mono"
              />
            </div>
          </div>

          {!contentBase64 && (
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                Payload Content Preview
              </label>
              <textarea
                rows={2}
                value={contentText}
                onChange={(e) => setContentText(e.target.value)}
                className="soc-input font-mono"
              />
            </div>
          )}

          {error && (
            <div className="p-3 rounded-lg bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 text-rose-700 dark:text-rose-300">
              {error}
            </div>
          )}

          <button type="submit" disabled={submitting} className="soc-btn-primary">
            {submitting ? 'Inspecting & Hashing...' : 'Scan & Submit Upload'}
          </button>
        </form>

        {lastOutcome?.upload && (
          <div className="soc-inset p-3.5 text-xs space-y-1 font-mono">
            <div className="flex flex-wrap items-center gap-2">
              <StatusBadge status={lastOutcome.upload.uploadStatus} />
              <span className="text-slate-900 dark:text-slate-100 font-semibold">
                {lastOutcome.upload.originalName}
              </span>
              <span className="text-slate-500 dark:text-slate-400">
                ({lastOutcome.upload.sizeBytes} bytes)
              </span>
            </div>
            <div className="text-slate-700 dark:text-slate-300 font-sans">{lastOutcome.upload.reason}</div>
            <div className="text-emerald-700 dark:text-emerald-400 truncate">
              SHA-256: {lastOutcome.upload.sha256Hash}
            </div>
            <div className="text-blue-700 dark:text-blue-400">
              Event: {lastOutcome.event?.id} • AI Risk: {lastOutcome.event?.riskScore}
              {lastOutcome.upload.createdAt ? ` • ${formatISTDateTime(lastOutcome.upload.createdAt)}` : ''}
            </div>
          </div>
        )}
      </div>

      {/* Upload History Table */}
      <div className="soc-card overflow-hidden">
        <div className="p-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
            <FileCheck className="w-4 h-4 text-blue-600 dark:text-blue-400" />
            <span>Upload Security History ({filtered.length})</span>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {['ALL', 'ALLOWED', 'QUARANTINED', 'BLOCKED'].map((st) => (
              <button
                key={st}
                type="button"
                onClick={() => setStatusFilter(st)}
                className={`px-2.5 py-1 rounded-lg text-xs font-semibold border transition-colors ${
                  statusFilter === st
                    ? 'bg-blue-600 text-white border-blue-600'
                    : 'bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-400 border-slate-200 dark:border-slate-700'
                }`}
              >
                {st}
              </button>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr>
                <th className="soc-th">Filename / MIME</th>
                <th className="soc-th">SHA-256</th>
                <th className="soc-th">Uploader / IP</th>
                <th className="soc-th">Size</th>
                <th className="soc-th">AI Risk</th>
                <th className="soc-th">Status</th>
                <th className="soc-th">Reason</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-xs text-slate-500 dark:text-slate-400">
                    No file uploads recorded yet.
                  </td>
                </tr>
              ) : (
                filtered.map((u) => (
                  <tr key={u.id} className="hover:bg-slate-50/80 dark:hover:bg-slate-800/40">
                    <td className="soc-td font-mono">
                      <div className="text-slate-900 dark:text-slate-100 font-semibold">{u.originalName}</div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">{u.mimeType}</div>
                      {u.createdAt && (
                        <div className="text-[10px] text-slate-400 dark:text-slate-500">
                          {formatISTDateTime(u.createdAt)}
                        </div>
                      )}
                    </td>
                    <td className="soc-td font-mono text-emerald-700 dark:text-emerald-400">
                      {u.sha256Hash.slice(0, 14)}...
                    </td>
                    <td className="soc-td font-mono">
                      <div className="text-slate-800 dark:text-slate-200">{u.username}</div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">{u.sourceIp}</div>
                    </td>
                    <td className="soc-td font-mono">{u.sizeBytes} B</td>
                    <td className="soc-td font-mono font-bold text-slate-900 dark:text-slate-100">
                      {u.riskScore}
                    </td>
                    <td className="soc-td">
                      <StatusBadge status={u.uploadStatus} />
                    </td>
                    <td className="soc-td text-slate-600 dark:text-slate-300 max-w-xs">{u.reason}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
