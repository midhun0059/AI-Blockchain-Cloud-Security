import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { config } from '../config.js';

const ALLOWED_EXTENSIONS = new Set(['.txt', '.json', '.csv', '.log', '.pdf', '.png', '.jpg', '.jpeg']);
const DANGEROUS_EXTENSIONS = new Set(['.exe', '.dll', '.sh', '.bat', '.cmd', '.ps1', '.php', '.js', '.mjs', '.py', '.jsp', '.jar']);

export function inspectUploadBuffer({ filename, mimeType, buffer }) {
  const safeOriginal = path.basename(String(filename || 'unnamed.bin')).replace(/[^a-zA-Z0-9._-]/g, '_');
  const lower = safeOriginal.toLowerCase();
  const ext = path.extname(lower);
  const parts = lower.split('.').filter(Boolean);
  const hasDoubleExtension = parts.length >= 3 && DANGEROUS_EXTENSIONS.has(`.${parts[parts.length - 1]}`);
  const hasPathTraversal = String(filename || '').includes('..') || String(filename || '').includes('/') || String(filename || '').includes('\\');

  const sizeBytes = buffer.length;
  const sha256Hash = crypto.createHash('sha256').update(buffer).digest('hex');

  // Magic-byte inspection (never executes file)
  const headAscii = buffer.subarray(0, 64).toString('utf8');
  const isElfOrPe =
    (buffer[0] === 0x4d && buffer[1] === 0x5a) || // MZ (PE/EXE)
    (buffer[0] === 0x7f && buffer[1] === 0x45 && buffer[2] === 0x4c && buffer[3] === 0x46); // ELF
  const hasScriptHeader = /^#!/.test(headAscii) || /<\?php|<script\b/i.test(headAscii);

  let uploadRiskScore = 0.04;
  const reasons = [];

  if (sizeBytes > config.maxUploadBytes) {
    uploadRiskScore = Math.max(uploadRiskScore, 0.85);
    reasons.push(`exceeds max allowed size (${sizeBytes} > ${config.maxUploadBytes} bytes)`);
  }
  if (DANGEROUS_EXTENSIONS.has(ext) || hasDoubleExtension) {
    uploadRiskScore = Math.max(uploadRiskScore, 0.94);
    reasons.push(`executable or restricted extension (${ext || 'unknown'})`);
  } else if (!ALLOWED_EXTENSIONS.has(ext)) {
    uploadRiskScore = Math.max(uploadRiskScore, 0.72);
    reasons.push(`unrecognized file extension (${ext || 'none'})`);
  }
  if (isElfOrPe || hasScriptHeader) {
    uploadRiskScore = Math.max(uploadRiskScore, 0.96);
    reasons.push('executable binary or embedded script signature detected in file header');
  }
  if (hasPathTraversal) {
    uploadRiskScore = Math.max(uploadRiskScore, 0.90);
    reasons.push('path traversal characters stripped from filename');
  }

  let uploadStatus = 'ALLOWED';
  if (uploadRiskScore >= 0.85 || sizeBytes > config.maxUploadBytes) {
    uploadStatus = 'BLOCKED';
  } else if (uploadRiskScore >= 0.55) {
    uploadStatus = 'QUARANTINED';
  }

  return {
    safeOriginal,
    ext,
    mimeType: String(mimeType || 'application/octet-stream').slice(0, 120),
    sizeBytes,
    sha256Hash,
    uploadRiskScore: Number(uploadRiskScore.toFixed(3)),
    uploadStatus,
    reason: reasons.length ? reasons.join('; ') : 'Validated safe file type, size, and header signature',
  };
}

export function storeUploadSafely(buffer, inspection) {
  fs.mkdirSync(config.uploadsDir, { recursive: true });
  // Store with non-executable .quarantine suffix & UUID name; never execute
  const storedName = `${crypto.randomUUID()}.upload`;
  if (inspection.uploadStatus !== 'BLOCKED') {
    fs.writeFileSync(path.join(config.uploadsDir, storedName), buffer, { mode: 0o600 });
  }
  return storedName;
}
