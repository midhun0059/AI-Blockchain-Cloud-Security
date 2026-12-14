#!/usr/bin/env node
/**
 * Trusted Local Administrator Recovery CLI
 *
 * Usage:
 *   node backend/scripts/recoverAdmin.js --email admin@securex.ai
 *   printf '%s\n' '<password>' | node backend/scripts/recoverAdmin.js --email admin@securex.ai --password-stdin
 *
 * Security controls:
 * - Local filesystem/process execution only (no network/HTTP endpoint).
 * - Verifies that the target user exists and holds role === 'admin'.
 * - Verifies the administrator's real bcrypt password hash (no hardcoded bypass).
 * - Clears ONLY account-level adaptive restrictions; preserves events, alerts,
 *   blockchain audit records, and independent IP-level restrictions.
 */

import readline from 'node:readline';
import { createDatabase } from '../src/db/index.js';
import { recoverAdminLocally } from '../src/services/recoveryService.js';

function parseArgs(argv) {
  const args = { email: '', passwordStdin: false, clearLocalhostBlock: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--email' && argv[i + 1]) {
      args.email = argv[i + 1];
      i += 1;
    } else if (arg === '--password-stdin') {
      args.passwordStdin = true;
    } else if (arg === '--clear-localhost-block') {
      args.clearLocalhostBlock = true;
    } else if (arg === '--help' || arg === '-h') {
      args.help = true;
    }
  }
  return args;
}

function promptLine(question) {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  return new Promise((resolve) => {
    rl.question(question, (ans) => {
      rl.close();
      resolve(ans.trim());
    });
  });
}

function promptHidden(question) {
  return new Promise((resolve) => {
    if (!process.stdin.isTTY) {
      let data = '';
      process.stdin.setEncoding('utf8');
      process.stdin.on('data', (chunk) => {
        data += chunk;
      });
      process.stdin.on('end', () => {
        resolve(data.split(/\r?\n/)[0] || '');
      });
      return;
    }

    process.stdout.write(question);
    const stdin = process.stdin;
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');

    let password = '';
    const onData = (ch) => {
      if (ch === '\n' || ch === '\r' || ch === '\u0004') {
        stdin.setRawMode(false);
        stdin.pause();
        stdin.removeListener('data', onData);
        process.stdout.write('\n');
        resolve(password);
      } else if (ch === '\u0003') {
        stdin.setRawMode(false);
        process.stdout.write('\n');
        process.exit(130);
      } else if (ch === '\u007f' || ch === '\b') {
        password = password.slice(0, -1);
      } else {
        password += ch;
      }
    };
    stdin.on('data', onData);
  });
}

async function readStdinPassword() {
  return new Promise((resolve) => {
    let data = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk) => {
      data += chunk;
    });
    process.stdin.on('end', () => {
      resolve((data.split(/\r?\n/)[0] || '').trimEnd());
    });
  });
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    console.log('Usage: node backend/scripts/recoverAdmin.js --email <admin-email> [--password-stdin]');
    process.exit(0);
  }

  const email = args.email || (await promptLine('Administrator Email: '));
  const password = args.passwordStdin
    ? await readStdinPassword()
    : await promptHidden('Administrator Password: ');

  const db = await createDatabase();
  try {
    const result = await recoverAdminLocally(db, {
      email,
      password,
      clearLocalhostIp: true,
      clearLocalhostBlock: args.clearLocalhostBlock,
    });
    console.log(`Administrator account recovered: ${result.restoredUser.email} (status=${result.restoredUser.status}, flagged=${result.restoredUser.flagged})`);
    console.log(`Previous state: status=${result.previousState.status}, flagged=${result.previousState.flagged}${result.previousState.restrictionReason ? `, reason="${result.previousState.restrictionReason}"` : ''}`);
    if (result.clearedLocalhostIps?.length > 0) {
      console.log(`Cleared localhost adaptive IP restriction on: ${result.clearedLocalhostIps.join(', ')}`);
    }
    if (result.independentIpRestriction) {
      console.log(
        `Notice: Independent IP restriction remains active for ${result.independentIpRestriction.ip} (blocked=${result.independentIpRestriction.blocked}, until=${result.independentIpRestriction.temporaryRestrictedUntil || 'permanent'}). Review in IP Monitoring if needed.`
      );
    }
  } finally {
    await db.close();
  }
}

main().catch((err) => {
  console.error(`Recovery failed: ${err.message}`);
  process.exit(1);
});
