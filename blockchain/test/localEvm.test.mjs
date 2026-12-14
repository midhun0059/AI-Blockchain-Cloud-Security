import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { sha256, toUtf8Bytes } from 'ethers';
import { createEvmAuditClient } from '../localEvm.mjs';

test('SecureXAuditLog deploys, rolls back reverts without nonce gaps, and replays across consecutive restarts', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'securex-evm-'));
  const journalPath = path.join(tmpDir, 'evm_journal.json');
  const metaPath = path.join(tmpDir, 'evm_meta.json');
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

  const client = await createEvmAuditClient({ journalPath, metaPath });
  assert.ok(client.contractAddress.startsWith('0x'));
  assert.ok(client.deployTxHash.startsWith('0x'));

  const eventId = 'evt_test_001';
  const payload = JSON.stringify({ eventId, sourceIp: '185.220.101.74', riskScore: 88.5 });
  const eventHash = sha256(toUtf8Bytes(payload));

  const tx = await client.contract.recordSecurityEvent(eventId, eventHash, { gasLimit: 300000n });
  const receipt = await tx.wait();
  assert.equal(receipt.status, 1);
  assert.ok(receipt.hash.startsWith('0x'));

  // Verify genuine hash
  const [verified, exists, storedHash] = await client.contract.verifyEventHash(eventId, eventHash);
  assert.equal(verified, true);
  assert.equal(exists, true);
  assert.equal(storedHash, eventHash);

  // Detect tampered event hash
  const tamperedHash = sha256(toUtf8Bytes('{"eventId":"evt_test_001","riskScore":5.0}'));
  const [tamperVerified, tamperExists] = await client.contract.verifyEventHash(eventId, tamperedHash);
  assert.equal(tamperVerified, false);
  assert.equal(tamperExists, true);

  // Reject duplicate event ID on-chain & ensure VM state rollback prevents nonce gaps
  await assert.rejects(
    async () => {
      const dupTx = await client.contract.recordSecurityEvent(eventId, eventHash, { gasLimit: 300000n });
      await dupTx.wait();
    },
    /Duplicate security event record/
  );

  // Subsequent valid transaction after eth_call + revert must have exact contiguous nonce 2
  const eventId2 = 'evt_test_002';
  const eventHash2 = sha256(toUtf8Bytes('{"eventId":"evt_test_002","riskScore":42.0}'));
  const tx2 = await client.contract.recordSecurityEvent(eventId2, eventHash2, { gasLimit: 300000n });
  assert.equal(tx2.nonce, 2);
  const receipt2 = await tx2.wait();
  assert.equal(receipt2.status, 1);

  // Consecutive restart #1
  const client2 = await createEvmAuditClient({ journalPath, metaPath });
  assert.equal(client2.contractAddress, client.contractAddress);
  assert.equal(Number(await client2.contract.totalEvents()), 2);
  const [v1] = await client2.contract.verifyEventHash(eventId, eventHash);
  const [v2] = await client2.contract.verifyEventHash(eventId2, eventHash2);
  assert.equal(v1, true);
  assert.equal(v2, true);

  // Consecutive restart #2 + append post-restart transaction (must have exact nonce 3 even after verifyEventHash calls)
  const client3 = await createEvmAuditClient({ journalPath, metaPath });
  assert.equal(client3.contractAddress, client.contractAddress);
  assert.equal(Number(await client3.contract.totalEvents()), 2);

  const eventId3 = 'evt_test_003';
  const eventHash3 = sha256(toUtf8Bytes('{"eventId":"evt_test_003","riskScore":91.0}'));
  const tx3 = await client3.contract.recordSecurityEvent(eventId3, eventHash3, { gasLimit: 300000n });
  assert.equal(tx3.nonce, 3);
  await tx3.wait();
  assert.equal(Number(await client3.contract.totalEvents()), 3);
});

test('LocalEVM preserves historical nonce-gap journals, deduplicates entries, and serializes concurrent eth_call with transactions', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'securex-evm-gap-'));
  const journalPath = path.join(tmpDir, 'evm_journal.json');
  const metaPath = path.join(tmpDir, 'evm_meta.json');
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

  const client1 = await createEvmAuditClient({ journalPath, metaPath });
  const h1 = sha256(toUtf8Bytes('{"id":"evt_gap_1"}'));
  const h2 = sha256(toUtf8Bytes('{"id":"evt_gap_2"}'));

  // Nonce 1
  const tx1 = await client1.contract.recordSecurityEvent('evt_gap_1', h1, { gasLimit: 300000n });
  assert.equal(tx1.nonce, 1);
  await tx1.wait();

  // Sign a transaction with nonce 3 (skipping nonce 2 to simulate a historical nonce gap)
  const populated = await client1.contract.recordSecurityEvent.populateTransaction('evt_gap_2', h2, {
    gasLimit: 300000n,
  });
  const tx3Populated = await client1.signer.populateTransaction({ ...populated, nonce: 3 });
  const rawGapTx = await client1.signer.signTransaction(tx3Populated);

  // Append the nonce-3 tx AND a duplicate copy of the nonce-1 tx to the persisted journal
  const journal = JSON.parse(fs.readFileSync(journalPath, 'utf8'));
  journal.push({ ...journal[1] });
  journal.push({ rawTx: rawGapTx, timestamp: Math.floor(Date.now() / 1000) });
  fs.writeFileSync(journalPath, JSON.stringify(journal, null, 2));

  // Consecutive startup #1: must replay cleanly without nonce mismatch or duplicate execution
  const client2 = await createEvmAuditClient({ journalPath, metaPath });
  assert.equal(client2.contractAddress, client1.contractAddress);
  assert.equal(Number(await client2.contract.totalEvents()), 2);
  const [v1] = await client2.contract.verifyEventHash('evt_gap_1', h1);
  const [v2] = await client2.contract.verifyEventHash('evt_gap_2', h2);
  assert.equal(v1, true);
  assert.equal(v2, true);

  // Interleave concurrent eth_call reads with a new transaction (must have exact nonce 4)
  const h3 = sha256(toUtf8Bytes('{"id":"evt_gap_3"}'));
  const [totalBefore, readV1, tx4] = await Promise.all([
    client2.contract.totalEvents(),
    client2.contract.verifyEventHash('evt_gap_1', h1),
    client2.contract.recordSecurityEvent('evt_gap_3', h3, { gasLimit: 300000n }),
  ]);
  assert.equal(Number(totalBefore), 2);
  assert.equal(readV1[0], true);
  assert.equal(tx4.nonce, 4);
  await tx4.wait();
  assert.equal(Number(await client2.contract.totalEvents()), 3);

  // Consecutive startup #2: journal deduplicated and nonce continues cleanly at 5
  const client3 = await createEvmAuditClient({ journalPath, metaPath });
  assert.equal(client3.contractAddress, client1.contractAddress);
  assert.equal(Number(await client3.contract.totalEvents()), 3);
  const h4 = sha256(toUtf8Bytes('{"id":"evt_gap_4"}'));
  const tx5 = await client3.contract.recordSecurityEvent('evt_gap_4', h4, { gasLimit: 300000n });
  assert.equal(tx5.nonce, 5);
  await tx5.wait();
  assert.equal(Number(await client3.contract.totalEvents()), 4);
});
