import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Contract, ContractFactory, JsonRpcProvider, Wallet, sha256, toUtf8Bytes } from 'ethers';
import { config } from '../config.js';
import { createEvmAuditClient } from '../../../blockchain/localEvm.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const artifactPath = path.resolve(__dirname, '../../../blockchain/artifacts/SecureXAuditLog.json');

export function canonicalEventPayload(ev) {
  return JSON.stringify({
    id: ev.id,
    userId: ev.userId || '',
    eventType: ev.eventType || 'SECURITY_EVENT',
    timestamp: ev.timestamp,
    username: ev.username || '',
    sourceIp: ev.sourceIp,
    deviceId: ev.deviceId || '',
    threatClassification: ev.threatClassification,
    riskScore: Number(ev.riskScore),
    zeroTrustDecision: ev.zeroTrustDecision || 'ALLOW',
    adaptiveAction: ev.adaptiveAction,
  });
}

export function computeEventSha256(ev) {
  return sha256(toUtf8Bytes(canonicalEventPayload(ev)));
}

export class BlockchainAuditService {
  constructor({ journalPath, metaPath, rpcUrl } = {}) {
    this.journalPath = journalPath !== undefined ? journalPath : config.evmJournalPath;
    this.metaPath = metaPath !== undefined ? metaPath : config.evmMetaPath;
    this.rpcUrl = rpcUrl !== undefined ? rpcUrl : config.evmRpcUrl;
    this.contract = null;
    this.contractAddress = null;
    this.deployTxHash = null;
    this.chainId = 31337;
    this.engineLabel = '';
    this.initPromise = null;
    this.txMutex = Promise.resolve();
  }

  async init() {
    if (this.initPromise) return this.initPromise;
    this.initPromise = this._doInit();
    return this.initPromise;
  }

  async _doInit() {
    if (this.rpcUrl) {
      const artifact = JSON.parse(fs.readFileSync(artifactPath, 'utf8'));
      const provider = new JsonRpcProvider(this.rpcUrl);
      const signer = new Wallet(config.evmDeployerKey, provider);
      let addr = config.evmContractAddress;
      if (!addr) {
        const factory = new ContractFactory(artifact.abi, artifact.bytecode, signer);
        const deployed = await factory.deploy();
        const receipt = await deployed.deploymentTransaction().wait();
        addr = await deployed.getAddress();
        this.deployTxHash = receipt.hash;
      }
      this.contract = new Contract(addr, artifact.abi, signer);
      this.contractAddress = addr;
      this.engineLabel = `External EVM JSON-RPC (${this.rpcUrl})`;
      return;
    }

    const client = await createEvmAuditClient({
      journalPath: this.journalPath,
      metaPath: this.metaPath,
    });
    this.contract = client.contract;
    this.contractAddress = client.contractAddress;
    this.deployTxHash = client.deployTxHash;
    this.chainId = client.chainId;
    this.engineLabel = 'Local EthereumJS EVM + solc 0.8.39 (Termux ARM64 compatible; Hardhat architecture preserved)';
  }

  async recordSecurityEvent(recordId, eventHash) {
    await this.init();
    const exec = async () => {
      const tx = await this.contract.recordSecurityEvent(recordId, eventHash, {
        gasLimit: 350000n,
      });
      const receipt = await tx.wait();
      return {
        txHash: receipt.hash,
        blockNumber: Number(receipt.blockNumber),
        gasUsed: receipt.gasUsed ? receipt.gasUsed.toString() : null,
        contractAddress: this.contractAddress,
      };
    };
    const next = this.txMutex.then(exec, exec);
    this.txMutex = next.catch(() => {});
    return next;
  }

  async verifyEvent(eventRecord) {
    await this.init();
    const recomputedHash = computeEventSha256(eventRecord);
    const [verified, exists, storedHash, recordedAt, recorder] =
      await this.contract.verifyEventHash(eventRecord.id, recomputedHash);

    return {
      eventId: eventRecord.id,
      verified: Boolean(verified),
      exists: Boolean(exists),
      tamperedDetected: Boolean(exists) && !Boolean(verified),
      recomputedHash,
      storedHash,
      recordedAt: recordedAt ? new Date(Number(recordedAt) * 1000).toISOString() : null,
      recorder,
      contractAddress: this.contractAddress,
      txHash: eventRecord.txHash || null,
      blockNumber: eventRecord.blockNumber ?? null,
    };
  }

  async getRecord(recordId) {
    await this.init();
    const [exists, eventHash, recordedAt, recorder] = await this.contract.getEventRecord(recordId);
    return {
      recordId,
      exists: Boolean(exists),
      eventHash,
      recordedAt: recordedAt ? new Date(Number(recordedAt) * 1000).toISOString() : null,
      recorder,
      contractAddress: this.contractAddress,
    };
  }

  async getStatus() {
    await this.init();
    const totalOnChain = await this.contract.totalEvents();
    return {
      contractName: 'SecureXAuditLog',
      contractAddress: this.contractAddress,
      deployTxHash: this.deployTxHash,
      chainId: this.chainId,
      totalOnChainEvents: Number(totalOnChain),
      engine: this.engineLabel,
      hardhatLimitationNote:
        'Hardhat v2 native N-API plugins (@nomicfoundation/edr & @nomicfoundation/solidity-analyzer) do not provide android-arm64 binaries on Termux; executing genuine Solidity bytecode via solc WASM + EthereumJS EVM + ethers.js.',
    };
  }
}
