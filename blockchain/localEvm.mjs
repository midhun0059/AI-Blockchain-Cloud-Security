import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { createVM, runTx } from '@ethereumjs/vm';
import { createBlock } from '@ethereumjs/block';
import { Common, Mainnet, Hardfork, createCustomCommon } from '@ethereumjs/common';
import { createTxFromRLP } from '@ethereumjs/tx';
import { createAddressFromString, createAccount, bytesToHex, hexToBytes } from '@ethereumjs/util';
import { BrowserProvider, Contract, ContractFactory, Wallet } from 'ethers';

const require = createRequire(import.meta.url);
const { compileSecureXContract } = require('./scripts/compileSolc.cjs');

const CHAIN_ID = 31337n;

export class LocalEthereumVmNode {
  constructor({ privateKey, journalPath } = {}) {
    // Local dev Hardhat default Account #0 key when no env key is specified.
    // Never exposed to API responses or frontend.
    this.privateKey =
      privateKey ||
      process.env.EVM_DEPLOYER_KEY ||
      '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
    this.journalPath = journalPath || null;
    this.common = createCustomCommon({ chainId: Number(CHAIN_ID) }, Mainnet, {
      hardfork: Hardfork.Cancun,
    });
    this.vm = null;
    this.signerAddress = null;
    this.blockNumber = 0n;
    this.blockTimestamp = BigInt(Math.floor(Date.now() / 1000));
    this.txReceipts = new Map();
    this.txByHash = new Map();
    this.journal = [];
    this.txQueue = Promise.resolve();
    this.replaying = false;
  }

  _persistJournalEntry(rawTx, timestamp) {
    this.journal.push({ rawTx, timestamp: Number(timestamp) });
    if (this.journalPath && !this.replaying) {
      fs.mkdirSync(path.dirname(this.journalPath), { recursive: true });
      const tmpPath = `${this.journalPath}.tmp`;
      fs.writeFileSync(tmpPath, JSON.stringify(this.journal, null, 2));
      fs.renameSync(tmpPath, this.journalPath);
    }
  }

  _enqueue(fn) {
    const p = this.txQueue.then(fn, fn);
    this.txQueue = p.catch(() => {});
    return p;
  }

  async sendRawTransaction(rawTxHex) {
    return this._enqueue(async () => {
      const rawBytes = hexToBytes(rawTxHex);
      const tx = createTxFromRLP(rawBytes, { common: this.common });
      const txHash = bytesToHex(tx.hash());
      const txHashKey = txHash.toLowerCase();

      // Prevent duplicate replay or duplicate submission of the exact same signed transaction
      if (this.txReceipts.has(txHashKey)) {
        return txHash;
      }

      const senderAddr = tx.getSenderAddress();
      let senderAcc = await this.vm.stateManager.getAccount(senderAddr);
      if (!senderAcc) {
        senderAcc = createAccount({ balance: 0n, nonce: 0n });
      }

      if (this.replaying && tx.nonce < senderAcc.nonce) {
        // Already applied in an earlier block; skip cleanly without mutating state
        return txHash;
      }

      if (!this.replaying) {
        this.blockTimestamp = BigInt(Math.floor(Date.now() / 1000));
      }

      this.blockNumber += 1n;
      const block = createBlock(
        {
          header: {
            number: this.blockNumber,
            timestamp: this.blockTimestamp,
            coinbase: this.signerAddress,
            difficulty: 0n,
            gasLimit: 30000000n,
            baseFeePerGas: 1000000000n,
          },
        },
        { common: this.common }
      );

      // Checkpoint VM state so reverted transactions cannot advance nonce and create journal gaps
      await this.vm.stateManager.checkpoint();
      let result;
      try {
        if (this.replaying && tx.nonce > senderAcc.nonce) {
          // Preserve historical signed transactions if an earlier un-checkpointed revert left a nonce gap
          console.warn(
            `[LocalEVM] Synchronizing replay account nonce from ${senderAcc.nonce} to ${tx.nonce} for tx ${txHash}`
          );
          senderAcc.nonce = tx.nonce;
          await this.vm.stateManager.putAccount(senderAddr, senderAcc);
        }

        result = await runTx(this.vm, {
          tx,
          block,
          skipBalance: false,
          skipNonce: false,
        });
      } catch (err) {
        await this.vm.stateManager.revert();
        this.blockNumber -= 1n;
        throw err;
      }

      const execError = result.execResult.exceptionError;
      if (execError) {
        await this.vm.stateManager.revert();
        this.blockNumber -= 1n;

        let reason = execError.error || 'EVM execution reverted';
        if (result.execResult.returnValue && result.execResult.returnValue.length > 4) {
          try {
            const hexRet = bytesToHex(result.execResult.returnValue);
            if (hexRet.startsWith('0x08c379a0')) {
              const { AbiCoder } = await import('ethers');
              const [msg] = AbiCoder.defaultAbiCoder().decode(['string'], `0x${hexRet.slice(10)}`);
              reason = msg;
            }
          } catch {
            // Keep default revert reason
          }
        }
        const err = new Error(`execution reverted: ${reason}`);
        err.code = 'CALL_EXCEPTION';
        throw err;
      }

      await this.vm.stateManager.commit();

      const logs = (result.execResult.logs || []).map((log, logIndex) => ({
        address: bytesToHex(log[0]),
        topics: log[1].map((t) => bytesToHex(t)),
        data: bytesToHex(log[2]),
        blockNumber: `0x${this.blockNumber.toString(16)}`,
        transactionHash: txHash,
        transactionIndex: '0x0',
        blockHash: txHash,
        logIndex: `0x${logIndex.toString(16)}`,
        removed: false,
      }));

      const contractAddress = result.createdAddress
        ? result.createdAddress.toString()
        : null;

      const receipt = {
        transactionHash: txHash,
        transactionIndex: '0x0',
        blockHash: txHash,
        blockNumber: `0x${this.blockNumber.toString(16)}`,
        from: senderAddr.toString(),
        to: tx.to ? tx.to.toString() : null,
        cumulativeGasUsed: `0x${result.totalGasSpent.toString(16)}`,
        gasUsed: `0x${result.totalGasSpent.toString(16)}`,
        contractAddress,
        logs,
        logsBloom: `0x${'0'.repeat(512)}`,
        status: '0x1',
      };

      this.txReceipts.set(txHashKey, receipt);
      this.txByHash.set(txHashKey, {
        hash: txHash,
        nonce: `0x${tx.nonce.toString(16)}`,
        blockHash: txHash,
        blockNumber: `0x${this.blockNumber.toString(16)}`,
        transactionIndex: '0x0',
        from: senderAddr.toString(),
        to: tx.to ? tx.to.toString() : null,
        value: `0x${tx.value.toString(16)}`,
        gas: `0x${tx.gasLimit.toString(16)}`,
        input: bytesToHex(tx.data),
      });

      if (!this.replaying) {
        this._persistJournalEntry(rawTxHex, this.blockTimestamp);
      }

      return txHash;
    });
  }

  async replayRawTransaction(rawTxHex, timestamp) {
    if (timestamp) this.blockTimestamp = BigInt(timestamp);
    return this.sendRawTransaction(rawTxHex);
  }

  async ethCall(callObj) {
    return this._enqueue(async () => {
      const toAddr = callObj.to ? createAddressFromString(callObj.to) : undefined;
      const fromAddr = callObj.from ? createAddressFromString(callObj.from) : this.signerAddress;
      const data = callObj.data ? hexToBytes(callObj.data) : new Uint8Array();
      // eth_call must be strictly read-only; serialize & checkpoint/revert so runCall never mutates account nonce
      await this.vm.stateManager.checkpoint();
      try {
        const res = await this.vm.evm.runCall({
          to: toAddr,
          caller: fromAddr,
          origin: fromAddr,
          data,
          gasLimit: 10000000n,
        });
        if (res.execResult.exceptionError) {
          throw new Error(res.execResult.exceptionError.error || 'eth_call reverted');
        }
        return bytesToHex(res.execResult.returnValue);
      } finally {
        await this.vm.stateManager.revert();
      }
    });
  }

  createEip1193Provider() {
    return {
      request: async ({ method, params = [] }) => {
        switch (method) {
          case 'eth_chainId':
            return `0x${CHAIN_ID.toString(16)}`;
          case 'net_version':
            return CHAIN_ID.toString();
          case 'eth_accounts':
            return [this.signerAddress.toString()];
          case 'eth_blockNumber':
            return this._enqueue(async () => `0x${this.blockNumber.toString(16)}`);
          case 'eth_getTransactionCount':
            return this._enqueue(async () => {
              const addr = createAddressFromString(params[0]);
              const acc = await this.vm.stateManager.getAccount(addr);
              return `0x${(acc?.nonce || 0n).toString(16)}`;
            });
          case 'eth_getBalance':
            return this._enqueue(async () => {
              const addr = createAddressFromString(params[0]);
              const acc = await this.vm.stateManager.getAccount(addr);
              return `0x${(acc?.balance || 0n).toString(16)}`;
            });
          case 'eth_gasPrice':
            return '0x3b9aca00'; // 1 gwei
          case 'eth_maxPriorityFeePerGas':
            return '0x3b9aca00';
          case 'eth_getBlockByNumber':
            return this._enqueue(async () => ({
              number: `0x${this.blockNumber.toString(16)}`,
              hash: `0x${'1'.repeat(64)}`,
              parentHash: `0x${'0'.repeat(64)}`,
              nonce: '0x0000000000000000',
              difficulty: '0x1',
              miner: this.signerAddress.toString(),
              extraData: '0x',
              timestamp: `0x${this.blockTimestamp.toString(16)}`,
              gasLimit: '0x1c9c380',
              gasUsed: '0x0',
              baseFeePerGas: '0x3b9aca00',
              transactions: [],
            }));
          case 'eth_estimateGas': {
            return '0x1e8480'; // 2,000,000 gas ceiling
          }
          case 'eth_call':
            return this.ethCall(params[0]);
          case 'eth_sendRawTransaction':
            return this.sendRawTransaction(params[0]);
          case 'eth_getTransactionReceipt':
            return this._enqueue(
              async () => this.txReceipts.get(String(params[0]).toLowerCase()) || null
            );
          case 'eth_getTransactionByHash':
            return this._enqueue(
              async () => this.txByHash.get(String(params[0]).toLowerCase()) || null
            );
          case 'eth_getCode':
            return this._enqueue(async () => {
              const addr = createAddressFromString(params[0]);
              const code = await this.vm.stateManager.getCode(addr);
              return bytesToHex(code);
            });
          default:
            throw new Error(`Unsupported EIP-1193 RPC method: ${method}`);
        }
      },
    };
  }
}

export async function createEvmAuditClient({ journalPath, metaPath } = {}) {
  const artifactPath = path.resolve(
    path.dirname(new URL(import.meta.url).pathname),
    './artifacts/SecureXAuditLog.json'
  );
  const artifact = fs.existsSync(artifactPath)
    ? JSON.parse(fs.readFileSync(artifactPath, 'utf8'))
    : compileSecureXContract();

  const evmNode = new LocalEthereumVmNode({ journalPath });
  evmNode.vm = await createVM({ common: evmNode.common });
  const rawWallet = new Wallet(evmNode.privateKey);
  evmNode.signerAddress = createAddressFromString(rawWallet.address);
  await evmNode.vm.stateManager.putAccount(
    evmNode.signerAddress,
    createAccount({ balance: 10000n * 10n ** 18n, nonce: 0n })
  );

  let recoveredContractAddress = null;
  let recoveredDeployTxHash = null;

  if (journalPath && fs.existsSync(journalPath)) {
    const saved = JSON.parse(fs.readFileSync(journalPath, 'utf8'));
    evmNode.replaying = true;
    const seenHashes = new Set();
    for (const entry of saved) {
      if (!entry || !entry.rawTx) continue;
      const tx = createTxFromRLP(hexToBytes(entry.rawTx), { common: evmNode.common });
      const hashKey = bytesToHex(tx.hash()).toLowerCase();
      if (seenHashes.has(hashKey)) {
        continue;
      }
      seenHashes.add(hashKey);
      await evmNode.replayRawTransaction(entry.rawTx, entry.timestamp);
      evmNode.journal.push(entry);

      const receipt = evmNode.txReceipts.get(hashKey);
      if (receipt?.contractAddress && !recoveredContractAddress) {
        recoveredContractAddress = receipt.contractAddress;
        recoveredDeployTxHash = receipt.transactionHash;
      }
    }
    evmNode.replaying = false;
  }

  const provider = new BrowserProvider(
    evmNode.createEip1193Provider(),
    {
      chainId: Number(CHAIN_ID),
      name: 'securex-local-evm',
    },
    { cacheTimeout: -1 }
  );
  const signer = new Wallet(evmNode.privateKey, provider);

  let contractAddress = null;
  let deployTxHash = null;

  if (metaPath && fs.existsSync(metaPath)) {
    const savedMeta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
    if (savedMeta.contractAddress) {
      const code = await provider.getCode(savedMeta.contractAddress);
      if (code && code !== '0x') {
        contractAddress = savedMeta.contractAddress;
        deployTxHash = savedMeta.deployTxHash || recoveredDeployTxHash || null;
      }
    }
  }

  if (!contractAddress && recoveredContractAddress) {
    const code = await provider.getCode(recoveredContractAddress);
    if (code && code !== '0x') {
      contractAddress = recoveredContractAddress;
      deployTxHash = recoveredDeployTxHash;
    }
  }

  if (!contractAddress) {
    const factory = new ContractFactory(artifact.abi, artifact.bytecode, signer);
    const deployed = await factory.deploy({ gasLimit: 1500000n });
    const deployReceipt = await deployed.deploymentTransaction().wait();
    contractAddress = await deployed.getAddress();
    deployTxHash = deployReceipt.hash;
  }

  if (metaPath && contractAddress) {
    fs.mkdirSync(path.dirname(metaPath), { recursive: true });
    fs.writeFileSync(
      metaPath,
      JSON.stringify(
        {
          contractName: artifact.contractName,
          compiler: artifact.compiler,
          contractAddress,
          deployTxHash,
          chainId: Number(CHAIN_ID),
        },
        null,
        2
      )
    );
  }

  const contract = new Contract(contractAddress, artifact.abi, signer);

  return {
    evmNode,
    provider,
    signer,
    contract,
    contractAddress,
    deployTxHash,
    artifact,
    chainId: Number(CHAIN_ID),
  };
}
