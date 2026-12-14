import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const projectRoot = path.resolve(__dirname, '../..');

dotenv.config({ path: path.join(projectRoot, '.env') });

export const config = {
  port: Number(process.env.PORT || 5000),
  nodeEnv: process.env.NODE_ENV || 'development',
  jwtSecret: process.env.JWT_SECRET || 'securex-ai-pro-dev-secret-change-in-production',
  jwtExpiresIn: process.env.JWT_EXPIRES_IN || '12h',
  pythonBin: process.env.PYTHON_BIN || 'python3',
  aiScriptPath: path.join(projectRoot, 'ai-engine', 'detector.py'),
  aiTrainerPath: path.join(projectRoot, 'ai-engine', 'model_trainer.py'),
  dbDriver: (process.env.DB_DRIVER || 'sqlite').toLowerCase(),
  sqlitePath: process.env.SQLITE_PATH
    ? path.resolve(projectRoot, process.env.SQLITE_PATH)
    : path.join(projectRoot, 'backend', 'data', 'securex.db'),
  mongodbUri: process.env.MONGODB_URI || '',
  mongodbDbName: process.env.MONGODB_DB_NAME || 'securex_ai_pro',
  evmRpcUrl: process.env.EVM_RPC_URL || '',
  evmDeployerKey:
    process.env.EVM_DEPLOYER_KEY ||
    '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80',
  evmContractAddress: process.env.EVM_CONTRACT_ADDRESS || '',
  evmJournalPath: path.join(projectRoot, 'backend', 'data', 'evm_journal.json'),
  evmMetaPath: path.join(projectRoot, 'backend', 'data', 'evm_meta.json'),
  uploadsDir: path.join(projectRoot, 'backend', 'data', 'uploads_quarantine'),
  maxUploadBytes: Number(process.env.MAX_UPLOAD_BYTES || 2 * 1024 * 1024),
  rateLimitWindowMs: Number(process.env.RATE_LIMIT_WINDOW_MS || 60 * 1000),
  rateLimitMaxRequests: Number(process.env.RATE_LIMIT_MAX_REQUESTS || 300),
  rateLimitSensitiveMaxRequests: Number(process.env.RATE_LIMIT_SENSITIVE_MAX_REQUESTS || 60),
  rateLimitAuthMaxRequests: Number(process.env.RATE_LIMIT_AUTH_MAX_REQUESTS || 20),
  trustProxy: process.env.TRUST_PROXY === 'true',
  frontendDistDir: path.join(projectRoot, 'frontend', 'dist'),
};
