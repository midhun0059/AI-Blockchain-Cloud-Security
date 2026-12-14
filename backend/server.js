import { config } from './src/config.js';
import { createDatabase } from './src/db/index.js';
import { seedInitialData } from './src/db/seed.js';
import { BlockchainAuditService } from './src/services/blockchainService.js';
import { createApp } from './src/app.js';

async function main() {
  const db = await createDatabase();
  const blockchainService = new BlockchainAuditService();
  await seedInitialData(db, blockchainService);

  const app = createApp(db, blockchainService);
  const server = app.listen(config.port, '0.0.0.0', () => {
    const meta = db.getMeta();
    console.log(
      `[AI & Blockchain-Enabled Adaptive Security Framework for Secure Cloud Applications] Backend running on http://0.0.0.0:${config.port} (storage: ${meta.driver}, contract: ${blockchainService.contractAddress})`
    );
  });

  const shutdown = async () => {
    server.close(async () => {
      await db.close();
      process.exit(0);
    });
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main().catch((err) => {
  console.error('[AI & Blockchain-Enabled Adaptive Security Framework for Secure Cloud Applications] Failed to start server:', err);
  process.exit(1);
});
