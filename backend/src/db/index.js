import { config } from '../config.js';
import { SqliteAdapter } from './sqliteAdapter.js';
import { MongoAtlasAdapter } from './mongoAdapter.js';

export async function createDatabase(options = {}) {
  const driver = options.driver || config.dbDriver;

  if (driver === 'mongodb') {
    if (!config.mongodbUri) {
      throw new Error('DB_DRIVER=mongodb requires MONGODB_URI to be set.');
    }
    const mongo = new MongoAtlasAdapter(config.mongodbUri, config.mongodbDbName);
    await mongo.init();
    return mongo;
  }

  const sqlitePath = options.sqlitePath || config.sqlitePath;
  const sqlite = new SqliteAdapter(sqlitePath);
  await sqlite.init();
  return sqlite;
}
