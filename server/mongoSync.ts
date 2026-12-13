import { MongoClient, type Db } from 'mongodb';
import type { DatabaseSync } from 'node:sqlite';

const COLLECTIONS = [
  'Users',
  'Devices',
  'Device_Configurations',
  'Configuration_Backups',
  'Configuration_Changes',
  'Firewall_Rules',
  'Security_Alerts',
  'Network_Traffic',
  'Audit_Logs',
  'Network_Topologies',
  'System_Settings',
] as const;

let client: MongoClient | null = null;
let mongoDb: Db | null = null;
let mongoStatus: {
  configured: boolean;
  connected: boolean;
  databaseName: string;
  lastSyncAt: string | null;
  lastError: string | null;
  collectionCounts: Record<string, number>;
} = {
  configured: false,
  connected: false,
  databaseName: 'netguard',
  lastSyncAt: null,
  lastError: null,
  collectionCounts: {},
};

let syncTimer: NodeJS.Timeout | null = null;
let syncInFlight = false;

export function getMongoStatus() {
  return { ...mongoStatus };
}

export async function initMongoConnection(sqliteDb: DatabaseSync): Promise<void> {
  const uri = process.env.MONGODB_URI?.trim();
  if (!uri) {
    mongoStatus = {
      configured: false,
      connected: false,
      databaseName: 'netguard',
      lastSyncAt: null,
      lastError: null,
      collectionCounts: {},
    };
    return;
  }

  mongoStatus.configured = true;
  try {
    client = new MongoClient(uri, { serverSelectionTimeoutMS: 5000 });
    await client.connect();
    const parsedDbName = (() => {
      try {
        const pathPart = new URL(uri).pathname.replace(/^\//, '');
        return pathPart || 'netguard';
      } catch {
        return 'netguard';
      }
    })();
    mongoDb = client.db(parsedDbName);
    await mongoDb.command({ ping: 1 });
    mongoStatus.connected = true;
    mongoStatus.databaseName = parsedDbName;
    mongoStatus.lastError = null;
    await syncAllCollectionsToMongo(sqliteDb);
  } catch (err) {
    mongoStatus.connected = false;
    mongoStatus.lastError = err instanceof Error ? err.message.replace(/mongodb(\+srv)?:\/\/[^@]+@/gi, 'mongodb$1://***:***@') : 'MongoDB connection failed';
  }
}

export async function syncAllCollectionsToMongo(sqliteDb: DatabaseSync): Promise<Record<string, number>> {
  if (!mongoDb || !mongoStatus.connected) {
    throw new Error('MongoDB is not connected. Configure MONGODB_URI in Secrets.');
  }
  if (syncInFlight) {
    return mongoStatus.collectionCounts;
  }

  syncInFlight = true;
  try {
    const counts: Record<string, number> = {};
    for (const tableName of COLLECTIONS) {
      const rows = sqliteDb.prepare(`SELECT * FROM ${tableName}`).all() as Array<Record<string, unknown>>;
      const col = mongoDb.collection(tableName);
      const pkField = tableName === 'System_Settings' ? 'setting_key' : 'id';

      const activeKeys: Array<unknown> = [];
      for (const row of rows) {
        const cleanDoc: Record<string, unknown> = { ...row };
        activeKeys.push(cleanDoc[pkField]);
        await col.replaceOne({ [pkField]: cleanDoc[pkField] }, cleanDoc, { upsert: true });
      }

      if (activeKeys.length > 0) {
        await col.deleteMany({ [pkField]: { $nin: activeKeys } });
      } else {
        await col.deleteMany({});
      }
      counts[tableName] = rows.length;
    }

    mongoStatus.collectionCounts = counts;
    mongoStatus.lastSyncAt = new Date().toISOString();
    mongoStatus.lastError = null;
    return counts;
  } finally {
    syncInFlight = false;
  }
}

export function scheduleMongoSync(sqliteDb: DatabaseSync): void {
  if (!mongoDb || !mongoStatus.connected) return;
  if (syncTimer) clearTimeout(syncTimer);
  syncTimer = setTimeout(() => {
    syncAllCollectionsToMongo(sqliteDb).catch((err) => {
      mongoStatus.lastError = err instanceof Error ? err.message : 'MongoDB sync error';
    });
  }, 250);
}
