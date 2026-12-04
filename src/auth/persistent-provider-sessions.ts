import type { Collection, Document } from "mongodb";

type SessionCollection = Pick<Collection<Document>, "listIndexes" | "countDocuments" | "dropIndex" | "updateMany">;
type IndexCollection = Pick<Collection<Document>, "listIndexes">;

async function indexes(collection: IndexCollection) {
  try {
    return await collection.listIndexes().toArray();
  } catch (error) {
    if ((error as { code?: number }).code === 26) return [];
    throw new Error("Provider-session indexes could not be inspected.");
  }
}

/** Read-only startup guard: old servers must be stopped and migration explicitly approved. */
export async function assertNoProviderSessionTtl(collection: IndexCollection): Promise<void> {
  if ((await indexes(collection)).some((index) => index.expireAfterSeconds !== undefined)) {
    throw new Error("Provider-session TTL migration required. Stop old servers and run migrate:provider-sessions after approval.");
  }
}

/** Scoped to tempo_mcp_sessions by the CLI. Never decrypts snapshots or changes status. */
export async function migrateProviderSessions(collection: SessionCollection, apply = false) {
  const ttl = (await indexes(collection)).filter((index) => index.expireAfterSeconds !== undefined);
  if (ttl.some((index) => index.name !== "session_ttl" || JSON.stringify(index.key) !== JSON.stringify({ expiresAt: 1 }))) {
    throw new Error("Unexpected provider-session TTL index; manual review is required.");
  }
  const legacy = { $or: [{ expiresAt: { $exists: true } }, { lifetime: { $ne: "persistent" } }] };
  const legacyRecords = await collection.countDocuments(legacy);
  if (!apply) return { dryRun: true, ttlIndexes: ttl.length, legacyRecords };
  for (const index of ttl) {
    try {
      await collection.dropIndex(index.name!);
    } catch (error) {
      if ((error as { code?: number }).code !== 27) throw new Error("Provider-session TTL index could not be removed.");
    }
  }
  const updated = await collection.updateMany(legacy, {
    $set: { lifetime: "persistent" }, $unset: { expiresAt: "" },
  });
  return { dryRun: false, ttlIndexesRemoved: ttl.length, recordsUpdated: updated.modifiedCount };
}
