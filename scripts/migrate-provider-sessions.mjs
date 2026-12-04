import { MongoClient } from "mongodb";
import { migrateProviderSessions } from "../dist/src/auth/persistent-provider-sessions.js";

const args = new Set(process.argv.slice(2));
if ([...args].some((arg) => !["--dry-run", "--apply", "--confirm"].includes(arg)) ||
    (args.has("--apply") && (!args.has("--confirm") || args.has("--dry-run")))) {
  console.error("Use --dry-run, or --apply --confirm only after database-owner approval.");
  process.exitCode = 1;
} else if (!process.env.MONGODB_URI) {
  console.error("MONGODB_URI is required. No migration was performed.");
  process.exitCode = 1;
} else {
  let client;
  try {
    client = new MongoClient(process.env.MONGODB_URI);
    await client.connect();
    const collection = client.db(process.env.MONGODB_DB ?? "tempo_mcp").collection("tempo_mcp_sessions");
    console.log(JSON.stringify(await migrateProviderSessions(collection, args.has("--apply"))));
  } catch {
    console.error("Provider-session migration failed. Review database access and migration prerequisites; no credentials are logged.");
    process.exitCode = 1;
  } finally {
    try { await client?.close(); }
    catch { console.error("Database connection cleanup failed."); process.exitCode = 1; }
  }
}
