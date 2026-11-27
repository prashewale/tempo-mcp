import { StdioServerTransport } from "@modelcontextprotocol/server/stdio";
import { createTempoServer } from "./server-factory.js";

async function main(): Promise<void> {
  const server = await createTempoServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((error) => {
  const message = error instanceof Error ? error.message : String(error);
  console.error(`[tempo-mcp] ${message}`);
  process.exit(1);
});
