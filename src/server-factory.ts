import { McpServer } from "@modelcontextprotocol/server";
import { loadConfig } from "./config.js";
import { getSkillCatalog, registerSkillIndexResource } from "./skills.js";
import { TempoClient } from "./tempo-client.js";
import { registerPdfTools } from "./tools/pdf.js";
import { registerTempoTools } from "./tools/worklogs.js";

export async function createTempoServer(): Promise<McpServer> {
  const config = loadConfig(process.env);
  const client = new TempoClient(config);

  const server = new McpServer({
    name: "tempo-mcp",
    version: "0.1.0",
  });

  registerTempoTools(server, client);
  registerPdfTools(server);

  const catalog = await getSkillCatalog();
  registerSkillIndexResource(server, catalog);
  catalog.attach(server);

  return server;
}
