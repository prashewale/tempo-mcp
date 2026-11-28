import { McpServer } from "@modelcontextprotocol/server";
import { loadConfig, type TempoConfig, type TempoScope } from "./config.js";
import { getSkillCatalog, registerSkillIndexResource } from "./skills.js";
import { TempoClient } from "./tempo-client.js";
import { registerPdfTools } from "./tools/pdf.js";
import { registerTempoTools } from "./tools/worklogs.js";

export interface TempoServerOptions {
  serverInstructions?: string;
}

/**
 * Creates a Tempo MCP server. In authenticated deployments callers pass the
 * per-user config, client, and scopes; the process-wide fallback token is
 * never used for an authenticated request.
 */
export async function createTempoServer(
  config?: TempoConfig,
  client?: TempoClient,
  scopes?: Iterable<TempoScope>,
  options: TempoServerOptions = {},
): Promise<McpServer> {
  const resolvedConfig = config ?? loadConfig(process.env);
  const resolvedClient = client ?? new TempoClient(resolvedConfig);

  const server = new McpServer({
    name: "tempo-mcp",
    version: "0.1.0",
    ...(options.serverInstructions ? { instructions: options.serverInstructions } : {}),
  });

  registerTempoTools(server, resolvedClient, { config: resolvedConfig, scopes });
  registerPdfTools(server);

  const catalog = await getSkillCatalog();
  registerSkillIndexResource(server, catalog);
  catalog.attach(server);

  return server;
}
