import { McpServer } from "@modelcontextprotocol/server";
import { loadConfig } from "./config.js";
import { TempoClient } from "./tempo-client.js";
import { registerTempoTools } from "./tools/worklogs.js";

export function createTempoServer(): McpServer {
  const config = loadConfig(process.env);
  const client = new TempoClient(config);

  const server = new McpServer({
    name: "tempo-mcp",
    version: "0.1.0",
  });

  registerTempoTools(server, client);
  return server;
}
