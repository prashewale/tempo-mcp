import { createMcpHandler } from "@modelcontextprotocol/server";
import { createTempoServer } from "../src/server-factory.js";

const handler = createMcpHandler(() => createTempoServer());

export async function GET(request: Request): Promise<Response> {
  return handler.fetch(request);
}

export async function POST(request: Request): Promise<Response> {
  return handler.fetch(request);
}

export async function DELETE(request: Request): Promise<Response> {
  return handler.fetch(request);
}

export async function OPTIONS(): Promise<Response> {
  return new Response(null, {
    status: 204,
    headers: {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET,POST,DELETE,OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization, MCP-Protocol-Version",
    },
  });
}
