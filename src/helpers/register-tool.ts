import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { ToolDefinition } from "../types/tool-definition.js";
import type { QboPolicyMode } from "../policy/qbo-policy-router.js";
import type { QboWriteAuthorizationProvider } from "../policy/qbo-mutation-guard.js";
import { z } from "zod";

export interface RegisterToolOptions {
  mode: QboPolicyMode;
  allowCompanyInfoUpdate?: boolean;
  writeAuthorizationProvider?: QboWriteAuthorizationProvider;
}

export function RegisterTool<T extends z.ZodType<any, any>>(
  server: McpServer,
  toolDefinition: ToolDefinition<T>
) {
  server.tool(
    toolDefinition.name,
    toolDefinition.description,
    { params: toolDefinition.schema },
    toolDefinition.handler
  );
}
