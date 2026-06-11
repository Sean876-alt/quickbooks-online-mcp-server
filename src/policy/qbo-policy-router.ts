import type { ToolDefinition } from "../types/tool-definition.js";

export type QboPolicyMode =
  | "READ_ONLY"
  | "PREVIEW"
  | "GUARDED_WRITE"
  | "POST_WRITE_VERIFY";

export type QboToolExposure = "read" | "report" | "write";

export interface QboPolicyRouterOptions {
  mode?: QboPolicyMode;
  allowCompanyInfoUpdate?: boolean;
}

export interface KlConnectionGuard {
  realmId: string;
  companyName?: string | null;
}

export interface KlConnectionGuardOptions {
  expectedRealmId?: string;
  companyNamePatterns?: Array<string | RegExp>;
}

export interface ToolExposureDecision {
  toolName: string;
  exposure: QboToolExposure;
  allowed: boolean;
}

const DEFAULT_POLICY_MODE: QboPolicyMode = "READ_ONLY";
const KL_REALM_ID = "9341454192481863";

const REPORT_TOOL_NAMES = new Set<string>([
  "get_balance_sheet",
  "get_profit_and_loss",
  "get_cash_flow",
  "get_trial_balance",
  "get_general_ledger",
  "get_customer_sales",
  "get_aged_receivables",
  "get_customer_balance",
  "get_aged_payables",
  "get_vendor_expenses",
  "get_vendor_balance",
  "search_budgets",
]);

const DEFAULT_COMPANY_NAME_PATTERNS: Array<string | RegExp> = [
  /Personal Accounts/i,
  /\bKL\b/i,
];

export function resolveQboPolicyMode(
  rawMode: string | undefined | null
): QboPolicyMode {
  const normalized = (rawMode || "").trim().toUpperCase();
  if (!normalized) {
    return DEFAULT_POLICY_MODE;
  }

  switch (normalized) {
    case "READ_ONLY":
    case "PREVIEW":
    case "GUARDED_WRITE":
    case "POST_WRITE_VERIFY":
      return normalized;
    default:
      throw new Error(`Unsupported QBO policy mode: ${rawMode}`);
  }
}

export function resolveQboPolicyModeFromEnv(
  env: NodeJS.ProcessEnv = process.env
): QboPolicyMode {
  return resolveQboPolicyMode(
    env.QUICKBOOKS_POLICY_MODE ?? env.KL_QBO_MCP_MODE ?? env.KL_QBO_POLICY_MODE
  );
}

export function classifyQboToolExposure(toolName: string): QboToolExposure {
  if (
    toolName.startsWith("create_") ||
    toolName.startsWith("update_") ||
    toolName.startsWith("delete_")
  ) {
    return "write";
  }

  if (REPORT_TOOL_NAMES.has(toolName)) {
    return "report";
  }

  return "read";
}

export function isToolAllowedByMode(
  toolName: string,
  mode: QboPolicyMode,
  options: QboPolicyRouterOptions = {}
): boolean {
  const exposure = classifyQboToolExposure(toolName);

  if (toolName === "update_company_info" && !options.allowCompanyInfoUpdate) {
    return false;
  }

  switch (mode) {
    case "GUARDED_WRITE":
      return true;
    case "READ_ONLY":
    case "PREVIEW":
      return exposure !== "write";
    case "POST_WRITE_VERIFY":
      return exposure === "read";
    default: {
      const neverMode: never = mode;
      return neverMode;
    }
  }
}

export function getQboExposureDecision(
  toolName: string,
  mode: QboPolicyMode,
  options: QboPolicyRouterOptions = {}
): ToolExposureDecision {
  const exposure = classifyQboToolExposure(toolName);
  return {
    toolName,
    exposure,
    allowed: isToolAllowedByMode(toolName, mode, options),
  };
}

export function filterQboToolDefinitions<T extends ToolDefinition<any>>(
  toolDefinitions: readonly T[],
  mode: QboPolicyMode,
  options: QboPolicyRouterOptions = {}
): T[] {
  return toolDefinitions.filter((toolDefinition) =>
    isToolAllowedByMode(toolDefinition.name, mode, options)
  );
}

function matchesCompanyName(
  companyName: string,
  patterns: Array<string | RegExp>
): boolean {
  return patterns.some((pattern) => {
    if (typeof pattern === "string") {
      return companyName.toLowerCase().includes(pattern.toLowerCase());
    }
    return pattern.test(companyName);
  });
}

export function assertKlConnectionGuard(
  guard: KlConnectionGuard,
  options: KlConnectionGuardOptions = {}
): void {
  const expectedRealmId = options.expectedRealmId ?? KL_REALM_ID;
  const patterns = options.companyNamePatterns ?? DEFAULT_COMPANY_NAME_PATTERNS;

  if (guard.realmId !== expectedRealmId) {
    throw new Error(
      `QBO realm mismatch: expected ${expectedRealmId}, received ${guard.realmId}`
    );
  }

  if (!guard.companyName) {
    throw new Error("QBO company name is required for KL connection guard");
  }

  if (!matchesCompanyName(guard.companyName, patterns)) {
    throw new Error(
      `QBO company mismatch: expected company name to match one of ${patterns
        .map((pattern) => pattern.toString())
        .join(", ")}`
    );
  }
}

export const QBO_POLICY_DEFAULTS = {
  mode: DEFAULT_POLICY_MODE,
  realmId: KL_REALM_ID,
  companyNamePatterns: DEFAULT_COMPANY_NAME_PATTERNS,
} as const;
