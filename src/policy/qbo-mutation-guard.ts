import { createHash } from "node:crypto";
import { assertKlConnectionGuard, type QboPolicyMode } from "./qbo-policy-router.js";

export type QboMutationOperation = "CREATE" | "UPDATE" | "DELETE";

export interface QboWriteAuthorizationRequest {
  mode: QboPolicyMode;
  toolName: string;
  requestedPayload: unknown;
}

export interface QboWriteAuthorizationEvidence {
  actionId: string;
  approvedActionIds: readonly string[];
  toolName: string;
  operation: QboMutationOperation;
  entityType: string;
  approvedPayload: unknown;
  approvedPayloadHash?: string;
  idempotencyKey: string;
  realmId: string;
  companyName?: string | null;
  duplicatePrecheckStatus?: string | null;
  syncTokenStatus?: string | null;
  approvalState?: string | null;
  approvedExecutionManifestActionIds?: readonly string[];
  approvalRegistryActionIds?: readonly string[];
  adminAuthorized?: boolean;
}

export type QboWriteAuthorizationProvider = (
  request: QboWriteAuthorizationRequest
) => Promise<QboWriteAuthorizationEvidence | null> | QboWriteAuthorizationEvidence | null;

export interface QboWriteGuardOptions {
  allowCompanyInfoUpdate?: boolean;
}

const SAFE_CREATE_DUPLICATE_STATUSES = new Set(["PASS", "CLEAR", "DUPLICATE_CLEAR", "UNIQUE"]);
const SAFE_SYNC_TOKEN_STATUSES = new Set(["FRESH", "READY"]);

export function isQboMutationToolName(toolName: string): boolean {
  return (
    toolName.startsWith("create_") ||
    toolName.startsWith("update_") ||
    toolName.startsWith("delete_")
  );
}

export function getQboMutationOperation(toolName: string): QboMutationOperation | null {
  if (toolName.startsWith("create_")) {
    return "CREATE";
  }

  if (toolName.startsWith("update_")) {
    return "UPDATE";
  }

  if (toolName.startsWith("delete_")) {
    return "DELETE";
  }

  return null;
}

export function getQboEntityTypeFromToolName(toolName: string): string | null {
  const prefix = toolName.match(/^(create|update|delete)_/);
  if (!prefix) {
    return null;
  }

  const suffix = toolName.slice(prefix[0].length);
  return suffix
    .split("_")
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join("");
}

export function extractQboMutationPayload(args: unknown): unknown {
  if (!args || typeof args !== "object") {
    return args;
  }

  const params = (args as { params?: unknown }).params;
  if (!params || typeof params !== "object" || Array.isArray(params)) {
    return params ?? args;
  }

  const entries = Object.entries(params as Record<string, unknown>);
  if (entries.length === 1) {
    return entries[0][1];
  }

  return params;
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function normalizeApprovedActionIds(authorization: QboWriteAuthorizationEvidence): string[] {
  const approvedActionIds = [
    ...(authorization.approvedActionIds ?? []),
    ...(authorization.approvedExecutionManifestActionIds ?? []),
    ...(authorization.approvalRegistryActionIds ?? []),
  ].map((actionId) => actionId.trim()).filter(Boolean);

  return [...new Set(approvedActionIds)];
}

function canonicalizeValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeValue(item));
  }

  if (value && typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>)
      .sort(([leftKey], [rightKey]) => leftKey.localeCompare(rightKey))
      .map(([key, item]) => [key, canonicalizeValue(item)] as const);
    return Object.fromEntries(entries);
  }

  return value;
}

function canonicalJsonText(value: unknown): string {
  const canonical = canonicalizeValue(value);
  if (canonical === undefined) {
    return "undefined";
  }
  return JSON.stringify(canonical);
}

export function hashQboPayload(payload: unknown): string {
  return createHash("sha256").update(canonicalJsonText(payload)).digest("hex");
}

function payloadsMatch(left: unknown, right: unknown): boolean {
  return hashQboPayload(left) === hashQboPayload(right);
}

export function assertQboMutationAuthorization(
  request: QboWriteAuthorizationRequest,
  authorization: QboWriteAuthorizationEvidence | null | undefined,
  options: QboWriteGuardOptions = {}
): void {
  if (request.mode !== "GUARDED_WRITE") {
    throw new Error(`QBO mutation blocked outside GUARDED_WRITE mode: ${request.mode}`);
  }

  if (!authorization) {
    throw new Error(`QBO mutation authorization is required for ${request.toolName}`);
  }

  if (request.toolName === "update_company_info" && !options.allowCompanyInfoUpdate) {
    throw new Error("update_company_info is blocked by default and requires separate admin authorization");
  }

  assertKlConnectionGuard({
    realmId: authorization.realmId,
    companyName: authorization.companyName,
  });

  if (!isNonEmptyString(authorization.actionId)) {
    throw new Error("QBO action_id is required for guarded write authorization");
  }

  const approvedActionIds = normalizeApprovedActionIds(authorization);
  if (approvedActionIds.length === 0) {
    throw new Error("QBO approved_action_ids or approval registry ids are required");
  }

  if (!approvedActionIds.includes(authorization.actionId.trim())) {
    throw new Error(`QBO action_id ${authorization.actionId} is not approved`);
  }

  if (!isNonEmptyString(authorization.toolName)) {
    throw new Error("QBO approved tool name is required");
  }

  if (authorization.toolName !== request.toolName) {
    throw new Error(`QBO tool mismatch: expected ${authorization.toolName}, received ${request.toolName}`);
  }

  const operation = getQboMutationOperation(request.toolName);
  if (operation === null) {
    throw new Error(`QBO tool ${request.toolName} is not a mutation tool`);
  }

  if (authorization.operation !== operation) {
    throw new Error(`QBO operation mismatch: expected ${authorization.operation}, received ${operation}`);
  }

  const entityType = getQboEntityTypeFromToolName(request.toolName);
  if (entityType === null) {
    throw new Error(`QBO entity type could not be derived from ${request.toolName}`);
  }

  if (authorization.entityType !== entityType) {
    throw new Error(`QBO entity mismatch: expected ${authorization.entityType}, received ${entityType}`);
  }

  if (!isNonEmptyString(authorization.idempotencyKey)) {
    throw new Error("QBO idempotency key is required for guarded write authorization");
  }

  if (!payloadsMatch(request.requestedPayload, authorization.approvedPayload)) {
    throw new Error("QBO requested payload does not match approved payload");
  }

  if (authorization.approvedPayloadHash) {
    const requestedPayloadHash = hashQboPayload(request.requestedPayload);
    if (requestedPayloadHash !== authorization.approvedPayloadHash) {
      throw new Error("QBO payload hash mismatch");
    }
  }

  if (operation === "CREATE") {
    const status = (authorization.duplicatePrecheckStatus || "").trim().toUpperCase();
    if (!status) {
      throw new Error("QBO duplicate precheck status is required for create operations");
    }
    if (!SAFE_CREATE_DUPLICATE_STATUSES.has(status)) {
      throw new Error(`QBO duplicate precheck status is not safe for create operations: ${status}`);
    }
  }

  if (operation === "UPDATE" || operation === "DELETE") {
    const status = (authorization.syncTokenStatus || "").trim().toUpperCase();
    if (!status) {
      throw new Error("QBO SyncToken status is required for update/delete operations");
    }
    if (!SAFE_SYNC_TOKEN_STATUSES.has(status)) {
      throw new Error(`QBO SyncToken status is not safe for update/delete operations: ${status}`);
    }
  }

  if (request.toolName === "update_company_info" && authorization.adminAuthorized !== true) {
    throw new Error("update_company_info requires separate admin authorization");
  }
}

export async function resolveQboMutationAuthorization(
  request: QboWriteAuthorizationRequest,
  provider: QboWriteAuthorizationProvider | undefined,
  options: QboWriteGuardOptions = {}
): Promise<QboWriteAuthorizationEvidence> {
  if (!provider) {
    throw new Error(`QBO mutation authorization provider is required for ${request.toolName}`);
  }

  const authorization = await provider(request);
  assertQboMutationAuthorization(request, authorization, options);
  return authorization as QboWriteAuthorizationEvidence;
}
