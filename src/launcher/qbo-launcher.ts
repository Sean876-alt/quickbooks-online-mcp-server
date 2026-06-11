import fs from "node:fs";
import path from "node:path";
import type { RegisterToolOptions } from "../helpers/register-tool.js";
import {
  hashQboPayload,
  type QboMutationOperation,
  type QboWriteAuthorizationEvidence,
  type QboWriteAuthorizationProvider,
} from "../policy/qbo-mutation-guard.js";
import { resolveQboPolicyModeFromEnv } from "../policy/qbo-policy-router.js";

export const QBO_WRITE_APPROVAL_MANIFEST_PATH_ENV = "KL_QBO_WRITE_APPROVAL_MANIFEST_PATH";
export const QBO_WRITE_APPROVAL_MANIFEST_PATH_ENV_ALIAS = "QUICKBOOKS_WRITE_APPROVAL_MANIFEST_PATH";
export const QBO_ALLOW_UPDATE_COMPANY_INFO_ENV = "KL_QBO_ALLOW_UPDATE_COMPANY_INFO";
export const QBO_ALLOW_UPDATE_COMPANY_INFO_ENV_ALIAS = "QUICKBOOKS_ALLOW_UPDATE_COMPANY_INFO";

interface RawManifestContainer {
  write_authorization?: unknown;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function isExplicitTrue(value: string | undefined | null): boolean {
  return typeof value === "string" && /^(1|true|yes|on)$/i.test(value.trim());
}

function firstString(...values: unknown[]): string | undefined {
  for (const value of values) {
    if (typeof value === "string" && value.trim()) {
      return value.trim();
    }
  }
  return undefined;
}

function firstArray(...values: unknown[]): string[] | undefined {
  for (const value of values) {
    if (!Array.isArray(value)) {
      continue;
    }
    const items = value.map((item) => String(item).trim()).filter(Boolean);
    if (items.length > 0) {
      return items;
    }
  }
  return undefined;
}

function firstBoolean(...values: unknown[]): boolean | undefined {
  for (const value of values) {
    if (typeof value === "boolean") {
      return value;
    }
    if (typeof value === "string") {
      if (/^(1|true|yes|on)$/i.test(value.trim())) {
        return true;
      }
      if (/^(0|false|no|off)$/i.test(value.trim())) {
        return false;
      }
    }
  }
  return undefined;
}

function readManifestRoot(rawManifest: unknown): Record<string, unknown> {
  if (!isRecord(rawManifest)) {
    throw new Error("QBO write approval manifest must be a JSON object");
  }

  const container = rawManifest as RawManifestContainer;
  if (isRecord(container.write_authorization)) {
    return container.write_authorization;
  }

  return rawManifest;
}

function parseMutationOperation(value: unknown): QboMutationOperation {
  const normalized = typeof value === "string" ? value.trim().toUpperCase() : "";
  switch (normalized) {
    case "CREATE":
    case "UPDATE":
    case "DELETE":
      return normalized;
    default:
      throw new Error(`Unsupported QBO write mutation operation: ${String(value)}`);
  }
}

function readApprovedPayload(manifest: Record<string, unknown>): unknown {
  if ("approved_payload" in manifest) {
    return manifest.approved_payload;
  }
  if ("payload" in manifest) {
    return manifest.payload;
  }
  if ("request_payload" in manifest) {
    return manifest.request_payload;
  }
  throw new Error("QBO write approval manifest is missing approved payload data");
}

function loadWriteAuthorizationEvidenceFromManifestPath(
  manifestPath: string
): QboWriteAuthorizationEvidence {
  const resolvedPath = path.resolve(manifestPath);
  if (!fs.existsSync(resolvedPath)) {
    throw new Error(`QBO write approval manifest not found: ${resolvedPath}`);
  }

  const rawText = fs.readFileSync(resolvedPath, "utf8");
  const parsed = JSON.parse(rawText) as unknown;
  const manifest = readManifestRoot(parsed);

  const actionId = firstString(manifest.action_id, manifest.actionId);
  const approvedActionIds = firstArray(
    manifest.approved_action_ids,
    manifest.approvedActionIds,
    manifest.action_ids,
    manifest.actionIds
  ) ?? [];
  const toolName = firstString(manifest.tool_name, manifest.toolName);
  const operation = parseMutationOperation(
    firstString(
      manifest.operation,
      manifest.mutation_type,
      manifest.mutationType,
      manifest.permitted_mutation_type,
      manifest.permittedMutationType
    )
  );
  const entityType = firstString(
    manifest.entity_type,
    manifest.entityType,
    manifest.permitted_entity_type,
    manifest.permittedEntityType
  );
  const approvedPayload = readApprovedPayload(manifest);
  const approvedPayloadHash = firstString(
    manifest.approved_payload_hash,
    manifest.approvedPayloadHash,
    manifest.payload_hash,
    manifest.payloadHash
  ) ?? hashQboPayload(approvedPayload);
  const idempotencyKey = firstString(manifest.idempotency_key, manifest.idempotencyKey);
  const realmId = firstString(manifest.realm_id, manifest.realmId);
  const companyName = firstString(manifest.company_name, manifest.companyName);
  const duplicatePrecheckStatus = firstString(
    manifest.duplicate_precheck_status,
    manifest.duplicatePrecheckStatus
  );
  const syncTokenStatus = firstString(manifest.sync_token_status, manifest.syncTokenStatus);
  const approvalState = firstString(manifest.approval_state, manifest.approvalState);
  const approvedExecutionManifestActionIds = firstArray(
    manifest.approved_execution_manifest_action_ids,
    manifest.approvedExecutionManifestActionIds
  );
  const approvalRegistryActionIds = firstArray(
    manifest.approval_registry_action_ids,
    manifest.approvalRegistryActionIds
  );
  const adminAuthorized = firstBoolean(manifest.admin_authorized, manifest.adminAuthorized);

  if (!actionId) {
    throw new Error("QBO write approval manifest is missing action_id");
  }
  const approvedActionUniverse = new Set([
    ...approvedActionIds,
    ...(approvedExecutionManifestActionIds ?? []),
    ...(approvalRegistryActionIds ?? []),
  ]);
  if (approvedActionUniverse.size === 0) {
    throw new Error("QBO write approval manifest is missing approved action ids");
  }
  if (!approvedActionUniverse.has(actionId)) {
    throw new Error("QBO write approval manifest action_id must be included in approved action ids");
  }
  if (!toolName) {
    throw new Error("QBO write approval manifest is missing tool_name");
  }
  if (!entityType) {
    throw new Error("QBO write approval manifest is missing entity_type");
  }
  if (!idempotencyKey) {
    throw new Error("QBO write approval manifest is missing idempotency_key");
  }
  if (!realmId) {
    throw new Error("QBO write approval manifest is missing realm_id");
  }
  if (!companyName) {
    throw new Error("QBO write approval manifest is missing company_name");
  }
  if (!approvalState) {
    throw new Error("QBO write approval manifest is missing approval_state");
  }

  return {
    actionId,
    approvedActionIds: [...approvedActionUniverse],
    toolName,
    operation,
    entityType,
    approvedPayload,
    approvedPayloadHash,
    idempotencyKey,
    realmId,
    companyName,
    duplicatePrecheckStatus,
    syncTokenStatus,
    approvalState,
    approvedExecutionManifestActionIds,
    approvalRegistryActionIds,
    adminAuthorized,
  };
}

export function createWriteAuthorizationProviderFromManifestPath(
  manifestPath: string
): QboWriteAuthorizationProvider {
  const evidence = loadWriteAuthorizationEvidenceFromManifestPath(manifestPath);
  return async () => evidence;
}

export function createWriteAuthorizationProviderFromEnv(
  env: NodeJS.ProcessEnv = process.env
): QboWriteAuthorizationProvider | undefined {
  const manifestPath = env[QBO_WRITE_APPROVAL_MANIFEST_PATH_ENV] ??
    env[QBO_WRITE_APPROVAL_MANIFEST_PATH_ENV_ALIAS];
  if (!manifestPath || !manifestPath.trim()) {
    return undefined;
  }
  return createWriteAuthorizationProviderFromManifestPath(manifestPath);
}

export function buildQboLauncherOptionsFromEnv(
  env: NodeJS.ProcessEnv = process.env
): RegisterToolOptions {
  return {
    mode: resolveQboPolicyModeFromEnv(env),
    allowCompanyInfoUpdate: isExplicitTrue(
      env[QBO_ALLOW_UPDATE_COMPANY_INFO_ENV] ??
        env[QBO_ALLOW_UPDATE_COMPANY_INFO_ENV_ALIAS]
    ),
    writeAuthorizationProvider: createWriteAuthorizationProviderFromEnv(env),
  };
}
