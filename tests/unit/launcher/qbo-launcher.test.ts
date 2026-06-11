import { describe, it, expect, beforeEach, afterEach, jest } from '@jest/globals';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { z } from 'zod';
import { RegisterTool, configureRegisterToolDefaults, resetRegisterToolDefaults } from '../../../src/helpers/register-tool.js';
import { buildQboLauncherOptionsFromEnv } from '../../../src/launcher/qbo-launcher.js';
import { hashQboPayload } from '../../../src/policy/qbo-mutation-guard.js';
import type { ToolDefinition } from '../../../src/types/tool-definition.js';

type FakeToolDefinition = ToolDefinition<any>;

function makeServer() {
  return {
    tool: jest.fn(),
  } as unknown as McpServer;
}

function makeMutationToolDefinition(name: string): FakeToolDefinition {
  const schema =
    name === 'delete_purchase'
      ? z.object({ idOrEntity: z.any() })
      : z.object({ purchase: z.any() });

  return {
    name,
    description: `${name} description`,
    schema: schema as any,
    handler: jest.fn(async () => ({
      content: [{ type: 'text' as const, text: `${name} ok` }],
    })) as any,
  };
}

function makePurchasePayload(overrides: Record<string, unknown> = {}) {
  return {
    TotalAmt: '100.00',
    TxnDate: '2025-03-06',
    AccountRef: { value: '142' },
    ...overrides,
  };
}

function makeApprovalManifest(overrides: Record<string, unknown> = {}) {
  const approvedPayload = makePurchasePayload();
  return {
    approval_state: 'APPROVED_BY_KIRK_FOR_ONE_ACTION',
    action_id: 'ACTION-0001',
    approved_action_ids: ['ACTION-0001'],
    tool_name: 'create_purchase',
    operation: 'CREATE',
    entity_type: 'Purchase',
    approved_payload: approvedPayload,
    approved_payload_hash: hashQboPayload(approvedPayload),
    idempotency_key: 'idem-0001',
    realm_id: '9341454192481863',
    company_name: 'Personal Accounts (KL)',
    duplicate_precheck_status: 'PASS',
    sync_token_status: 'FRESH',
    ...overrides,
  };
}

describe('qbo launcher wiring', () => {
  const originalEnv = process.env;
  let tempDir: string | null = null;

  beforeEach(() => {
    process.env = { ...originalEnv };
    resetRegisterToolDefaults();
  });

  afterEach(() => {
    process.env = originalEnv;
    resetRegisterToolDefaults();
    jest.clearAllMocks();
    if (tempDir) {
      rmSync(tempDir, { recursive: true, force: true });
      tempDir = null;
    }
  });

  it('fails closed when GUARDED_WRITE has no approval manifest provider', async () => {
    const server = makeServer();
    configureRegisterToolDefaults(
      buildQboLauncherOptionsFromEnv({
        QUICKBOOKS_POLICY_MODE: 'GUARDED_WRITE',
      } as NodeJS.ProcessEnv)
    );

    const tool = makeMutationToolDefinition('create_purchase');
    expect(RegisterTool(server, tool)).toBe(true);

    const handler = (server.tool as jest.Mock).mock.calls[0][3] as (args: any) => Promise<any>;
    await expect(handler({ params: { purchase: makePurchasePayload() } })).rejects.toThrow(
      'QBO mutation authorization provider is required'
    );
    expect(tool.handler).not.toHaveBeenCalled();
  });

  it('permits a guarded mutation when a valid manifest-backed provider is supplied', async () => {
    tempDir = mkdtempSync(join(tmpdir(), 'qbo-launcher-'));
    const manifestPath = join(tempDir, 'approved-write-manifest.json');
    writeFileSync(manifestPath, JSON.stringify(makeApprovalManifest(), null, 2), 'utf8');

    const server = makeServer();
    configureRegisterToolDefaults(
      buildQboLauncherOptionsFromEnv({
        QUICKBOOKS_POLICY_MODE: 'GUARDED_WRITE',
        KL_QBO_WRITE_APPROVAL_MANIFEST_PATH: manifestPath,
      } as NodeJS.ProcessEnv)
    );

    const tool = makeMutationToolDefinition('create_purchase');
    expect(RegisterTool(server, tool)).toBe(true);

    const handler = (server.tool as jest.Mock).mock.calls[0][3] as (args: any) => Promise<any>;
    await expect(handler({ params: { purchase: makePurchasePayload() } })).resolves.toEqual({
      content: [{ type: 'text', text: 'create_purchase ok' }],
    });
    expect(tool.handler).toHaveBeenCalledTimes(1);
  });

  it('fails closed when the manifest action_id is not approved', () => {
    tempDir = mkdtempSync(join(tmpdir(), 'qbo-launcher-'));
    const manifestPath = join(tempDir, 'approved-write-manifest.json');
    writeFileSync(
      manifestPath,
      JSON.stringify(
        makeApprovalManifest({
          action_id: 'ACTION-OTHER',
          approved_action_ids: ['ACTION-0001'],
        }),
        null,
        2
      ),
      'utf8'
    );

    expect(() =>
      buildQboLauncherOptionsFromEnv({
        QUICKBOOKS_POLICY_MODE: 'GUARDED_WRITE',
        KL_QBO_WRITE_APPROVAL_MANIFEST_PATH: manifestPath,
      } as NodeJS.ProcessEnv)
    ).toThrow('action_id must be included in approved action ids');
  });

  it('fails closed when the manifest payload hash does not match', async () => {
    tempDir = mkdtempSync(join(tmpdir(), 'qbo-launcher-'));
    const manifestPath = join(tempDir, 'approved-write-manifest.json');
    writeFileSync(
      manifestPath,
      JSON.stringify(
        makeApprovalManifest({
          approved_payload_hash: '0'.repeat(64),
        }),
        null,
        2
      ),
      'utf8'
    );

    const server = makeServer();
    configureRegisterToolDefaults(
      buildQboLauncherOptionsFromEnv({
        QUICKBOOKS_POLICY_MODE: 'GUARDED_WRITE',
        KL_QBO_WRITE_APPROVAL_MANIFEST_PATH: manifestPath,
      } as NodeJS.ProcessEnv)
    );

    const tool = makeMutationToolDefinition('create_purchase');
    expect(RegisterTool(server, tool)).toBe(true);

    const handler = (server.tool as jest.Mock).mock.calls[0][3] as (args: any) => Promise<any>;
    await expect(handler({ params: { purchase: makePurchasePayload() } })).rejects.toThrow(
      'QBO payload hash mismatch'
    );
    expect(tool.handler).not.toHaveBeenCalled();
  });

  it('fails closed when the approved payload does not match the request payload', async () => {
    tempDir = mkdtempSync(join(tmpdir(), 'qbo-launcher-'));
    const manifestPath = join(tempDir, 'approved-write-manifest.json');
    writeFileSync(
      manifestPath,
      JSON.stringify(
        makeApprovalManifest({
          approved_payload: makePurchasePayload({ TotalAmt: '99.00' }),
          approved_payload_hash: hashQboPayload(makePurchasePayload({ TotalAmt: '99.00' })),
        }),
        null,
        2
      ),
      'utf8'
    );

    const server = makeServer();
    configureRegisterToolDefaults(
      buildQboLauncherOptionsFromEnv({
        QUICKBOOKS_POLICY_MODE: 'GUARDED_WRITE',
        KL_QBO_WRITE_APPROVAL_MANIFEST_PATH: manifestPath,
      } as NodeJS.ProcessEnv)
    );

    const tool = makeMutationToolDefinition('create_purchase');
    expect(RegisterTool(server, tool)).toBe(true);

    const handler = (server.tool as jest.Mock).mock.calls[0][3] as (args: any) => Promise<any>;
    await expect(handler({ params: { purchase: makePurchasePayload() } })).rejects.toThrow(
      'QBO requested payload does not match approved payload'
    );
    expect(tool.handler).not.toHaveBeenCalled();
  });

  it.each(['READ_ONLY', 'PREVIEW', 'POST_WRITE_VERIFY'] as const)(
    'does not expose mutation execution in %s',
    (mode) => {
      const server = makeServer();
      configureRegisterToolDefaults(
        buildQboLauncherOptionsFromEnv({
          QUICKBOOKS_POLICY_MODE: mode,
        } as NodeJS.ProcessEnv)
      );

      expect(RegisterTool(server, makeMutationToolDefinition('create_purchase'))).toBe(false);
      expect(RegisterTool(server, makeMutationToolDefinition('update_purchase'))).toBe(false);
      expect(RegisterTool(server, makeMutationToolDefinition('delete_purchase'))).toBe(false);
    }
  );

  it('keeps update_company_info blocked by default', () => {
    const server = makeServer();
    configureRegisterToolDefaults(
      buildQboLauncherOptionsFromEnv({
        QUICKBOOKS_POLICY_MODE: 'GUARDED_WRITE',
      } as NodeJS.ProcessEnv)
    );

    expect(RegisterTool(server, makeMutationToolDefinition('update_company_info'))).toBe(false);
  });
});
