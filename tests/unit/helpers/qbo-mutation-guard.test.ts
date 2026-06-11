import { describe, it, expect, beforeEach, afterEach, jest } from '@jest/globals';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import type { ToolDefinition } from '../../../src/types/tool-definition.js';
import { RegisterTool } from '../../../src/helpers/register-tool.js';
import type { QboWriteAuthorizationEvidence } from '../../../src/policy/qbo-mutation-guard.js';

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

function makeAuthorization(
  overrides: Partial<QboWriteAuthorizationEvidence> = {}
): QboWriteAuthorizationEvidence {
  return {
    actionId: 'ACTION-0001',
    approvedActionIds: ['ACTION-0001'],
    toolName: 'create_purchase',
    operation: 'CREATE',
    entityType: 'Purchase',
    approvedPayload: makePurchasePayload(),
    idempotencyKey: 'idem-0001',
    realmId: '9341454192481863',
    companyName: 'Personal Accounts (KL)',
    duplicatePrecheckStatus: 'PASS',
    syncTokenStatus: 'FRESH',
    approvalState: 'APPROVED_BY_KIRK_FOR_ONE_ACTION',
    ...overrides,
  };
}

describe('qbo mutation guard', () => {
  const originalEnv = process.env;

  beforeEach(() => {
    process.env = { ...originalEnv };
  });

  afterEach(() => {
    process.env = originalEnv;
    jest.clearAllMocks();
  });

  it('blocks guarded writes when action_id is absent', async () => {
    const server = makeServer();
    const tool = makeMutationToolDefinition('create_purchase');
    RegisterTool(server, tool, {
      mode: 'GUARDED_WRITE',
      writeAuthorizationProvider: jest.fn(async () => makeAuthorization({ actionId: '', approvedActionIds: [] })),
    });

    const handler = (server.tool as jest.Mock).mock.calls[0][3] as (args: any) => Promise<any>;
    await expect(handler({ params: { purchase: makePurchasePayload() } })).rejects.toThrow(
      'QBO action_id is required'
    );
    expect(tool.handler).not.toHaveBeenCalled();
  });

  it('blocks guarded writes when action_id is not approved', async () => {
    const server = makeServer();
    const tool = makeMutationToolDefinition('create_purchase');
    RegisterTool(server, tool, {
      mode: 'GUARDED_WRITE',
      writeAuthorizationProvider: jest.fn(async () =>
        makeAuthorization({ approvedActionIds: ['ACTION-OTHER'] })
      ),
    });

    const handler = (server.tool as jest.Mock).mock.calls[0][3] as (args: any) => Promise<any>;
    await expect(handler({ params: { purchase: makePurchasePayload() } })).rejects.toThrow(
      'is not approved'
    );
    expect(tool.handler).not.toHaveBeenCalled();
  });

  it('blocks guarded writes when the approved tool name does not match', async () => {
    const server = makeServer();
    const tool = makeMutationToolDefinition('create_purchase');
    RegisterTool(server, tool, {
      mode: 'GUARDED_WRITE',
      writeAuthorizationProvider: jest.fn(async () =>
        makeAuthorization({ toolName: 'create_invoice', entityType: 'Invoice' })
      ),
    });

    const handler = (server.tool as jest.Mock).mock.calls[0][3] as (args: any) => Promise<any>;
    await expect(handler({ params: { purchase: makePurchasePayload() } })).rejects.toThrow(
      'QBO tool mismatch'
    );
    expect(tool.handler).not.toHaveBeenCalled();
  });

  it('blocks guarded writes when the payload differs from the approved payload', async () => {
    const server = makeServer();
    const tool = makeMutationToolDefinition('create_purchase');
    RegisterTool(server, tool, {
      mode: 'GUARDED_WRITE',
      writeAuthorizationProvider: jest.fn(async () =>
        makeAuthorization({
          approvedPayload: makePurchasePayload({ TotalAmt: '99.00' }),
        })
      ),
    });

    const handler = (server.tool as jest.Mock).mock.calls[0][3] as (args: any) => Promise<any>;
    await expect(handler({ params: { purchase: makePurchasePayload() } })).rejects.toThrow(
      'does not match approved payload'
    );
    expect(tool.handler).not.toHaveBeenCalled();
  });

  it('blocks guarded creates when duplicate precheck status is missing', async () => {
    const server = makeServer();
    const tool = makeMutationToolDefinition('create_purchase');
    RegisterTool(server, tool, {
      mode: 'GUARDED_WRITE',
      writeAuthorizationProvider: jest.fn(async () =>
        makeAuthorization({ duplicatePrecheckStatus: undefined })
      ),
    });

    const handler = (server.tool as jest.Mock).mock.calls[0][3] as (args: any) => Promise<any>;
    await expect(handler({ params: { purchase: makePurchasePayload() } })).rejects.toThrow(
      'duplicate precheck status is required'
    );
    expect(tool.handler).not.toHaveBeenCalled();
  });

  it('blocks guarded updates when sync token status is missing', async () => {
    const server = makeServer();
    const tool = makeMutationToolDefinition('update_purchase');
    RegisterTool(server, tool, {
      mode: 'GUARDED_WRITE',
      writeAuthorizationProvider: jest.fn(async () =>
        makeAuthorization({
          toolName: 'update_purchase',
          operation: 'UPDATE',
          approvedPayload: makePurchasePayload(),
          syncTokenStatus: undefined,
        })
      ),
    });

    const handler = (server.tool as jest.Mock).mock.calls[0][3] as (args: any) => Promise<any>;
    await expect(handler({ params: { purchase: makePurchasePayload() } })).rejects.toThrow(
      'SyncToken status is required'
    );
    expect(tool.handler).not.toHaveBeenCalled();
  });

  it('blocks guarded writes when realm or company guard fails', async () => {
    const server = makeServer();
    const tool = makeMutationToolDefinition('create_purchase');
    RegisterTool(server, tool, {
      mode: 'GUARDED_WRITE',
      writeAuthorizationProvider: jest.fn(async () =>
        makeAuthorization({ realmId: '0000000000000000' })
      ),
    });

    const handler = (server.tool as jest.Mock).mock.calls[0][3] as (args: any) => Promise<any>;
    await expect(handler({ params: { purchase: makePurchasePayload() } })).rejects.toThrow(
      'QBO realm mismatch'
    );
    expect(tool.handler).not.toHaveBeenCalled();

    const companyServer = makeServer();
    const companyTool = makeMutationToolDefinition('create_purchase');
    RegisterTool(companyServer, companyTool, {
      mode: 'GUARDED_WRITE',
      writeAuthorizationProvider: jest.fn(async () =>
        makeAuthorization({ companyName: 'Acme Corp' })
      ),
    });

    const companyHandler = (companyServer.tool as jest.Mock).mock.calls[0][3] as (args: any) => Promise<any>;
    await expect(companyHandler({ params: { purchase: makePurchasePayload() } })).rejects.toThrow(
      'QBO company mismatch'
    );
    expect(companyTool.handler).not.toHaveBeenCalled();
  });

  it('allows a guarded mutation only when all approval predicates pass', async () => {
    const server = makeServer();
    const tool = makeMutationToolDefinition('create_purchase');
    RegisterTool(server, tool, {
      mode: 'GUARDED_WRITE',
      writeAuthorizationProvider: jest.fn(async () => makeAuthorization()),
    });

    const handler = (server.tool as jest.Mock).mock.calls[0][3] as (args: any) => Promise<any>;
    await expect(handler({ params: { purchase: makePurchasePayload() } })).resolves.toEqual({
      content: [{ type: 'text', text: 'create_purchase ok' }],
    });
    expect(tool.handler).toHaveBeenCalledTimes(1);
  });

  it('blocks update_company_info by default', () => {
    const server = makeServer();
    const tool = makeMutationToolDefinition('update_company_info');

    expect(
      RegisterTool(server, tool, {
        mode: 'GUARDED_WRITE',
      })
    ).toBe(false);
    expect((server.tool as jest.Mock).mock.calls).toHaveLength(0);
  });
});
