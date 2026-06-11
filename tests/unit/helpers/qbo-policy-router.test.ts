import { describe, it, expect, beforeEach, afterEach, jest } from '@jest/globals';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { ToolDefinition } from '../../../src/types/tool-definition.js';
import {
  assertKlConnectionGuard,
  classifyQboToolExposure,
  filterQboToolDefinitions,
  getQboExposureDecision,
  isToolAllowedByMode,
  resolveQboPolicyMode,
  resolveQboPolicyModeFromEnv,
} from '../../../src/policy/qbo-policy-router.js';
import { RegisterTool } from '../../../src/helpers/register-tool.js';

type FakeToolDefinition = ToolDefinition<any>;

function makeToolDefinition(name: string): FakeToolDefinition {
  return {
    name,
    description: `${name} description`,
    schema: {} as any,
    handler: jest.fn() as any,
  };
}

function makeServer() {
  return {
    tool: jest.fn(),
  } as unknown as McpServer;
}

describe('qbo policy router', () => {
  const originalEnv = process.env;

  beforeEach(() => {
    process.env = { ...originalEnv };
  });

  afterEach(() => {
    process.env = originalEnv;
    jest.clearAllMocks();
  });

  it('classifies tool exposure by name prefix and report allowlist', () => {
    expect(classifyQboToolExposure('create_purchase')).toBe('write');
    expect(classifyQboToolExposure('update_transfer')).toBe('write');
    expect(classifyQboToolExposure('delete_journal_entry')).toBe('write');
    expect(classifyQboToolExposure('get_balance_sheet')).toBe('report');
    expect(classifyQboToolExposure('search_accounts')).toBe('read');
    expect(classifyQboToolExposure('get_company_info')).toBe('read');
  });

  it('defaults to READ_ONLY and parses env aliases', () => {
    expect(resolveQboPolicyMode(undefined)).toBe('READ_ONLY');
    expect(resolveQboPolicyMode('preview')).toBe('PREVIEW');

    process.env.QUICKBOOKS_POLICY_MODE = 'guarded_write';
    expect(resolveQboPolicyModeFromEnv(process.env)).toBe('GUARDED_WRITE');

    delete process.env.QUICKBOOKS_POLICY_MODE;
    process.env.KL_QBO_POLICY_MODE = 'post_write_verify';
    expect(resolveQboPolicyModeFromEnv(process.env)).toBe('POST_WRITE_VERIFY');
  });

  it('fails closed on unsupported mode strings', () => {
    expect(() => resolveQboPolicyMode('live_write')).toThrow('Unsupported QBO policy mode');
  });

  it('filters tools according to mode', () => {
    const tools = [
      makeToolDefinition('get_company_info'),
      makeToolDefinition('get_balance_sheet'),
      makeToolDefinition('create_purchase'),
    ];

    expect(filterQboToolDefinitions(tools, 'READ_ONLY').map((tool) => tool.name)).toEqual([
      'get_company_info',
      'get_balance_sheet',
    ]);

    expect(filterQboToolDefinitions(tools, 'PREVIEW').map((tool) => tool.name)).toEqual([
      'get_company_info',
      'get_balance_sheet',
    ]);

    expect(filterQboToolDefinitions(tools, 'POST_WRITE_VERIFY').map((tool) => tool.name)).toEqual([
      'get_company_info',
    ]);

    expect(filterQboToolDefinitions(tools, 'GUARDED_WRITE').map((tool) => tool.name)).toEqual([
      'get_company_info',
      'get_balance_sheet',
      'create_purchase',
    ]);
  });

  it('blocks write tools in READ_ONLY, PREVIEW, and POST_WRITE_VERIFY modes', () => {
    for (const mode of ['READ_ONLY', 'PREVIEW', 'POST_WRITE_VERIFY'] as const) {
      expect(isToolAllowedByMode('create_purchase', mode)).toBe(false);
      expect(isToolAllowedByMode('update_purchase', mode)).toBe(false);
      expect(isToolAllowedByMode('delete_purchase', mode)).toBe(false);
    }
  });

  it('blocks update_company_info by default even in GUARDED_WRITE mode', () => {
    expect(isToolAllowedByMode('update_company_info', 'GUARDED_WRITE')).toBe(false);
    expect(
      filterQboToolDefinitions([makeToolDefinition('update_company_info')], 'GUARDED_WRITE').map(
        (tool) => tool.name
      )
    ).toEqual([]);
  });

  it('reports the exposure decision for a tool in a given mode', () => {
    const decision = getQboExposureDecision('get_profit_and_loss', 'POST_WRITE_VERIFY');
    expect(decision).toEqual({
      toolName: 'get_profit_and_loss',
      exposure: 'report',
      allowed: false,
    });
  });

  it('registers only tools allowed by the current mode', () => {
    const server = makeServer();

    expect(RegisterTool(server, makeToolDefinition('search_accounts'), { mode: 'READ_ONLY' })).toBe(true);
    expect(RegisterTool(server, makeToolDefinition('create_purchase'), { mode: 'READ_ONLY' })).toBe(false);

    expect((server.tool as jest.Mock).mock.calls).toHaveLength(1);
    expect((server.tool as jest.Mock).mock.calls[0][0]).toBe('search_accounts');
  });

  it('allows guarded writes when the mode is GUARDED_WRITE', () => {
    const server = makeServer();

    expect(RegisterTool(server, makeToolDefinition('create_purchase'), { mode: 'GUARDED_WRITE' })).toBe(true);
    expect((server.tool as jest.Mock).mock.calls).toHaveLength(1);
    expect((server.tool as jest.Mock).mock.calls[0][0]).toBe('create_purchase');
  });

  it('validates the KL realm and company guard', () => {
    expect(() =>
      assertKlConnectionGuard({
        realmId: '9341454192481863',
        companyName: 'Personal Accounts (KL)',
      })
    ).not.toThrow();

    expect(() =>
      assertKlConnectionGuard({
        realmId: '0000000000000000',
        companyName: 'Personal Accounts (KL)',
      })
    ).toThrow('QBO realm mismatch');

    expect(() =>
      assertKlConnectionGuard({
        realmId: '9341454192481863',
        companyName: 'Acme Corp',
      })
    ).toThrow('QBO company mismatch');
  });

  it('keeps the write surface blocked in POST_WRITE_VERIFY mode', () => {
    expect(isToolAllowedByMode('create_purchase', 'POST_WRITE_VERIFY')).toBe(false);
    expect(isToolAllowedByMode('update_purchase', 'POST_WRITE_VERIFY')).toBe(false);
    expect(isToolAllowedByMode('delete_purchase', 'POST_WRITE_VERIFY')).toBe(false);
  });
});
