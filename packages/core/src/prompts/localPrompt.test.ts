/**
 * @license
 * Copyright 2026 Google LLC
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { renderLocalSystemPrompt } from './localPrompt.js';
import { PromptProvider } from './promptProvider.js';
import { ApprovalMode } from '../policy/types.js';
import { TopicState } from '../config/topicState.js';
import {
  DEFAULT_GEMINI_MODEL,
  DEFAULT_GEMINI_MODEL_AUTO,
  GEMINI_MODEL_ALIAS_AUTO,
  GEMINI_MODEL_ALIAS_FLASH,
  GEMINI_MODEL_ALIAS_FLASH_LITE,
  GEMINI_MODEL_ALIAS_PRO,
  PREVIEW_GEMINI_MODEL,
  PREVIEW_GEMINI_MODEL_AUTO,
  QWEN_LOCAL_MODEL,
  resolveClassifierModel,
  resolveModel,
  type ModelCapabilityContext,
} from '../config/models.js';
import {
  DeclarativeTool,
  Kind,
  type ToolInvocation,
  type ToolResult,
} from '../tools/tools.js';
import { createMockMessageBus } from '../test-utils/mock-message-bus.js';
import type { Config } from '../config/config.js';
import { Config as RealConfig } from '../config/config.js';
import { AuthType } from '../core/contentGenerator.js';
import { getCodeAssistServer } from '../code_assist/codeAssist.js';
import { getExperiments } from '../code_assist/experiments/experiments.js';
import { fetchAdminControls } from '../code_assist/admin/admin_controls.js';
import type { ToolRegistry } from '../tools/tool-registry.js';
import {
  UPDATE_TOPIC_TOOL_NAME,
  WEB_SEARCH_TOOL_NAME,
} from '../tools/tool-names.js';
import { DEFAULT_MODEL_CONFIGS } from '../config/defaultModelConfigs.js';
import { ModelConfigService } from '../services/modelConfigService.js';

vi.mock('../utils/gitUtils', () => ({
  isGitRepository: vi.fn().mockReturnValue(false),
}));

vi.mock('../code_assist/codeAssist.js', () => ({
  getCodeAssistServer: vi.fn(),
  createCodeAssistContentGenerator: vi.fn(),
}));

vi.mock('../code_assist/experiments/experiments.js', () => ({
  getExperiments: vi.fn(),
}));

vi.mock('../code_assist/admin/admin_controls.js', () => ({
  fetchAdminControls: vi.fn(),
}));

class SchemaTestTool extends DeclarativeTool<object, ToolResult> {
  constructor() {
    super(
      'schema_test_tool',
      'Schema Test Tool',
      'A test tool for schema checks',
      Kind.Read,
      {
        type: 'object',
        properties: {
          path: { type: 'string' },
        },
        required: ['path'],
      },
      createMockMessageBus(),
    );
  }

  build(_params: object): ToolInvocation<object, ToolResult> {
    throw new Error('Not implemented');
  }
}

describe('renderLocalSystemPrompt & PromptProvider local mode', () => {
  let mockConfig: Config;
  let topicState: TopicState;

  beforeEach(() => {
    vi.stubEnv('GEMINI_SYSTEM_MD', '');
    vi.stubEnv('GEMINI_WRITE_SYSTEM_MD', '');
    vi.stubEnv('SANDBOX', '');
    vi.stubEnv('GEMINI_LOCAL', '');
    vi.stubEnv('GEMINI_LOCAL_URL', '');
    vi.stubEnv('GEMINI_OPENAI_BASE_URL', '');
    vi.stubEnv('OPENAI_BASE_URL', '');
    vi.stubEnv('GEMINI_LOCAL_MODEL', '');

    topicState = new TopicState();
    const mockToolRegistry = {
      getAllToolNames: vi
        .fn()
        .mockReturnValue([
          'read_file',
          'grep_search',
          'glob',
          'replace',
          'write_file',
          'run_shell_command',
        ]),
      getAllTools: vi.fn().mockReturnValue([]),
    };

    mockConfig = {
      get config() {
        return this as unknown as Config;
      },
      get toolRegistry() {
        return mockToolRegistry as unknown as ToolRegistry;
      },
      getToolRegistry: vi.fn().mockReturnValue(mockToolRegistry),
      getProjectRoot: vi.fn().mockReturnValue('/tmp/project'),
      topicState,
      getEnableShellOutputEfficiency: vi.fn().mockReturnValue(true),
      getSandboxEnabled: vi.fn().mockReturnValue(false),
      storage: {
        getProjectTempDir: vi.fn().mockReturnValue('/tmp/project-temp'),
        getPlansDir: vi.fn().mockReturnValue('/tmp/project/.gemini/plans'),
        getProjectMemoryDir: vi
          .fn()
          .mockReturnValue('/tmp/project-temp/memory'),
        getProjectTempTrackerDir: vi
          .fn()
          .mockReturnValue('/tmp/project-temp/tracker'),
      },
      isInteractive: vi.fn().mockReturnValue(true),
      isInteractiveShellEnabled: vi.fn().mockReturnValue(false),
      isTopicUpdateNarrationEnabled: vi.fn().mockReturnValue(false),
      isLocalModelMode: vi.fn().mockReturnValue(true),
      getSkillManager: vi.fn().mockReturnValue({
        getSkills: vi.fn().mockReturnValue([]),
      }),
      getActiveModel: vi.fn().mockReturnValue(QWEN_LOCAL_MODEL),
      getAgentRegistry: vi.fn().mockReturnValue({
        getAllDefinitions: vi.fn().mockReturnValue([]),
        getDefinition: vi.fn().mockReturnValue(undefined),
      }),
      getApprovedPlanPath: vi.fn().mockReturnValue(undefined),
      getApprovalMode: vi.fn().mockReturnValue(ApprovalMode.DEFAULT),
      isTrackerEnabled: vi.fn().mockReturnValue(false),
      getHasAccessToPreviewModel: vi.fn().mockReturnValue(true),
      getGemini31LaunchedSync: vi.fn().mockReturnValue(false),
    } as unknown as Config;
  });

  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it('produces a compact prompt (< 5000 chars and > 75% smaller than standard snippets prompt)', () => {
    const provider = new PromptProvider();
    const localPrompt = provider.getCoreSystemPrompt(mockConfig);

    vi.mocked(mockConfig.isLocalModelMode).mockReturnValue(false);
    vi.mocked(mockConfig.getActiveModel).mockReturnValue(PREVIEW_GEMINI_MODEL);
    const standardPrompt = provider.getCoreSystemPrompt(mockConfig);

    expect(localPrompt.length).toBeLessThan(2_100);
    expect(localPrompt.length).toBeLessThan(standardPrompt.length * 0.25);

    // Core coding and tool discipline rules
    expect(localPrompt).toContain('read_file');
    expect(localPrompt).toContain('show_line_numbers');
    expect(localPrompt).toContain('grep_search');
    expect(localPrompt).toContain('glob');
    expect(localPrompt).toContain('replace');
    expect(localPrompt).toContain('edits');
    expect(localPrompt).toContain('write_file');
    expect(localPrompt).toContain('run_shell_command');
    expect(localPrompt).toContain('timeout_ms');
    expect(localPrompt).toContain('binary_inspect');
    expect(localPrompt).toContain('Never fabricate');
  });

  it('remains 100% byte-identical even when topicState changes or topicUpdateNarrationOverride is true', () => {
    const provider = new PromptProvider();

    topicState.setTopic('Initial Topic');
    const prompt1 = provider.getCoreSystemPrompt(
      mockConfig,
      undefined,
      undefined,
      true,
    );

    topicState.setTopic('Different Topic Later In Session');
    const prompt2 = provider.getCoreSystemPrompt(
      mockConfig,
      undefined,
      undefined,
      true,
    );

    expect(prompt1).toBe(prompt2);
    expect(prompt1).not.toContain('[Active Topic:');
  });

  it('supports skills, subagents, sandbox notice, and string or hierarchical user memory', () => {
    const prompt = renderLocalSystemPrompt({
      interactive: true,
      approvalMode: ApprovalMode.DEFAULT,
      subAgents: [
        {
          name: 'codebase_investigator',
          description: 'Analyzes complex repository structures.',
        },
      ],
      skills: [
        {
          name: 'unit-testing',
          description: 'Writes thorough vitest suites.',
          location: '/skills/unit-testing/SKILL.md',
        },
      ],
      sandbox: {
        mode: 'generic',
        toolSandboxingEnabled: true,
      },
      userMemory: {
        global: 'Use strict TypeScript.',
        extension: 'Extension guideline.',
        project: 'Run vitest before finishing.',
      },
      isGitRepo: true,
    });

    expect(prompt).toContain('<subagents>');
    expect(prompt).toContain('codebase_investigator');
    expect(prompt).toContain('<agent_skills>');
    expect(prompt).toContain('unit-testing');
    expect(prompt).toContain('additional_permissions');
    expect(prompt).toContain('<global_context>');
    expect(prompt).toContain('<extension_context>');
    expect(prompt).toContain('<project_context>');
    expect(prompt).toContain('Run vitest before finishing.');

    const stringMemoryPrompt = renderLocalSystemPrompt({
      interactive: false,
      approvalMode: ApprovalMode.YOLO,
      userMemory: 'Always run targeted tests.',
    });
    expect(stringMemoryPrompt).toContain('<loaded_context>');
    expect(stringMemoryPrompt).toContain('Always run targeted tests.');
  });

  it('supports plan mode and approvedPlanPath constraints', () => {
    const planPrompt = renderLocalSystemPrompt({
      interactive: true,
      approvalMode: ApprovalMode.PLAN,
      isPlanMode: true,
      plansDir: '.gemini/plans',
      planModeToolsList: '  <tool>`read_file`</tool>\n  <tool>`glob`</tool>',
      approvedPlanPath: '.gemini/plans/existing.md',
    });

    expect(planPrompt).toContain('# Plan Mode');
    expect(planPrompt).toContain('.gemini/plans/');
    expect(planPrompt).toContain('<available_tools>');
    expect(planPrompt).toContain('<tool>`read_file`</tool>');
    expect(planPrompt).toContain('.gemini/plans/existing.md');
    expect(planPrompt).toContain('exit_plan_mode');

    const execWithPlan = renderLocalSystemPrompt({
      interactive: true,
      approvalMode: ApprovalMode.DEFAULT,
      isPlanMode: false,
      approvedPlanPath: '.gemini/plans/approved.md',
    });
    expect(execWithPlan).toContain('# Approved Plan');
    expect(execWithPlan).toContain('.gemini/plans/approved.md');
  });
});

describe('DeclarativeTool.getSchema local wait_for_previous omission', () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it('omits wait_for_previous for qwen models and preserves it for gemini models', () => {
    vi.stubEnv('GEMINI_LOCAL', '');
    vi.stubEnv('GEMINI_LOCAL_URL', '');
    vi.stubEnv('GEMINI_OPENAI_BASE_URL', '');
    vi.stubEnv('OPENAI_BASE_URL', '');

    const tool = new SchemaTestTool();

    const qwenSchema = tool.getSchema('qwen');
    expect(
      (qwenSchema.parametersJsonSchema as { properties: Record<string, unknown> })
        .properties,
    ).not.toHaveProperty('wait_for_previous');

    const qwenCoderSchema = tool.getSchema('Qwen3-Coder');
    expect(
      (
        qwenCoderSchema.parametersJsonSchema as {
          properties: Record<string, unknown>;
        }
      ).properties,
    ).not.toHaveProperty('wait_for_previous');

    const geminiSchema = tool.getSchema('gemini-3-pro-preview');
    expect(
      (
        geminiSchema.parametersJsonSchema as {
          properties: Record<string, unknown>;
        }
      ).properties,
    ).toHaveProperty('wait_for_previous');

    const defaultSchema = tool.getSchema();
    expect(
      (
        defaultSchema.parametersJsonSchema as {
          properties: Record<string, unknown>;
        }
      ).properties,
    ).toHaveProperty('wait_for_previous');
  });

  it('omits wait_for_previous when local OpenAI base URL env is enabled', () => {
    vi.stubEnv('GEMINI_LOCAL', '1');
    const tool = new SchemaTestTool();

    const schema = tool.getSchema();
    expect(
      (schema.parametersJsonSchema as { properties: Record<string, unknown> })
        .properties,
    ).not.toHaveProperty('wait_for_previous');
  });
});

describe('resolveModel & Config local mode defaults', () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it('resolves aliases to local model in local mode and leaves concrete local models untouched', () => {
    const modelConfigService = new ModelConfigService(DEFAULT_MODEL_CONFIGS);
    const localContext: ModelCapabilityContext = {
      modelConfigService,
      getExperimentalDynamicModelConfiguration: () => true,
      isLocalModelMode: () => true,
      getModel: () => 'auto',
    };

    for (const alias of [
      '',
      GEMINI_MODEL_ALIAS_AUTO,
      GEMINI_MODEL_ALIAS_PRO,
      GEMINI_MODEL_ALIAS_FLASH,
      GEMINI_MODEL_ALIAS_FLASH_LITE,
      PREVIEW_GEMINI_MODEL_AUTO,
      DEFAULT_GEMINI_MODEL_AUTO,
    ]) {
      expect(
        resolveModel(alias, false, false, true, localContext),
      ).toBe('qwen');
    }

    expect(
      resolveClassifierModel(
        GEMINI_MODEL_ALIAS_AUTO,
        GEMINI_MODEL_ALIAS_FLASH,
        false,
        false,
        true,
        localContext,
      ),
    ).toBe('qwen');

    vi.stubEnv('GEMINI_LOCAL_MODEL', 'qwen3-32b');
    expect(
      resolveModel(GEMINI_MODEL_ALIAS_AUTO, false, false, true, localContext),
    ).toBe('qwen3-32b');

    const customConfiguredContext: ModelCapabilityContext = {
      ...localContext,
      getModel: () => 'qwen2.5-coder',
    };
    expect(
      resolveModel(
        GEMINI_MODEL_ALIAS_FLASH,
        false,
        false,
        true,
        customConfiguredContext,
      ),
    ).toBe('qwen2.5-coder');

    expect(
      resolveModel('qwen2.5-coder', false, false, true, localContext),
    ).toBe('qwen2.5-coder');

    // Non-local behavior stays untouched
    const cloudContext: ModelCapabilityContext = {
      modelConfigService,
      getExperimentalDynamicModelConfiguration: () => false,
      isLocalModelMode: () => false,
    };
    expect(
      resolveModel(DEFAULT_GEMINI_MODEL, false, false, true, cloudContext),
    ).toBe(DEFAULT_GEMINI_MODEL);
  });

  it('applies local-mode KV-cache & prefill defaults in Config constructor', () => {
    const localCfg = new RealConfig({
      sessionId: 'local-test',
      targetDir: '/tmp',
      cwd: '/tmp',
      debugMode: false,
      model: 'auto',
      env: { GEMINI_LOCAL: '1' },
    });

    expect(localCfg.isLocalModelMode()).toBe(true);
    expect(localCfg.getSkipNextSpeakerCheck()).toBe(true);
    expect(localCfg.getDirectWebFetch()).toBe(true);
    expect(localCfg.getDiscoveryMaxDirs()).toBe(40);
    expect(localCfg.isTopicUpdateNarrationEnabled()).toBe(false);

    const cloudCfg = new RealConfig({
      sessionId: 'cloud-test',
      targetDir: '/tmp',
      cwd: '/tmp',
      debugMode: false,
      model: 'auto',
      env: {},
    });
    expect(cloudCfg.getDirectWebFetch()).toBe(false);
    expect(cloudCfg.getDiscoveryMaxDirs()).toBe(200);
    expect(cloudCfg.isTopicUpdateNarrationEnabled()).toBe(true);
  });

  it('skips Google network calls, preserves history thoughts, routes utility aliases, and omits WebSearchTool in local mode', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockRejectedValue(new Error('offline test')),
    );
    vi.mocked(getCodeAssistServer).mockClear();
    vi.mocked(getExperiments).mockClear();
    vi.mocked(fetchAdminControls).mockClear();

    const cfg = new RealConfig({
      sessionId: 'local-auth-test',
      targetDir: '/tmp',
      cwd: '/tmp',
      debugMode: false,
      model: 'auto',
      env: { GEMINI_LOCAL: '1' },
    });

    const stripSpy = vi.spyOn(cfg.geminiClient, 'stripThoughtsFromHistory');

    await cfg.refreshAuth(AuthType.LOCAL_OPENAI);

    expect(getCodeAssistServer).not.toHaveBeenCalled();
    expect(getExperiments).not.toHaveBeenCalled();
    expect(fetchAdminControls).not.toHaveBeenCalled();
    expect(stripSpy).not.toHaveBeenCalled();

    expect(cfg.getExperiments()).toMatchObject({ flags: {} });
    expect(cfg.getExperiments()?.flags).toEqual({});
    expect(() => cfg.getBaseLlmClient()).not.toThrow();
    expect(cfg.getActiveModel()).toBe('qwen');

    for (const alias of [
      'classifier',
      'prompt-completion',
      'fast-ack-helper',
      'edit-corrector',
      'summarizer-default',
      'summarizer-shell',
      'web-fetch-fallback',
      'loop-detection',
      'loop-detection-double-check',
      'llm-edit-fixer',
      'next-speaker-checker',
      'context-snapshotter',
      'chat-compression-3-pro',
      'chat-compression-3-flash',
      'chat-compression-3.1-flash-lite',
      'chat-compression-2.5-pro',
      'chat-compression-2.5-flash',
      'chat-compression-2.5-flash-lite',
      'chat-compression-default',
      'agent-history-provider-summarizer',
    ]) {
      expect(
        cfg.modelConfigService.getResolvedConfig({ model: alias }).model,
      ).toBe('qwen');
    }

    const qwenChatConfig = cfg.modelConfigService.getResolvedConfig({
      model: 'qwen',
      isChatModel: true,
    });
    expect(qwenChatConfig.generateContentConfig?.temperature).toBe(0.7);
    expect(qwenChatConfig.generateContentConfig?.topP).toBe(0.95);
    expect(qwenChatConfig.generateContentConfig?.topK).toBe(20);

    const registry = await cfg.createToolRegistry();
    const toolNames = registry.getAllToolNames();
    expect(toolNames).not.toContain(WEB_SEARCH_TOOL_NAME);
    expect(toolNames).not.toContain(UPDATE_TOPIC_TOOL_NAME);

    vi.unstubAllGlobals();
  });
});
