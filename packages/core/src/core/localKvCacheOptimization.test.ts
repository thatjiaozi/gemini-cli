/**
 * @license
 * Copyright 2026 Google LLC
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import type { Content, GenerateContentResponse, Part } from '@google/genai';
import {
  GeminiChat,
  InvalidStreamError,
  StreamEventType,
  INTERRUPTED_RESPONSE_PLACEHOLDER,
} from './geminiChat.js';
import { Turn, GeminiEventType, type ServerGeminiStreamEvent } from './turn.js';
import { AuthType, type ContentGenerator } from './contentGenerator.js';
import { ModelRouterService } from '../routing/modelRouterService.js';
import { LoopDetectionService } from '../services/loopDetectionService.js';
import { LoopType, LlmRole } from '../telemetry/types.js';
import type { Config } from '../config/config.js';
import type { BaseLlmClient } from './baseLlmClient.js';
import type { LocalLiteRtLmClient } from './localLiteRtLmClient.js';
import type { GeminiClient } from './client.js';
import { ApprovalMode } from '../policy/types.js';
import { createAvailabilityServiceMock } from '../availability/testUtils.js';
import { createMockMessageBus } from '../test-utils/mock-message-bus.js';

vi.mock('../telemetry/loggers.js', () => ({
  logContentRetry: vi.fn(),
  logContentRetryFailure: vi.fn(),
  logNetworkRetryAttempt: vi.fn(),
  logModelRouting: vi.fn(),
  logLoopDetected: vi.fn(),
  logLoopDetectionDisabled: vi.fn(),
  logLlmLoopCheck: vi.fn(),
}));

describe('Local KV-Cache & Single-Slot Agent Loop Optimizations', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  function createLocalChatSetup(options?: {
    contextManagement?: boolean;
    maxAttempts?: number;
  }) {
    const generateContentStream = vi.fn();
    const mockContentGenerator = {
      generateContent: vi.fn(),
      generateContentStream,
      countTokens: vi.fn(),
      embedContent: vi.fn(),
      batchEmbedContents: vi.fn(),
    } as unknown as ContentGenerator;

    const currentModel = 'qwen3-32b';
    const mockConfig = {
      get config() {
        return this;
      },
      promptId: 'local-prompt-id',
      getSessionId: () => 'local-session-id',
      getTelemetryLogPromptsEnabled: () => false,
      getTelemetryTracesEnabled: () => false,
      getUsageStatisticsEnabled: () => false,
      getDebugMode: () => false,
      isLocalModelMode: vi.fn().mockReturnValue(true),
      getContentGeneratorConfig: vi.fn().mockReturnValue({
        authType: AuthType.LOCAL_OPENAI,
        baseUrl: 'http://127.0.0.1:8080',
      }),
      getModel: vi.fn().mockReturnValue(currentModel),
      getActiveModel: vi.fn().mockReturnValue(currentModel),
      setActiveModel: vi.fn(),
      getQuotaErrorOccurred: vi.fn().mockReturnValue(false),
      setQuotaErrorOccurred: vi.fn(),
      getProjectRoot: vi.fn().mockReturnValue('/test/project'),
      storage: {
        getProjectTempDir: vi.fn().mockReturnValue('/test/temp'),
      },
      getToolRegistry: vi.fn().mockReturnValue({ getTool: vi.fn() }),
      toolRegistry: { getTool: vi.fn() },
      getContentGenerator: vi.fn().mockReturnValue(mockContentGenerator),
      getRetryFetchErrors: vi.fn().mockReturnValue(false),
      getMaxAttempts: vi.fn().mockReturnValue(options?.maxAttempts ?? 4),
      getUserTier: vi.fn().mockReturnValue(undefined),
      isContextManagementEnabled: vi
        .fn()
        .mockReturnValue(options?.contextManagement ?? false),
      getRequestTimeoutMs: vi.fn().mockReturnValue(undefined),
      getMessageBus: vi.fn().mockReturnValue(createMockMessageBus()),
      getHookSystem: vi.fn().mockReturnValue(undefined),
      getEnableHooks: vi.fn().mockReturnValue(false),
      isInteractive: vi.fn().mockReturnValue(false),
      getModelAvailabilityService: vi
        .fn()
        .mockReturnValue(createAvailabilityServiceMock()),
      modelConfigService: {
        getResolvedConfig: vi.fn().mockImplementation((key) => ({
          model: key.model ?? currentModel,
          generateContentConfig: {},
        })),
      },
    } as unknown as Config;

    const chat = new GeminiChat(mockConfig);
    return { chat, mockConfig, generateContentStream };
  }

  describe('1. Assistant thought preservation & consolidation in GeminiChat', () => {
    it('consolidates token-by-token thought chunks, records once, and preserves thoughts in history & outbound multi-turn tool requests', async () => {
      const { chat, generateContentStream } = createLocalChatSetup();
      const recordThoughtSpy = vi.spyOn(
        chat.getChatRecordingService(),
        'recordThought',
      );

      // Turn 1: stream thought tokens followed by a tool call
      generateContentStream
        .mockImplementationOnce(async () =>
          (async function* () {
            const thoughtTokens = ['Let', ' me', ' inspect', ' main.ts.'];
            for (const token of thoughtTokens) {
              yield {
                candidates: [
                  {
                    content: {
                      role: 'model',
                      parts: [{ thought: true, text: token }],
                    },
                  },
                ],
              } as unknown as GenerateContentResponse;
            }
            yield {
              candidates: [
                {
                  content: {
                    role: 'model',
                    parts: [
                      {
                        functionCall: {
                          id: 'call_1',
                          name: 'read_file',
                          args: { path: 'main.ts' },
                        },
                      },
                    ],
                  },
                  finishReason: 'STOP',
                },
              ],
              functionCalls: [
                {
                  id: 'call_1',
                  name: 'read_file',
                  args: { path: 'main.ts' },
                },
              ],
            } as unknown as GenerateContentResponse;
          })(),
        )
        // Turn 2: respond after tool result
        .mockImplementationOnce(async () =>
          (async function* () {
            yield {
              candidates: [
                {
                  content: {
                    role: 'model',
                    parts: [
                      { thought: true, text: 'Now I know the answer.' },
                      { text: 'Here is the file summary.' },
                    ],
                  },
                  finishReason: 'STOP',
                },
              ],
            } as unknown as GenerateContentResponse;
          })(),
        );

      const stream1 = await chat.sendMessageStream(
        { model: 'qwen3-32b' },
        'Inspect main.ts',
        'prompt-1',
        new AbortController().signal,
        LlmRole.MAIN,
      );
      for await (const _ of stream1) {
        // consume turn 1
      }

      // Recorded once instead of once per token chunk
      expect(recordThoughtSpy).toHaveBeenCalledTimes(1);
      expect(recordThoughtSpy).toHaveBeenCalledWith({
        subject: '',
        description: 'Let me inspect main.ts.',
      });

      // Curated history retains consolidated single thought part + functionCall
      const curatedHistory = chat.getHistory(true);
      expect(curatedHistory).toHaveLength(2);
      expect(curatedHistory[1].role).toBe('model');
      expect(curatedHistory[1].parts).toEqual([
        { thought: true, text: 'Let me inspect main.ts.' },
        expect.objectContaining({
          functionCall: expect.objectContaining({
            name: 'read_file',
            args: { path: 'main.ts' },
          }),
        }),
      ]);

      // Turn 2: send tool result and inspect outbound contents sent to the model
      const stream2 = await chat.sendMessageStream(
        { model: 'qwen3-32b' },
        {
          functionResponse: {
            id: 'read_file__call_1',
            name: 'read_file',
            response: { output: 'export const x = 1;' },
          },
        },
        'prompt-1',
        new AbortController().signal,
        LlmRole.MAIN,
      );
      for await (const _ of stream2) {
        // consume turn 2
      }

      const secondCallParams = generateContentStream.mock.calls[1][0];
      const outboundContents = secondCallParams.contents as Content[];
      expect(outboundContents).toHaveLength(3);
      expect(outboundContents[1].role).toBe('model');
      expect(outboundContents[1].parts?.[0]).toEqual({
        thought: true,
        text: 'Let me inspect main.ts.',
      });
      expect(outboundContents[1].parts?.[1]?.functionCall).toEqual({
        id: 'call_1',
        name: 'read_file',
        args: { path: 'main.ts' },
      });
    });

    it('preserves thoughts even when context management is enabled while safely sanitizing interrupted thought-only turns', () => {
      const { chat } = createLocalChatSetup({ contextManagement: true });

      chat.setHistory([
        { role: 'user', parts: [{ text: 'First question' }] },
        {
          role: 'model',
          parts: [
            { thought: true, text: 'Valid reasoning.' },
            {
              functionCall: { id: 'c1', name: 'read_file', args: {} },
              callIndex: 0,
            } as unknown as Part,
          ],
        },
        {
          role: 'user',
          parts: [
            {
              functionResponse: {
                id: 'c1',
                name: 'read_file',
                response: { ok: true },
              },
            },
          ],
        },
        {
          role: 'model',
          parts: [{ thought: true, text: 'Interrupted mid-thought...' }],
        },
      ]);

      const curated = chat.getHistory(true);
      expect(curated).toHaveLength(4);
      expect(curated[1].parts).toEqual([
        { thought: true, text: 'Valid reasoning.' },
        { functionCall: { id: 'c1', name: 'read_file', args: {} } },
      ]);
      // Interrupted thought-only turn after tool response is converted to placeholder
      expect(curated[3].parts).toEqual([
        { text: INTERRUPTED_RESPONSE_PLACEHOLDER },
      ]);
    });

    it('preserves thought parts when apiHistoryOverride is provided to sendMessageStream in local mode', async () => {
      const { chat, generateContentStream } = createLocalChatSetup({
        contextManagement: true,
      });

      generateContentStream.mockImplementationOnce(async () =>
        (async function* () {
          yield {
            candidates: [
              {
                content: {
                  role: 'model',
                  parts: [{ text: 'Final response' }],
                },
                finishReason: 'STOP',
              },
            ],
          } as unknown as GenerateContentResponse;
        })(),
      );

      const overrideHistory: Content[] = [
        { role: 'user', parts: [{ text: 'Hello' }] },
        {
          role: 'model',
          parts: [
            { thought: true, text: 'Prior local reasoning.' },
            { text: 'First reply' },
          ],
        },
        { role: 'user', parts: [{ text: 'Follow up' }] },
      ];

      const stream = await chat.sendMessageStream(
        { model: 'qwen3-32b' },
        'Follow up',
        'prompt-override',
        new AbortController().signal,
        LlmRole.MAIN,
        undefined,
        overrideHistory,
      );
      for await (const _ of stream) {
        // consume
      }

      const outbound = generateContentStream.mock.calls[0][0]
        .contents as Content[];
      expect(outbound[1].parts).toEqual([
        { thought: true, text: 'Prior local reasoning.' },
        { text: 'First reply' },
      ]);
    });
  });

  describe('2. THINKING_ONLY_RESPONSE validation in local mode', () => {
    it('throws THINKING_ONLY_RESPONSE when a local stream emits only streamed thought tokens and no content or tool calls', async () => {
      vi.spyOn(globalThis, 'setTimeout').mockImplementation(((fn: () => void) => {
        fn();
        return 0;
      }) as unknown as typeof globalThis.setTimeout);

      const { chat, generateContentStream } = createLocalChatSetup({
        maxAttempts: 2,
      });

      generateContentStream.mockImplementation(async () =>
        (async function* () {
          yield {
            candidates: [
              {
                content: {
                  role: 'model',
                  parts: [{ thought: true, text: 'Thinking ' }],
                },
              },
            ],
          } as unknown as GenerateContentResponse;
          yield {
            candidates: [
              {
                content: {
                  role: 'model',
                  parts: [{ thought: true, text: 'only...' }],
                },
                finishReason: 'STOP',
              },
            ],
          } as unknown as GenerateContentResponse;
        })(),
      );

      const stream = await chat.sendMessageStream(
        { model: 'qwen3-32b' },
        'Solve this',
        'prompt-thinking-only',
        new AbortController().signal,
        LlmRole.MAIN,
      );

      let caught: unknown;
      try {
        for await (const _ of stream) {
          // consume
        }
      } catch (err) {
        caught = err;
      }

      expect(caught).toBeInstanceOf(InvalidStreamError);
      expect((caught as InvalidStreamError).type).toBe(
        'THINKING_ONLY_RESPONSE',
      );
    });
  });

  describe('3. Cumulative thought streaming in Turn.run', () => {
    let turn: Turn;
    let mockSendMessageStream: ReturnType<typeof vi.fn>;

    beforeEach(() => {
      mockSendMessageStream = vi.fn();
      const mockChat = {
        sendMessageStream: mockSendMessageStream,
        getHistory: vi.fn().mockReturnValue([]),
        maybeIncludeSchemaDepthContext: vi.fn(),
        context: {
          config: {
            isContextManagementEnabled: () => false,
            isLocalModelMode: () => true,
            getContentGeneratorConfig: () => ({
              authType: AuthType.LOCAL_OPENAI,
            }),
          },
        },
        loopContext: {
          toolRegistry: {
            getTool: vi.fn().mockReturnValue(undefined),
          },
        },
      };
      turn = new Turn(mockChat as unknown as GeminiChat, 'local-turn-prompt');
    });

    it('emits cumulative ThoughtSummary across token-by-token thought deltas and resets on retry', async () => {
      mockSendMessageStream.mockResolvedValue(
        (async function* () {
          yield {
            type: StreamEventType.CHUNK,
            value: {
              candidates: [
                { content: { parts: [{ thought: true, text: 'stale' }] } },
              ],
            } as unknown as GenerateContentResponse,
          };
          yield { type: StreamEventType.RETRY };
          for (const delta of ['**Plan', 'ning**', ' checking', ' files']) {
            yield {
              type: StreamEventType.CHUNK,
              value: {
                candidates: [
                  { content: { parts: [{ thought: true, text: delta }] } },
                ],
                responseId: 'trace-local-1',
              } as unknown as GenerateContentResponse,
            };
          }
        })(),
      );

      const events: ServerGeminiStreamEvent[] = [];
      for await (const event of turn.run(
        { model: 'qwen3-32b' },
        [{ text: 'Hi' }],
        new AbortController().signal,
      )) {
        events.push(event);
      }

      const thoughtEvents = events.filter(
        (e) => e.type === GeminiEventType.Thought,
      );
      expect(thoughtEvents.map((e) => e.value)).toEqual([
        { subject: '', description: 'stale' },
        { subject: '', description: '**Plan' },
        { subject: 'Planning', description: '' },
        { subject: 'Planning', description: 'checking' },
        { subject: 'Planning', description: 'checking files' },
      ]);
    });
  });

  describe('4. ModelRouterService bypass in single-slot local mode', () => {
    it('makes 0 baseLlmClient.generateJson calls and immediately returns the active local model', async () => {
      const generateJson = vi.fn();
      const mockBaseLlmClient = {
        generateJson,
      } as unknown as BaseLlmClient;
      const mockLocalLiteRtLmClient = {} as unknown as LocalLiteRtLmClient;
      const getNumericalRoutingEnabled = vi.fn().mockResolvedValue(true);
      const getResolvedClassifierThreshold = vi.fn().mockResolvedValue(90);

      const mockConfig = {
        isLocalModelMode: vi.fn().mockReturnValue(true),
        getContentGeneratorConfig: vi.fn().mockReturnValue({
          authType: AuthType.LOCAL_OPENAI,
        }),
        getActiveModel: vi.fn().mockReturnValue('qwen3-coder-30b'),
        getModel: vi.fn().mockReturnValue('qwen3-coder-30b'),
        getBaseLlmClient: vi.fn().mockReturnValue(mockBaseLlmClient),
        getLocalLiteRtLmClient: vi
          .fn()
          .mockReturnValue(mockLocalLiteRtLmClient),
        getGemmaModelRouterSettings: vi
          .fn()
          .mockReturnValue({ enabled: false }),
        getNumericalRoutingEnabled,
        getResolvedClassifierThreshold,
        getApprovalMode: vi.fn().mockReturnValue(ApprovalMode.DEFAULT),
      } as unknown as Config;

      const router = new ModelRouterService(mockConfig);
      const decision = await router.route({
        history: [],
        request: [{ text: 'Refactor module' }],
        signal: new AbortController().signal,
      });

      expect(decision.model).toBe('qwen3-coder-30b');
      expect(decision.metadata.source).toBe('LocalDirect');
      expect(decision.metadata.reasoning).toContain('KV cache');
      expect(generateJson).not.toHaveBeenCalled();
      expect(getNumericalRoutingEnabled).not.toHaveBeenCalled();
      expect(getResolvedClassifierThreshold).not.toHaveBeenCalled();
    });
  });

  describe('5. LoopDetectionService bypasses LLM check while keeping O(1) deterministic checks', () => {
    it('makes 0 baseLlmClient.generateJson calls after 35+ turns in local mode while still detecting identical tool-call loops', async () => {
      const generateJson = vi.fn();
      const mockBaseLlmClient = {
        generateJson,
      } as unknown as BaseLlmClient;
      const mockGeminiClient = {
        getHistory: vi.fn().mockReturnValue([]),
      } as unknown as GeminiClient;

      const mockConfig = {
        get config() {
          return this;
        },
        isLocalModelMode: vi.fn().mockReturnValue(true),
        getContentGeneratorConfig: vi.fn().mockReturnValue({
          authType: AuthType.LOCAL_OPENAI,
        }),
        getDisableLoopDetection: vi.fn().mockReturnValue(false),
        getTelemetryEnabled: vi.fn().mockReturnValue(false),
        isInteractive: vi.fn().mockReturnValue(false),
        getDebugMode: vi.fn().mockReturnValue(false),
        getBaseLlmClient: vi.fn().mockReturnValue(mockBaseLlmClient),
        getGeminiClient: vi.fn().mockReturnValue(mockGeminiClient),
        get geminiClient() {
          return mockGeminiClient;
        },
        getModelAvailabilityService: vi
          .fn()
          .mockReturnValue(createAvailabilityServiceMock()),
      } as unknown as Config;

      const loopService = new LoopDetectionService(mockConfig);
      const signal = new AbortController().signal;

      for (let i = 0; i < 40; i++) {
        const turnResult = await loopService.turnStarted(signal);
        expect(turnResult.count).toBe(0);
      }

      expect(generateJson).not.toHaveBeenCalled();

      // Deterministic SHA-256 tool call loop detection remains active
      const repeatedToolEvent: ServerGeminiStreamEvent = {
        type: GeminiEventType.ToolCallRequest,
        value: {
          name: 'read_file',
          args: { path: 'same.ts' },
          callId: 'call-1',
          isClientInitiated: false,
          prompt_id: 'prompt-local',
        },
      };

      for (let i = 0; i < 4; i++) {
        expect(loopService.addAndCheck(repeatedToolEvent).count).toBe(0);
      }
      const detected = loopService.addAndCheck(repeatedToolEvent);
      expect(detected.count).toBe(1);
      expect(detected.type).toBe(LoopType.CONSECUTIVE_IDENTICAL_TOOL_CALLS);
      expect(generateJson).not.toHaveBeenCalled();
    });
  });
});
