/**
 * @license
 * Copyright 2026 Google LLC
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import {
  FinishReason,
  FunctionCallingConfigMode,
  GenerateContentResponse,
  ThinkingLevel,
  Type,
  type Content,
} from '@google/genai';
import {
  OpenAIContentGenerator,
  clearLocalModelDiscoveryCache,
  discoverLocalModel,
  normalizeLocalOpenAIRootUrl,
} from './openaiContentGenerator.js';
import { clearRegisteredModelTokenLimits } from './tokenLimits.js';
import { LlmRole } from '../telemetry/llmRole.js';

function createSseStream(chunks: string[]): ReadableStream<Uint8Array> {
  const encoder = new TextEncoder();
  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) {
        controller.enqueue(encoder.encode(chunk));
      }
      controller.close();
    },
  });
}

function createSseResponse(chunks: string[], status = 200): Response {
  return new Response(createSseStream(chunks), {
    status,
    headers: { 'Content-Type': 'text/event-stream' },
  });
}

describe('normalizeLocalOpenAIRootUrl', () => {
  it('strips trailing slashes and trailing /v1', () => {
    expect(normalizeLocalOpenAIRootUrl('http://127.0.0.1:8080')).toBe(
      'http://127.0.0.1:8080',
    );
    expect(normalizeLocalOpenAIRootUrl('http://127.0.0.1:8080/')).toBe(
      'http://127.0.0.1:8080',
    );
    expect(normalizeLocalOpenAIRootUrl('http://127.0.0.1:8080/v1')).toBe(
      'http://127.0.0.1:8080',
    );
    expect(normalizeLocalOpenAIRootUrl('http://127.0.0.1:8080/v1/')).toBe(
      'http://127.0.0.1:8080',
    );
    expect(normalizeLocalOpenAIRootUrl('http://127.0.0.1:8080/proxy/v1/')).toBe(
      'http://127.0.0.1:8080/proxy',
    );
  });
});

describe('discoverLocalModel', () => {
  let fetchMock: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    clearLocalModelDiscoveryCache();
    clearRegisteredModelTokenLimits();
    fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    clearLocalModelDiscoveryCache();
    clearRegisteredModelTokenLimits();
  });

  it('discovers model id and meta.n_ctx from /v1/models and caches by rootUrl', async () => {
    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          data: [
            {
              id: 'qwen',
              meta: { n_ctx: 131072 },
              status: { value: 'loaded' },
            },
          ],
        }),
        { status: 200 },
      ),
    );

    const first = await discoverLocalModel('http://127.0.0.1:8080/v1/');
    expect(first).toEqual({ modelId: 'qwen', contextLimit: 131072 });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledWith(
      'http://127.0.0.1:8080/v1/models',
      expect.objectContaining({ method: 'GET' }),
    );

    const second = await discoverLocalModel('http://127.0.0.1:8080');
    expect(second).toEqual({ modelId: 'qwen', contextLimit: 131072 });
    expect(fetchMock).toHaveBeenCalledTimes(1);

    clearLocalModelDiscoveryCache();
    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          data: [{ id: 'qwen-next', max_model_len: 65536 }],
        }),
        { status: 200 },
      ),
    );
    const third = await discoverLocalModel('http://127.0.0.1:8080');
    expect(third).toEqual({ modelId: 'qwen-next', contextLimit: 65536 });
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('returns undefined without throwing when server is offline or returns non-200', async () => {
    fetchMock.mockRejectedValueOnce(new Error('ECONNREFUSED'));
    expect(await discoverLocalModel('http://127.0.0.1:8080')).toBeUndefined();

    fetchMock.mockResolvedValueOnce(new Response('oops', { status: 503 }));
    expect(await discoverLocalModel('http://127.0.0.1:8080')).toBeUndefined();
  });
});

describe('OpenAIContentGenerator', () => {
  let fetchMock: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    clearLocalModelDiscoveryCache();
    clearRegisteredModelTokenLimits();
    fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    clearLocalModelDiscoveryCache();
    clearRegisteredModelTokenLimits();
  });

  it('streams reasoning_content and content with valid GenerateContentResponse getters and usage metadata', async () => {
    fetchMock.mockResolvedValueOnce(
      createSseResponse([
        ': keep-alive\n\n',
        'data: {"id":"chatcmpl-1","model":"qwen","choices":[{"index":0,"delta":{"reasoning_content":"Think 1 "},"finish_reason":null}]}\n\n',
        'data: {"id":"chatcmpl-1","model":"qwen","choices":[{"index":0,"delta":{"reasoning_content":"Think 2"},"finish_reason":null}]}\n\n',
        'data: {"id":"chatcmpl-1","model":"qwen","choices":[{"index":0,"delta":{"content":"Hello "},"finish_reason":null}]}\n\n',
        'data: {"id":"chatcmpl-1","model":"qwen","choices":[{"index":0,"delta":{"content":"world!"},"finish_reason":"stop"}]}\n\n',
        'data: {"id":"chatcmpl-1","model":"qwen","choices":[],"usage":{"prompt_tokens":120,"completion_tokens":18,"total_tokens":138,"prompt_tokens_details":{"cached_tokens":96}}}\n\n',
        'data: [DONE]\n\n',
      ]),
    );

    const generator = new OpenAIContentGenerator({
      baseUrl: 'http://127.0.0.1:8080/v1',
      apiKey: 'local-key',
      sessionId: 'sess-123',
      customHeaders: { 'X-Custom': 'val' },
    });

    const stream = await generator.generateContentStream(
      { model: 'qwen', contents: 'Hi' },
      'prompt-1',
      LlmRole.MAIN,
    );

    const chunks: GenerateContentResponse[] = [];
    for await (const chunk of stream) {
      expect(chunk).toBeInstanceOf(GenerateContentResponse);
      chunks.push(chunk);
    }

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe('http://127.0.0.1:8080/v1/chat/completions');
    expect(init.headers).toMatchObject({
      'Content-Type': 'application/json',
      Authorization: 'Bearer local-key',
      'x-session-id': 'sess-123',
      'X-Custom': 'val',
    });
    const sentBody = JSON.parse(init.body);
    expect(sentBody.stream).toBe(true);
    expect(sentBody.stream_options).toEqual({ include_usage: true });

    // Thought chunks have thought:true and .text getter returns undefined
    expect(chunks[0].candidates?.[0]?.content?.parts).toEqual([
      { thought: true, text: 'Think 1 ' },
    ]);
    expect(chunks[0].text).toBeUndefined();
    expect(chunks[1].candidates?.[0]?.content?.parts).toEqual([
      { thought: true, text: 'Think 2' },
    ]);

    // Text chunks return .text via GenerateContentResponse getter
    expect(chunks[2].text).toBe('Hello ');
    expect(chunks[3].text).toBe('world!');

    // Final chunk has finishReason + usageMetadata
    const last = chunks[chunks.length - 1];
    expect(last.candidates?.[0]?.finishReason).toBe(FinishReason.STOP);
    expect(last.usageMetadata).toEqual({
      promptTokenCount: 120,
      candidatesTokenCount: 18,
      totalTokenCount: 138,
      cachedContentTokenCount: 96,
    });
  });

  it('collects stream in generateContent using stream:true and preserves thoughts, text, and getters', async () => {
    fetchMock.mockResolvedValueOnce(
      createSseResponse([
        'data: {"id":"id-2","model":"qwen","choices":[{"index":0,"delta":{"reasoning_content":"Step A"},"finish_reason":null}]}\n\n',
        'data: {"id":"id-2","model":"qwen","choices":[{"index":0,"delta":{"content":"Answer"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}\n\n',
        'data: [DONE]\n\n',
      ]),
    );

    const generator = new OpenAIContentGenerator({
      baseUrl: 'http://127.0.0.1:8080/',
    });
    const response = await generator.generateContent(
      { model: 'qwen', contents: 'Question' },
      'prompt-2',
      LlmRole.MAIN,
    );

    const sentBody = JSON.parse(fetchMock.mock.calls[0][1].body);
    expect(sentBody.stream).toBe(true);
    expect(sentBody.stream_options).toEqual({ include_usage: true });

    expect(response).toBeInstanceOf(GenerateContentResponse);
    expect(response.text).toBe('Answer');
    expect(response.functionCalls).toBeUndefined();
    expect(response.candidates?.[0]?.content?.parts).toEqual([
      { thought: true, text: 'Step A' },
      { text: 'Answer' },
    ]);
    expect(response.candidates?.[0]?.finishReason).toBe(FinishReason.STOP);
    expect(response.usageMetadata).toEqual({
      promptTokenCount: 10,
      candidatesTokenCount: 5,
      totalTokenCount: 15,
    });
  });

  it('handles chunked SSE lines split across arbitrary TCP boundaries and parallel tool calls', async () => {
    const ssePayload = [
      ': keep-alive\n\n',
      'data: {"id":"c1","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_a","type":"function","function":{"name":"read_file","arguments":"{\\"path\\":"}}]},"finish_reason":null}]}\n\n',
      'data: {"id":"c1","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\\"a.ts\\"}"}},{"index":1,"id":"call_b","type":"function","function":{"name":"pwd","arguments":""}}]},"finish_reason":"tool_calls"}]}\n\n',
      'data: [DONE]\n\n',
    ].join('');

    // Split into arbitrary 17-char chunks mid-JSON and mid-SSE line
    const fragmented: string[] = [];
    for (let i = 0; i < ssePayload.length; i += 17) {
      fragmented.push(ssePayload.slice(i, i + 17));
    }

    fetchMock.mockResolvedValueOnce(createSseResponse(fragmented));

    const generator = new OpenAIContentGenerator({
      baseUrl: 'http://127.0.0.1:8080',
    });

    const stream = await generator.generateContentStream(
      { model: 'qwen', contents: 'Read a.ts and pwd' },
      'p-3',
      LlmRole.MAIN,
    );
    const chunks: GenerateContentResponse[] = [];
    for await (const c of stream) {
      chunks.push(c);
    }

    const finalChunk = chunks[chunks.length - 1];
    expect(finalChunk).toBeInstanceOf(GenerateContentResponse);
    expect(finalChunk.candidates?.[0]?.finishReason).toBe(FinishReason.STOP);
    expect(finalChunk.functionCalls).toEqual([
      { id: 'call_a', name: 'read_file', args: { path: 'a.ts' } },
      { id: 'call_b', name: 'pwd', args: {} },
    ]);
  });

  it('emits MALFORMED_FUNCTION_CALL when tool call JSON arguments are invalid', async () => {
    fetchMock.mockResolvedValueOnce(
      createSseResponse([
        'data: {"id":"c2","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_bad","type":"function","function":{"name":"edit","arguments":"{bad json"}}]},"finish_reason":"tool_calls"}]}\n\n',
        'data: [DONE]\n\n',
      ]),
    );

    const generator = new OpenAIContentGenerator({
      baseUrl: 'http://127.0.0.1:8080',
    });
    const resp = await generator.generateContent(
      { model: 'qwen', contents: 'edit' },
      'p-4',
      LlmRole.MAIN,
    );

    expect(resp.candidates?.[0]?.finishReason).toBe(
      FinishReason.MALFORMED_FUNCTION_CALL,
    );
    expect(resp.functionCalls).toBeUndefined();
  });

  it('falls back to parsing Qwen XML <tool_call> tags when structured tool_calls are absent and strips XML from visible text', async () => {
    fetchMock.mockResolvedValueOnce(
      createSseResponse([
        'data: {"choices":[{"index":0,"delta":{"content":"Checking now.<to"},"finish_reason":null}]}\n\n',
        'data: {"choices":[{"index":0,"delta":{"content":"ol_call>\\n<function=read_file>\\n<parameter=file_path>src/app.ts</parameter>\\n<parameter=limit>50</parameter>\\n</function>\\n</tool_"},"finish_reason":null}]}\n\n',
        'data: {"choices":[{"index":0,"delta":{"content":"call>Done."},"finish_reason":"stop"}]}\n\n',
        'data: [DONE]\n\n',
      ]),
    );

    const generator = new OpenAIContentGenerator({
      baseUrl: 'http://127.0.0.1:8080',
    });

    const stream = await generator.generateContentStream(
      {
        model: 'qwen',
        contents: 'check',
        config: {
          tools: [
            {
              functionDeclarations: [
                {
                  name: 'read_file',
                  parameters: {
                    type: Type.OBJECT,
                    properties: {
                      file_path: { type: Type.STRING },
                      limit: { type: Type.INTEGER },
                    },
                  },
                },
              ],
            },
          ],
        },
      },
      'p-xml',
      LlmRole.MAIN,
    );

    const chunks: GenerateContentResponse[] = [];
    for await (const c of stream) {
      chunks.push(c);
    }

    const visibleText = chunks.map((c) => c.text ?? '').join('');
    expect(visibleText).toBe('Checking now.Done.');
    expect(visibleText).not.toContain('<tool_call>');

    const calls = chunks.flatMap((c) => c.functionCalls ?? []);
    expect(calls).toEqual([
      {
        id: 'call_1',
        name: 'read_file',
        args: { file_path: 'src/app.ts', limit: 50 },
      },
    ]);
  });

  it('round-trips historical thoughts, function calls, and tool response pairing (with and without ids)', async () => {
    fetchMock.mockResolvedValueOnce(
      createSseResponse([
        'data: {"choices":[{"index":0,"delta":{"content":"Final answer"},"finish_reason":"stop"}]}\n\n',
        'data: [DONE]\n\n',
      ]),
    );

    const generator = new OpenAIContentGenerator({
      baseUrl: 'http://127.0.0.1:8080',
    });

    const historyContents: Content[] = [
      { role: 'user', parts: [{ text: 'Inspect files' }] },
      {
        role: 'model',
        parts: [
          { thought: true, text: 'First ' },
          { thought: true, text: 'reasoning' },
          { functionCall: { id: 'fc_1', name: 'read_file', args: { p: 'a' } } },
          { functionCall: { name: 'list_dir', args: { dir: '.' } } },
        ],
      },
      {
        role: 'user',
        parts: [
          {
            functionResponse: {
              name: 'list_dir',
              response: { files: ['a', 'b'] },
            },
          },
          {
            functionResponse: {
              id: 'fc_1',
              name: 'read_file',
              response: 'file-body' as unknown as Record<string, unknown>,
            },
          },
          { text: 'Now summarize' },
        ],
      },
    ];

    await generator.generateContent(
      {
        model: 'qwen',
        contents: historyContents,
        config: {
          systemInstruction: { parts: [{ text: 'System rules' }] },
        },
      },
      'p-history',
      LlmRole.MAIN,
    );

    const body = JSON.parse(fetchMock.mock.calls[0][1].body);
    expect(body.messages).toEqual([
      { role: 'system', content: 'System rules' },
      { role: 'user', content: 'Inspect files' },
      {
        role: 'assistant',
        content: '',
        reasoning_content: 'First reasoning',
        tool_calls: [
          {
            id: 'fc_1',
            type: 'function',
            function: { name: 'read_file', arguments: '{"p":"a"}' },
          },
          {
            id: 'call_1',
            type: 'function',
            function: { name: 'list_dir', arguments: '{"dir":"."}' },
          },
        ],
      },
      {
        role: 'tool',
        tool_call_id: 'call_1',
        content: '{"files":["a","b"]}',
      },
      {
        role: 'tool',
        tool_call_id: 'fc_1',
        content: 'file-body',
      },
      { role: 'user', content: 'Now summarize' },
    ]);
  });

  it('normalizes tool schemas (Type.* -> lowercase, strips $schema), skips googleSearch/urlContext, and maps tool_choice', async () => {
    fetchMock.mockResolvedValueOnce(
      createSseResponse([
        'data: {"choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":"stop"}]}\n\n',
        'data: [DONE]\n\n',
      ]),
    );

    const generator = new OpenAIContentGenerator({
      baseUrl: 'http://127.0.0.1:8080',
    });

    await generator.generateContent(
      {
        model: 'qwen',
        contents: 'test tools',
        config: {
          tools: [
            { googleSearch: {} },
            { urlContext: {} },
            {
              functionDeclarations: [
                {
                  name: 'search_code',
                  description: 'Search repo',
                  parameters: {
                    type: Type.OBJECT,
                    properties: {
                      query: { type: Type.STRING },
                      tags: {
                        type: Type.ARRAY,
                        items: { type: Type.STRING },
                      },
                      maxResults: { type: Type.INTEGER },
                    },
                    required: ['query'],
                  },
                },
                {
                  name: 'json_schema_tool',
                  parametersJsonSchema: {
                    $schema: 'http://json-schema.org/draft-07/schema#',
                    type: 'object',
                    properties: {
                      nested: {
                        $schema: 'http://json-schema.org/draft-07/schema#',
                        type: 'BOOLEAN',
                      },
                    },
                  },
                },
                {
                  name: 'no_args_tool',
                },
              ],
            },
          ],
          toolConfig: {
            functionCallingConfig: {
              mode: FunctionCallingConfigMode.ANY,
              allowedFunctionNames: ['search_code'],
            },
          },
        },
      },
      'p-tools',
      LlmRole.MAIN,
    );

    const body = JSON.parse(fetchMock.mock.calls[0][1].body);
    expect(body.tools).toEqual([
      {
        type: 'function',
        function: {
          name: 'search_code',
          description: 'Search repo',
          parameters: {
            type: 'object',
            properties: {
              query: { type: 'string' },
              tags: { type: 'array', items: { type: 'string' } },
              maxResults: { type: 'integer' },
            },
            required: ['query'],
          },
        },
      },
      {
        type: 'function',
        function: {
          name: 'json_schema_tool',
          parameters: {
            type: 'object',
            properties: {
              nested: { type: 'boolean' },
            },
          },
        },
      },
      {
        type: 'function',
        function: {
          name: 'no_args_tool',
          parameters: {
            type: 'object',
            properties: {},
          },
        },
      },
    ]);
    expect(body.tool_choice).toEqual({
      type: 'function',
      function: { name: 'search_code' },
    });
  });

  it('maps responseMimeType application/json and thinkingConfig controls accurately', async () => {
    const generator = new OpenAIContentGenerator({
      baseUrl: 'http://127.0.0.1:8080',
    });

    // 1. JSON schema mode defaults enable_thinking: false
    fetchMock.mockResolvedValueOnce(
      createSseResponse([
        'data: {"choices":[{"index":0,"delta":{"content":"{\\"ok\\":true}"},"finish_reason":"stop"}]}\n\n',
        'data: [DONE]\n\n',
      ]),
    );
    await generator.generateContent(
      {
        model: 'qwen',
        contents: 'json please',
        config: {
          responseMimeType: 'application/json',
          responseJsonSchema: {
            $schema: 'http://json-schema.org/draft-07/schema#',
            type: 'OBJECT',
            properties: { ok: { type: 'BOOLEAN' } },
          },
        },
      },
      'p-json-1',
      LlmRole.UTILITY_TOOL,
    );
    const body1 = JSON.parse(fetchMock.mock.calls[0][1].body);
    expect(body1.response_format).toEqual({
      type: 'json_schema',
      json_schema: {
        name: 'response',
        strict: true,
        schema: {
          type: 'object',
          properties: { ok: { type: 'boolean' } },
        },
      },
    });
    expect(body1.chat_template_kwargs).toEqual({ enable_thinking: false });

    // 2. JSON object mode without schema + explicit thinkingBudget > 0 keeps thinking budget
    fetchMock.mockResolvedValueOnce(
      createSseResponse([
        'data: {"choices":[{"index":0,"delta":{"content":"{}"},"finish_reason":"stop"}]}\n\n',
        'data: [DONE]\n\n',
      ]),
    );
    await generator.generateContent(
      {
        model: 'qwen',
        contents: 'json object',
        config: {
          responseMimeType: 'application/json',
          thinkingConfig: { thinkingBudget: 1024 },
        },
      },
      'p-json-2',
      LlmRole.UTILITY_TOOL,
    );
    const body2 = JSON.parse(fetchMock.mock.calls[1][1].body);
    expect(body2.response_format).toEqual({ type: 'json_object' });
    expect(body2.chat_template_kwargs).toBeUndefined();
    expect(body2.reasoning_budget).toBe(1024);

    // 3. thinkingConfig: includeThoughts false -> enable_thinking: false
    fetchMock.mockResolvedValueOnce(
      createSseResponse([
        'data: {"choices":[{"index":0,"delta":{"content":"a"},"finish_reason":"stop"}]}\n\n',
        'data: [DONE]\n\n',
      ]),
    );
    await generator.generateContent(
      {
        model: 'qwen',
        contents: 'no thoughts',
        config: { thinkingConfig: { includeThoughts: false } },
      },
      'p-think-off',
      LlmRole.MAIN,
    );
    expect(
      JSON.parse(fetchMock.mock.calls[2][1].body).chat_template_kwargs,
    ).toEqual({ enable_thinking: false });

    // 4. thinkingLevel HIGH + thinkingBudget 4096
    fetchMock.mockResolvedValueOnce(
      createSseResponse([
        'data: {"choices":[{"index":0,"delta":{"content":"b"},"finish_reason":"stop"}]}\n\n',
        'data: [DONE]\n\n',
      ]),
    );
    await generator.generateContent(
      {
        model: 'qwen',
        contents: 'deep thought',
        config: {
          thinkingConfig: {
            thinkingLevel: ThinkingLevel.HIGH,
            thinkingBudget: 4096,
          },
        },
      },
      'p-think-high',
      LlmRole.MAIN,
    );
    const body4 = JSON.parse(fetchMock.mock.calls[3][1].body);
    expect(body4.reasoning_effort).toBe('high');
    expect(body4.reasoning_budget).toBe(4096);

    // 5. thinkingLevel MINIMAL -> enable_thinking: false
    fetchMock.mockResolvedValueOnce(
      createSseResponse([
        'data: {"choices":[{"index":0,"delta":{"content":"c"},"finish_reason":"stop"}]}\n\n',
        'data: [DONE]\n\n',
      ]),
    );
    await generator.generateContent(
      {
        model: 'qwen',
        contents: 'minimal',
        config: {
          thinkingConfig: {
            thinkingLevel: 'MINIMAL' as ThinkingLevel,
          },
        },
      },
      'p-think-min',
      LlmRole.MAIN,
    );
    expect(
      JSON.parse(fetchMock.mock.calls[4][1].body).chat_template_kwargs,
    ).toEqual({ enable_thinking: false });
  });

  it('clamps max_tokens dynamically against context limit with 256 floor', async () => {
    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          data: [{ id: 'small-qwen', meta: { n_ctx: 4096 } }],
        }),
        { status: 200 },
      ),
    );
    await discoverLocalModel('http://127.0.0.1:8080');

    const generator = new OpenAIContentGenerator({
      baseUrl: 'http://127.0.0.1:8080',
      defaultModel: 'small-qwen',
    });

    // ~3000 tokens of prompt (12000 chars / 4) with maxOutputTokens 8192 -> clamped to ~1096
    fetchMock.mockResolvedValueOnce(
      createSseResponse([
        'data: {"choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":"stop"}]}\n\n',
        'data: [DONE]\n\n',
      ]),
    );
    await generator.generateContent(
      {
        model: 'auto',
        contents: 'x'.repeat(12000),
        config: { maxOutputTokens: 8192 },
      },
      'p-clamp-1',
      LlmRole.MAIN,
    );
    const body1 = JSON.parse(fetchMock.mock.calls[1][1].body);
    expect(body1.model).toBe('small-qwen');
    expect(body1.max_tokens).toBe(4096 - 3000);

    // Nearly full context (~4000 tokens of prompt) -> clamped to minimum 256
    fetchMock.mockResolvedValueOnce(
      createSseResponse([
        'data: {"choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":"stop"}]}\n\n',
        'data: [DONE]\n\n',
      ]),
    );
    await generator.generateContent(
      {
        model: 'gemini-2.5-flash',
        contents: 'x'.repeat(16000),
        config: { maxOutputTokens: 8192 },
      },
      'p-clamp-2',
      LlmRole.UTILITY_TOOL,
    );
    const body2 = JSON.parse(fetchMock.mock.calls[2][1].body);
    expect(body2.model).toBe('small-qwen');
    expect(body2.max_tokens).toBe(256);
  });

  it('uses /tokenize with 256-entry cache and falls back to estimateTokenCountSync on failure', async () => {
    const generator = new OpenAIContentGenerator({
      baseUrl: 'http://127.0.0.1:8080/v1',
      sessionId: 'tok-sess',
    });

    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ tokens: [1, 2, 3, 4, 5] }), {
        status: 200,
      }),
    );

    const first = await generator.countTokens({
      model: 'qwen',
      contents: 'hello world',
    });
    expect(first).toEqual({ totalTokens: 5 });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledWith(
      'http://127.0.0.1:8080/tokenize',
      expect.objectContaining({
        method: 'POST',
        headers: expect.objectContaining({ 'x-session-id': 'tok-sess' }),
        body: JSON.stringify({ content: 'hello world' }),
      }),
    );

    // Second call uses cache
    const second = await generator.countTokens({
      model: 'qwen',
      contents: 'hello world',
    });
    expect(second).toEqual({ totalTokens: 5 });
    expect(fetchMock).toHaveBeenCalledTimes(1);

    // Error falls back to estimateTokenCountSync (16 chars / 4 = 4)
    fetchMock.mockResolvedValueOnce(new Response('err', { status: 500 }));
    const fallback = await generator.countTokens({
      model: 'qwen',
      contents: 'abcdabcdabcdabcd',
    });
    expect(fallback).toEqual({ totalTokens: 4 });
  });

  it('evicts oldest tokenize cache entries past 256 entries', async () => {
    const generator = new OpenAIContentGenerator({
      baseUrl: 'http://127.0.0.1:8080',
    });
    fetchMock.mockImplementation(() =>
      Promise.resolve(
        new Response(JSON.stringify({ tokens: [1, 2] }), { status: 200 }),
      ),
    );

    for (let i = 0; i < 257; i++) {
      await generator.countTokens({ model: 'qwen', contents: `msg-${i}` });
    }
    expect(fetchMock).toHaveBeenCalledTimes(257);

    // msg-1 should still be cached, msg-0 should have been evicted
    await generator.countTokens({ model: 'qwen', contents: 'msg-1' });
    expect(fetchMock).toHaveBeenCalledTimes(257);

    await generator.countTokens({ model: 'qwen', contents: 'msg-0' });
    expect(fetchMock).toHaveBeenCalledTimes(258);
  });

  it('handles mid-stream error payloads and abort signals immediately', async () => {
    fetchMock.mockResolvedValueOnce(
      createSseResponse([
        'data: {"error":{"message":"context overflow","status":400}}\n\n',
      ]),
    );
    const generator = new OpenAIContentGenerator({
      baseUrl: 'http://127.0.0.1:8080',
    });

    await expect(
      generator.generateContent(
        { model: 'qwen', contents: 'hi' },
        'p-err',
        LlmRole.MAIN,
      ),
    ).rejects.toMatchObject({ message: 'context overflow', status: 400 });

    const abortController = new AbortController();
    abortController.abort();
    await expect(
      generator.generateContentStream(
        {
          model: 'qwen',
          contents: 'hi',
          config: { abortSignal: abortController.signal },
        },
        'p-abort',
        LlmRole.MAIN,
      ),
    ).rejects.toMatchObject({ name: 'AbortError' });

    // Non-200 HTTP error from /v1/chat/completions
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ error: { message: 'bad request' } }), {
        status: 400,
      }),
    );
    await expect(
      generator.generateContentStream(
        { model: 'qwen', contents: 'hi' },
        'p-400',
        LlmRole.MAIN,
      ),
    ).rejects.toMatchObject({ message: 'bad request', status: 400 });

    // Mid-stream abort
    const midAbortController = new AbortController();
    fetchMock.mockResolvedValueOnce(
      createSseResponse([
        'data: {"choices":[{"index":0,"delta":{"content":"part1"},"finish_reason":null}]}\n\n',
        'data: {"choices":[{"index":0,"delta":{"content":"part2"},"finish_reason":"stop"}]}\n\n',
      ]),
    );
    const stream = await generator.generateContentStream(
      {
        model: 'qwen',
        contents: 'hi',
        config: { abortSignal: midAbortController.signal },
      },
      'p-mid-abort',
      LlmRole.MAIN,
    );
    const first = await stream.next();
    expect(first.value?.text).toBe('part1');
    midAbortController.abort();
    await expect(stream.next()).rejects.toMatchObject({ name: 'AbortError' });
  });

  it('decodes split multi-byte UTF-8 characters cleanly across SSE chunks', async () => {
    const encoder = new TextEncoder();
    const bytes = encoder.encode(
      'data: {"choices":[{"index":0,"delta":{"content":"你好🚀"},"finish_reason":"stop"}]}\n\ndata: [DONE]\n\n',
    );
    // Split directly inside multi-byte UTF-8 sequence
    const splitIdx = bytes.indexOf(0xe4) + 1;
    const streamBody = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(bytes.slice(0, splitIdx));
        controller.enqueue(bytes.slice(splitIdx));
        controller.close();
      },
    });
    fetchMock.mockResolvedValueOnce(
      new Response(streamBody, {
        status: 200,
        headers: { 'Content-Type': 'text/event-stream' },
      }),
    );

    const generator = new OpenAIContentGenerator({
      baseUrl: 'http://127.0.0.1:8080',
    });
    const resp = await generator.generateContent(
      { model: 'qwen', contents: 'utf8' },
      'p-utf8',
      LlmRole.MAIN,
    );
    expect(resp.text).toBe('你好🚀');
  });

  it('maps /v1/embeddings responses and throws clear error when unsupported', async () => {
    const generator = new OpenAIContentGenerator({
      baseUrl: 'http://127.0.0.1:8080/v1',
    });

    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          data: [
            { index: 1, embedding: [0.3, 0.4] },
            { index: 0, embedding: [0.1, 0.2] },
          ],
        }),
        { status: 200 },
      ),
    );

    const result = await generator.embedContent({
      model: 'nomic-embed',
      contents: ['first', 'second'],
    });
    expect(result).toEqual({
      embeddings: [{ values: [0.1, 0.2] }, { values: [0.3, 0.4] }],
    });

    fetchMock.mockResolvedValueOnce(
      new Response('Not implemented', { status: 501 }),
    );
    await expect(
      generator.embedContent({
        model: 'nomic-embed',
        contents: ['first'],
      }),
    ).rejects.toThrow(/unsupported or failed with HTTP 501/);
  });
});
