/**
 * @license
 * Copyright 2026 Google LLC
 * SPDX-License-Identifier: Apache-2.0
 */

import {
  FinishReason,
  GenerateContentResponse,
  type Candidate,
  type Content,
  type ContentListUnion,
  type ContentUnion,
  type CountTokensParameters,
  type CountTokensResponse,
  type EmbedContentParameters,
  type EmbedContentResponse,
  type FunctionCall,
  type FunctionDeclaration,
  type GenerateContentConfig,
  type GenerateContentParameters,
  type GenerateContentResponseUsageMetadata,
  type Part,
  type PartUnion,
  type Tool,
  type ToolListUnion,
} from '@google/genai';
import type { LlmRole } from '../telemetry/llmRole.js';
import type { ContentGenerator } from './contentGenerator.js';
import {
  DEFAULT_LOCAL_OUTPUT_TOKEN_LIMIT,
  DEFAULT_LOCAL_TOKEN_LIMIT,
  DEFAULT_TOKEN_LIMIT,
  outputTokenLimit,
  registerModelTokenLimit,
  tokenLimit,
} from './tokenLimits.js';
import { estimateTokenCountSync } from '../utils/tokenCalculation.js';
import { createAbortError } from '../utils/delay.js';

const FALLBACK_BASE_URL = 'http://127.0.0.1:8080';
const FALLBACK_MODEL = 'qwen';
const TOKENIZE_CACHE_MAX_SIZE = 256;
const TOKENIZE_TIMEOUT_MS = 2000;
const MIN_CLAMPED_OUTPUT_TOKENS = 256;

const JSON_SCHEMA_TYPES = new Set([
  'object',
  'string',
  'number',
  'integer',
  'boolean',
  'array',
  'null',
]);

export interface OpenAIContentGeneratorOptions {
  baseUrl: string;
  apiKey?: string;
  sessionId?: string;
  customHeaders?: Record<string, string>;
  defaultModel?: string;
}

export interface LocalModelDiscoveryResult {
  modelId: string;
  contextLimit?: number;
}

interface OpenAIToolCall {
  id: string;
  type: 'function';
  function: {
    name: string;
    arguments: string;
  };
}

interface OpenAIMessage {
  role: 'system' | 'user' | 'assistant' | 'tool';
  content:
    | string
    | Array<
        | { type: 'text'; text: string }
        | { type: 'image_url'; image_url: { url: string } }
      >;
  reasoning_content?: string;
  tool_calls?: OpenAIToolCall[];
  tool_call_id?: string;
}

interface OpenAIToolDefinition {
  type: 'function';
  function: {
    name: string;
    description?: string;
    parameters: Record<string, unknown>;
  };
}

interface OpenAIUsage {
  prompt_tokens?: number;
  completion_tokens?: number;
  total_tokens?: number;
  prompt_tokens_details?: {
    cached_tokens?: number;
  };
  completion_tokens_details?: {
    reasoning_tokens?: number;
  };
}

interface OpenAIStreamDeltaToolCall {
  index?: number;
  id?: string;
  type?: string;
  function?: {
    name?: string;
    arguments?: string;
  };
}

interface OpenAIStreamChunk {
  id?: string;
  model?: string;
  choices?: Array<{
    index?: number;
    delta?: {
      role?: string;
      content?: string | null;
      reasoning_content?: string | null;
      tool_calls?: OpenAIStreamDeltaToolCall[];
    };
    finish_reason?: string | null;
  }>;
  usage?: OpenAIUsage | null;
  error?:
    | string
    | {
        message?: string;
        type?: string;
        code?: string | number;
        status?: number;
      };
}

const localModelDiscoveryCache = new Map<string, LocalModelDiscoveryResult>();
const discoveredContextLimits = new Map<string, number>();

export function clearLocalModelDiscoveryCache(): void {
  localModelDiscoveryCache.clear();
  discoveredContextLimits.clear();
}

export function normalizeLocalOpenAIRootUrl(baseUrl: string): string {
  let normalized = baseUrl.trim().replace(/\/+$/, '');
  if (normalized.endsWith('/v1')) {
    normalized = normalized.slice(0, -3).replace(/\/+$/, '');
  }
  return normalized;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function parsePositiveNumber(value: unknown): number | undefined {
  if (typeof value === 'number' && Number.isFinite(value) && value > 0) {
    return Math.floor(value);
  }
  return undefined;
}

export async function discoverLocalModel(
  baseUrl: string = FALLBACK_BASE_URL,
  timeoutMs: number = 1500,
): Promise<LocalModelDiscoveryResult | undefined> {
  const rootUrl = normalizeLocalOpenAIRootUrl(baseUrl || FALLBACK_BASE_URL);
  if (!rootUrl) {
    return undefined;
  }

  const cached = localModelDiscoveryCache.get(rootUrl);
  if (cached) {
    if (cached.contextLimit !== undefined) {
      registerModelTokenLimit(cached.modelId, cached.contextLimit);
      discoveredContextLimits.set(cached.modelId, cached.contextLimit);
    }
    return cached;
  }

  const controller = new AbortController();
  const timer = setTimeout(() => {
    controller.abort();
  }, timeoutMs);

  try {
    const response = await fetch(`${rootUrl}/v1/models`, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal: controller.signal,
    });
    if (!response.ok) {
      return undefined;
    }

    const payload: unknown = await response.json();
    if (!isPlainObject(payload)) {
      return undefined;
    }

    const list = Array.isArray(payload['data'])
      ? payload['data']
      : Array.isArray(payload['models'])
        ? payload['models']
        : undefined;
    if (!list || list.length === 0) {
      return undefined;
    }

    const first = list[0];
    if (!isPlainObject(first)) {
      return undefined;
    }

    const rawId = first['id'];
    if (typeof rawId !== 'string' || !rawId.trim()) {
      return undefined;
    }
    const modelId = rawId.trim();

    const meta = isPlainObject(first['meta']) ? first['meta'] : undefined;
    const contextLimit =
      parsePositiveNumber(meta?.['n_ctx']) ??
      parsePositiveNumber(first['max_model_len']) ??
      parsePositiveNumber(first['context_length']) ??
      parsePositiveNumber(first['n_ctx']) ??
      parsePositiveNumber(meta?.['context_length']) ??
      parsePositiveNumber(meta?.['max_model_len']);

    if (contextLimit !== undefined) {
      registerModelTokenLimit(modelId, contextLimit);
      discoveredContextLimits.set(modelId, contextLimit);
    }

    const result: LocalModelDiscoveryResult =
      contextLimit !== undefined ? { modelId, contextLimit } : { modelId };
    localModelDiscoveryCache.set(rootUrl, result);
    return result;
  } catch {
    return undefined;
  } finally {
    clearTimeout(timer);
  }
}

function normalizeSchemaType(value: unknown): unknown {
  if (typeof value === 'string') {
    const lower = value.trim().toLowerCase();
    if (lower === 'type_unspecified') {
      return undefined;
    }
    if (JSON_SCHEMA_TYPES.has(lower)) {
      return lower;
    }
    return value;
  }
  if (Array.isArray(value)) {
    return value
      .map((item) => {
        if (typeof item === 'string') {
          const lower = item.trim().toLowerCase();
          return JSON_SCHEMA_TYPES.has(lower) ? lower : item;
        }
        return item;
      })
      .filter((item) => item !== undefined);
  }
  return value;
}

function normalizeJsonSchema(raw: unknown): Record<string, unknown> {
  if (!isPlainObject(raw)) {
    return {};
  }

  const out: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(raw)) {
    if (key === '$schema' || val === undefined) {
      continue;
    }

    if (key === 'type') {
      const normalizedType = normalizeSchemaType(val);
      if (normalizedType !== undefined) {
        out['type'] = normalizedType;
      }
      continue;
    }

    if (
      (key === 'properties' || key === '$defs' || key === 'definitions') &&
      isPlainObject(val)
    ) {
      const mapped: Record<string, unknown> = {};
      for (const [propKey, propVal] of Object.entries(val)) {
        mapped[propKey] = isPlainObject(propVal)
          ? normalizeJsonSchema(propVal)
          : propVal;
      }
      out[key] = mapped;
      continue;
    }

    if (key === 'items') {
      if (isPlainObject(val)) {
        out[key] = normalizeJsonSchema(val);
      } else if (Array.isArray(val)) {
        out[key] = val.map((item) =>
          isPlainObject(item) ? normalizeJsonSchema(item) : item,
        );
      } else {
        out[key] = val;
      }
      continue;
    }

    if (
      (key === 'anyOf' ||
        key === 'oneOf' ||
        key === 'allOf' ||
        key === 'prefixItems') &&
      Array.isArray(val)
    ) {
      out[key] = val.map((item) =>
        isPlainObject(item) ? normalizeJsonSchema(item) : item,
      );
      continue;
    }

    if (key === 'not' && isPlainObject(val)) {
      out[key] = normalizeJsonSchema(val);
      continue;
    }

    if (key === 'additionalProperties' && isPlainObject(val)) {
      out[key] = normalizeJsonSchema(val);
      continue;
    }

    out[key] = val;
  }

  return out;
}

function normalizeToolParametersSchema(raw: unknown): Record<string, unknown> {
  if (!isPlainObject(raw)) {
    return { type: 'object', properties: {} };
  }
  const normalized = normalizeJsonSchema(raw);
  const hasCombinator =
    normalized['anyOf'] !== undefined ||
    normalized['oneOf'] !== undefined ||
    normalized['allOf'] !== undefined;
  if (normalized['type'] === undefined && !hasCombinator) {
    normalized['type'] = 'object';
  }
  if (
    normalized['type'] === 'object' &&
    normalized['properties'] === undefined &&
    !hasCombinator
  ) {
    normalized['properties'] = {};
  }
  return normalized;
}

function isContentObject(value: unknown): value is Content {
  return (
    typeof value === 'object' &&
    value !== null &&
    !Array.isArray(value) &&
    ('parts' in value || 'role' in value)
  );
}

function toPart(part: PartUnion): Part {
  return typeof part === 'string' ? { text: part } : part;
}

function normalizeContents(contents: ContentListUnion | undefined): Content[] {
  if (!contents) {
    return [];
  }
  if (typeof contents === 'string') {
    return [{ role: 'user', parts: [{ text: contents }] }];
  }
  if (Array.isArray(contents)) {
    if (contents.length === 0) {
      return [];
    }
    const hasContentObjects = contents.some((item) => isContentObject(item));
    if (!hasContentObjects) {
      return [
        {
          role: 'user',
          parts: contents.map((item) => toPart(item as PartUnion)),
        },
      ];
    }
    return contents.map((item) => {
      if (isContentObject(item)) {
        return {
          ...item,
          parts: (item.parts ?? []).filter((p): p is Part => p != null),
        };
      }
      return {
        role: 'user',
        parts: [toPart(item)],
      };
    });
  }
  if (isContentObject(contents)) {
    return [
      {
        ...contents,
        parts: (contents.parts ?? []).filter((p): p is Part => p != null),
      },
    ];
  }
  return [{ role: 'user', parts: [toPart(contents)] }];
}

function extractSystemInstructionParts(
  systemInstruction?: ContentUnion,
): Part[] {
  if (!systemInstruction) {
    return [];
  }
  if (typeof systemInstruction === 'string') {
    return systemInstruction ? [{ text: systemInstruction }] : [];
  }
  if (Array.isArray(systemInstruction)) {
    return systemInstruction.map((item) => toPart(item));
  }
  if (isContentObject(systemInstruction)) {
    return (systemInstruction.parts ?? []).filter((p): p is Part => p != null);
  }
  return [toPart(systemInstruction)];
}

function extractSystemInstructionText(
  systemInstruction?: ContentUnion,
): string {
  const parts = extractSystemInstructionParts(systemInstruction);
  const texts: string[] = [];
  for (const part of parts) {
    if (typeof part.text === 'string' && !part.thought && part.text.length > 0) {
      texts.push(part.text);
    }
  }
  return texts.join('\n');
}

function serializeFunctionResponse(response: unknown): string {
  if (typeof response === 'string') {
    return response;
  }
  if (response === undefined || response === null) {
    return '{}';
  }
  return JSON.stringify(response);
}

function convertContentsToOpenAIMessages(
  contents: Content[],
  systemInstruction?: ContentUnion,
): OpenAIMessage[] {
  const messages: OpenAIMessage[] = [];

  const systemText = extractSystemInstructionText(systemInstruction);
  if (systemText.trim().length > 0) {
    messages.push({ role: 'system', content: systemText });
  }

  let syntheticCallSeq = 0;
  const pendingToolCalls: Array<{ id: string; name: string }> = [];

  const takeMatchingCallId = (id?: string, name?: string): string => {
    if (id) {
      const idx = pendingToolCalls.findIndex((item) => item.id === id);
      if (idx !== -1) {
        pendingToolCalls.splice(idx, 1);
      }
      return id;
    }
    if (name) {
      const idx = pendingToolCalls.findIndex((item) => item.name === name);
      if (idx !== -1) {
        const [matched] = pendingToolCalls.splice(idx, 1);
        return matched.id;
      }
    }
    const next = pendingToolCalls.shift();
    if (next) {
      return next.id;
    }
    return `call_${++syntheticCallSeq}`;
  };

  for (const turn of contents) {
    const parts = turn.parts ?? [];
    const role = turn.role ?? 'user';

    if (role === 'system') {
      const text = parts
        .filter((p) => typeof p.text === 'string' && !p.thought)
        .map((p) => p.text)
        .join('\n');
      if (text) {
        messages.push({ role: 'system', content: text });
      }
      continue;
    }

    if (role === 'model') {
      let reasoningContent = '';
      let textContent = '';
      const toolCalls: OpenAIToolCall[] = [];

      for (const part of parts) {
        if (part.thought && typeof part.text === 'string') {
          reasoningContent += part.text;
        } else if (typeof part.text === 'string') {
          textContent += part.text;
        }
        if (part.functionCall) {
          const fnName = part.functionCall.name?.trim() || 'generic_tool';
          const callId =
            part.functionCall.id?.trim() || `call_${++syntheticCallSeq}`;
          pendingToolCalls.push({ id: callId, name: fnName });
          toolCalls.push({
            id: callId,
            type: 'function',
            function: {
              name: fnName,
              arguments: JSON.stringify(part.functionCall.args ?? {}),
            },
          });
        }
      }

      if (
        textContent.length > 0 ||
        reasoningContent.length > 0 ||
        toolCalls.length > 0
      ) {
        const assistantMessage: OpenAIMessage = {
          role: 'assistant',
          content: textContent,
        };
        if (reasoningContent.length > 0) {
          assistantMessage.reasoning_content = reasoningContent;
        }
        if (toolCalls.length > 0) {
          assistantMessage.tool_calls = toolCalls;
        }
        messages.push(assistantMessage);
      }
      continue;
    }

    // 'user' (or any non-model role)
    let userText = '';
    const imageParts: Array<{ type: 'image_url'; image_url: { url: string } }> =
      [];

    for (const part of parts) {
      if (part.functionResponse) {
        const fr = part.functionResponse;
        const toolCallId = takeMatchingCallId(
          fr.id?.trim() || undefined,
          fr.name?.trim() || undefined,
        );
        messages.push({
          role: 'tool',
          tool_call_id: toolCallId,
          content: serializeFunctionResponse(fr.response),
        });
      } else if (typeof part.text === 'string' && !part.thought) {
        userText += part.text;
      } else if (
        part.inlineData?.mimeType?.startsWith('image/') &&
        part.inlineData.data
      ) {
        imageParts.push({
          type: 'image_url',
          image_url: {
            url: `data:${part.inlineData.mimeType};base64,${part.inlineData.data}`,
          },
        });
      }
    }

    if (imageParts.length > 0) {
      const contentArray: Array<
        | { type: 'text'; text: string }
        | { type: 'image_url'; image_url: { url: string } }
      > = [];
      if (userText.length > 0) {
        contentArray.push({ type: 'text', text: userText });
      }
      contentArray.push(...imageParts);
      messages.push({ role: 'user', content: contentArray });
    } else if (userText.length > 0) {
      messages.push({ role: 'user', content: userText });
    }
  }

  return messages;
}

function convertTools(
  tools?: ToolListUnion,
): {
  openAiTools: OpenAIToolDefinition[];
  toolSchemasByName: Map<string, Record<string, unknown>>;
} {
  const openAiTools: OpenAIToolDefinition[] = [];
  const toolSchemasByName = new Map<string, Record<string, unknown>>();
  if (!tools || !Array.isArray(tools)) {
    return { openAiTools, toolSchemasByName };
  }

  for (const toolUnion of tools) {
    if (!toolUnion || typeof toolUnion !== 'object') {
      continue;
    }
    const tool = toolUnion as Tool;
    if (!Array.isArray(tool.functionDeclarations)) {
      continue;
    }
    for (const fd of tool.functionDeclarations as FunctionDeclaration[]) {
      const name = fd?.name?.trim();
      if (!name) {
        continue;
      }
      const parameters = normalizeToolParametersSchema(
        fd.parametersJsonSchema ?? fd.parameters,
      );
      toolSchemasByName.set(name, parameters);
      openAiTools.push({
        type: 'function',
        function: {
          name,
          ...(fd.description ? { description: fd.description } : {}),
          parameters,
        },
      });
    }
  }

  return { openAiTools, toolSchemasByName };
}

function mapToolChoice(
  config?: GenerateContentConfig,
  hasTools?: boolean,
):
  | 'none'
  | 'auto'
  | 'required'
  | { type: 'function'; function: { name: string } }
  | undefined {
  if (!hasTools) {
    return undefined;
  }
  const fcc = config?.toolConfig?.functionCallingConfig;
  if (!fcc?.mode) {
    return undefined;
  }
  const mode = String(fcc.mode).toUpperCase();
  if (mode === 'NONE') {
    return 'none';
  }
  if (mode === 'AUTO') {
    return 'auto';
  }
  if (mode === 'ANY' || mode === 'VALIDATED') {
    if (fcc.allowedFunctionNames && fcc.allowedFunctionNames.length === 1) {
      return {
        type: 'function',
        function: { name: fcc.allowedFunctionNames[0] },
      };
    }
    return 'required';
  }
  return undefined;
}

function mapFinishReason(rawReason?: string | null): FinishReason | undefined {
  if (!rawReason) {
    return undefined;
  }
  switch (rawReason) {
    case 'stop':
    case 'tool_calls':
    case 'function_call':
      return FinishReason.STOP;
    case 'length':
      return FinishReason.MAX_TOKENS;
    case 'content_filter':
      return FinishReason.SAFETY;
    case 'malformed_function_call':
      return FinishReason.MALFORMED_FUNCTION_CALL;
    default:
      return FinishReason.OTHER;
  }
}

function mapUsageMetadata(
  usage?: OpenAIUsage | null,
): GenerateContentResponseUsageMetadata | undefined {
  if (!usage) {
    return undefined;
  }
  const metadata: GenerateContentResponseUsageMetadata = {};
  if (typeof usage.prompt_tokens === 'number') {
    metadata.promptTokenCount = usage.prompt_tokens;
  }
  if (typeof usage.completion_tokens === 'number') {
    metadata.candidatesTokenCount = usage.completion_tokens;
  }
  if (typeof usage.total_tokens === 'number') {
    metadata.totalTokenCount = usage.total_tokens;
  }
  if (typeof usage.prompt_tokens_details?.cached_tokens === 'number') {
    metadata.cachedContentTokenCount = usage.prompt_tokens_details.cached_tokens;
  }
  if (typeof usage.completion_tokens_details?.reasoning_tokens === 'number') {
    metadata.thoughtsTokenCount =
      usage.completion_tokens_details.reasoning_tokens;
  }
  return Object.keys(metadata).length > 0 ? metadata : undefined;
}

function createGenerateContentResponse(params: {
  parts?: Part[];
  finishReason?: FinishReason;
  usageMetadata?: GenerateContentResponseUsageMetadata;
  responseId?: string;
  modelVersion?: string;
}): GenerateContentResponse {
  const response = new GenerateContentResponse();
  if (params.parts !== undefined || params.finishReason !== undefined) {
    const candidate: Candidate = {
      index: 0,
      content: {
        role: 'model',
        parts: params.parts ?? [],
      },
    };
    if (params.finishReason !== undefined) {
      candidate.finishReason = params.finishReason;
    }
    response.candidates = [candidate];
  }
  if (params.usageMetadata !== undefined) {
    response.usageMetadata = params.usageMetadata;
  }
  if (params.responseId !== undefined) {
    response.responseId = params.responseId;
  }
  if (params.modelVersion !== undefined) {
    response.modelVersion = params.modelVersion;
  }
  return response;
}

function trailingPartialTagLength(str: string, tag: string): number {
  const maxLen = Math.min(str.length, tag.length - 1);
  for (let len = maxLen; len >= 1; len--) {
    if (str.endsWith(tag.slice(0, len))) {
      return len;
    }
  }
  return 0;
}

function parseXmlParameterValue(
  rawValue: string,
  expectedType?: unknown,
): unknown {
  const unwrapped = rawValue.replace(/^\r?\n/, '').replace(/\r?\n$/, '');
  const trimmed = unwrapped.trim();

  if (expectedType === 'string') {
    return unwrapped;
  }

  if (
    trimmed === 'true' ||
    trimmed === 'false' ||
    trimmed === 'null' ||
    /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?$/.test(trimmed) ||
    ((trimmed.startsWith('{') && trimmed.endsWith('}')) ||
      (trimmed.startsWith('[') && trimmed.endsWith(']')))
  ) {
    try {
      return JSON.parse(trimmed);
    } catch {
      return unwrapped;
    }
  }

  return unwrapped;
}

function parseQwenXmlToolCallBlock(
  block: string,
  toolSchemasByName: Map<string, Record<string, unknown>>,
  nextId: () => string,
): FunctionCall | undefined {
  const fnMatch =
    /^<tool_call>\s*<function=([^>]+)>([\s\S]*?)<\/function>\s*<\/tool_call>$/.exec(
      block.trim(),
    );
  if (!fnMatch) {
    return undefined;
  }

  const name = fnMatch[1].trim();
  const body = fnMatch[2];
  const schema = toolSchemasByName.get(name);
  const properties = isPlainObject(schema?.['properties'])
    ? schema['properties']
    : undefined;

  const args: Record<string, unknown> = {};
  const paramRegex = /<parameter=([^>]+)>([\s\S]*?)<\/parameter>/g;
  let paramMatch: RegExpExecArray | null;
  while ((paramMatch = paramRegex.exec(body)) !== null) {
    const paramName = paramMatch[1].trim();
    const rawParamVal = paramMatch[2];
    const propSchema =
      properties && isPlainObject(properties[paramName])
        ? properties[paramName]
        : undefined;
    args[paramName] = parseXmlParameterValue(rawParamVal, propSchema?.['type']);
  }

  return {
    id: nextId(),
    name,
    args,
  };
}

function serializeContentsForTokenize(
  contents: Content[],
  systemInstruction?: ContentUnion,
): { serialized: string; parts: Part[] } {
  const allParts: Part[] = [];
  const textChunks: string[] = [];

  const sysParts = extractSystemInstructionParts(systemInstruction);
  for (const part of sysParts) {
    allParts.push(part);
    if (typeof part.text === 'string') {
      textChunks.push(part.text);
    }
  }

  for (const content of contents) {
    for (const part of content.parts ?? []) {
      allParts.push(part);
      if (typeof part.text === 'string') {
        textChunks.push(part.text);
      } else if (part.functionCall) {
        textChunks.push(JSON.stringify(part.functionCall));
      } else if (part.functionResponse) {
        textChunks.push(JSON.stringify(part.functionResponse));
      }
    }
  }

  return {
    serialized: textChunks.join('\n'),
    parts: allParts,
  };
}

function extractTextsForEmbeddings(contents: ContentListUnion): string[] {
  if (typeof contents === 'string') {
    return [contents];
  }
  if (Array.isArray(contents)) {
    const results: string[] = [];
    for (const item of contents) {
      if (typeof item === 'string') {
        results.push(item);
      } else if (isContentObject(item)) {
        const text = (item.parts ?? [])
          .filter((p): p is Part & { text: string } => typeof p?.text === 'string')
          .map((p) => p.text)
          .join('');
        results.push(text);
      } else if (item && typeof item === 'object' && 'text' in item) {
        results.push(typeof item.text === 'string' ? item.text : '');
      }
    }
    return results;
  }
  if (isContentObject(contents)) {
    return [
      (contents.parts ?? [])
        .filter((p): p is Part & { text: string } => typeof p?.text === 'string')
        .map((p) => p.text)
        .join(''),
    ];
  }
  if (contents && typeof contents === 'object' && 'text' in contents) {
    return [typeof contents.text === 'string' ? contents.text : ''];
  }
  return [];
}

function createHttpStatusError(message: string, status: number): Error {
  return Object.assign(new Error(message), { status });
}

export class OpenAIContentGenerator implements ContentGenerator {
  private readonly rootUrl: string;
  private readonly apiKey?: string;
  private readonly sessionId?: string;
  private readonly customHeaders: Record<string, string>;
  private readonly defaultModel?: string;
  private readonly tokenizeCache = new Map<string, number>();

  constructor(options: OpenAIContentGeneratorOptions) {
    this.rootUrl = normalizeLocalOpenAIRootUrl(
      options.baseUrl || FALLBACK_BASE_URL,
    );
    this.apiKey = options.apiKey;
    this.sessionId = options.sessionId;
    this.customHeaders = options.customHeaders
      ? { ...options.customHeaders }
      : {};
    this.defaultModel = options.defaultModel;
  }

  private resolveModelName(requestedModel?: string): string {
    const trimmed = requestedModel?.trim();
    if (!trimmed) {
      return this.defaultModel || FALLBACK_MODEL;
    }
    if (
      trimmed === 'auto' ||
      trimmed === 'auto-gemini-3' ||
      trimmed === 'auto-gemini-2.5' ||
      trimmed === 'pro' ||
      trimmed === 'flash' ||
      trimmed === 'flash-lite'
    ) {
      return this.defaultModel || FALLBACK_MODEL;
    }
    if (this.defaultModel && trimmed.startsWith('gemini-')) {
      return this.defaultModel;
    }
    return trimmed;
  }

  private buildHeaders(): Record<string, string> {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
    };
    if (this.apiKey) {
      headers['Authorization'] = `Bearer ${this.apiKey}`;
    }
    if (this.sessionId) {
      headers['x-session-id'] = this.sessionId;
    }
    return {
      ...headers,
      ...this.customHeaders,
    };
  }

  private getEffectiveContextLimit(model: string): number {
    const registryLimit = tokenLimit(model);
    if (registryLimit !== DEFAULT_TOKEN_LIMIT) {
      return registryLimit;
    }
    const discoveredLimit = discoveredContextLimits.get(model);
    if (discoveredLimit !== undefined) {
      return discoveredLimit;
    }
    return DEFAULT_LOCAL_TOKEN_LIMIT;
  }

  private computeClampedMaxTokens(
    model: string,
    contents: Content[],
    config: GenerateContentConfig | undefined,
    openAiTools: OpenAIToolDefinition[],
  ): number {
    const contextLimit = this.getEffectiveContextLimit(model);
    const defaultOutputCap =
      outputTokenLimit(model) ?? DEFAULT_LOCAL_OUTPUT_TOKEN_LIMIT;
    const requestedMax =
      typeof config?.maxOutputTokens === 'number' &&
      Number.isFinite(config.maxOutputTokens) &&
      config.maxOutputTokens > 0
        ? Math.floor(config.maxOutputTokens)
        : defaultOutputCap;

    const promptParts: Part[] = [
      ...extractSystemInstructionParts(config?.systemInstruction),
    ];
    for (const turn of contents) {
      for (const part of turn.parts ?? []) {
        promptParts.push(part);
      }
    }

    let estimatedPromptTokens = estimateTokenCountSync(promptParts);
    if (openAiTools.length > 0) {
      estimatedPromptTokens += estimateTokenCountSync([
        { text: JSON.stringify(openAiTools) },
      ]);
    }

    const availableTokens = contextLimit - estimatedPromptTokens;
    return Math.min(
      requestedMax,
      Math.max(MIN_CLAMPED_OUTPUT_TOKENS, availableTokens),
    );
  }

  private buildChatCompletionBody(
    request: GenerateContentParameters,
  ): {
    body: Record<string, unknown>;
    resolvedModel: string;
    toolSchemasByName: Map<string, Record<string, unknown>>;
  } {
    const resolvedModel = this.resolveModelName(request.model);
    const config = request.config;
    const normalizedContents = normalizeContents(request.contents);
    const messages = convertContentsToOpenAIMessages(
      normalizedContents,
      config?.systemInstruction,
    );
    const { openAiTools, toolSchemasByName } = convertTools(config?.tools);
    const maxTokens = this.computeClampedMaxTokens(
      resolvedModel,
      normalizedContents,
      config,
      openAiTools,
    );

    const body: Record<string, unknown> = {
      model: resolvedModel,
      messages,
      stream: true,
      stream_options: { include_usage: true },
      max_tokens: maxTokens,
    };

    if (openAiTools.length > 0) {
      body['tools'] = openAiTools;
      const toolChoice = mapToolChoice(config, true);
      if (toolChoice !== undefined) {
        body['tool_choice'] = toolChoice;
      }
    }

    if (typeof config?.temperature === 'number') {
      body['temperature'] = config.temperature;
    }
    if (typeof config?.topP === 'number') {
      body['top_p'] = config.topP;
    }
    if (typeof config?.topK === 'number') {
      body['top_k'] = config.topK;
    }
    if (
      Array.isArray(config?.stopSequences) &&
      config.stopSequences.length > 0
    ) {
      body['stop'] = config.stopSequences;
    }
    if (typeof config?.presencePenalty === 'number') {
      body['presence_penalty'] = config.presencePenalty;
    }
    if (typeof config?.frequencyPenalty === 'number') {
      body['frequency_penalty'] = config.frequencyPenalty;
    }
    if (typeof config?.seed === 'number') {
      body['seed'] = config.seed;
    }

    if (config?.responseMimeType === 'application/json') {
      const rawResponseSchema =
        config.responseJsonSchema ?? config.responseSchema;
      if (isPlainObject(rawResponseSchema)) {
        body['response_format'] = {
          type: 'json_schema',
          json_schema: {
            name: 'response',
            strict: true,
            schema: normalizeJsonSchema(rawResponseSchema),
          },
        };
      } else {
        body['response_format'] = { type: 'json_object' };
      }

      const thinkingBudget = config.thinkingConfig?.thinkingBudget;
      if (typeof thinkingBudget === 'number' && thinkingBudget > 0) {
        body['reasoning_budget'] = thinkingBudget;
      } else {
        body['chat_template_kwargs'] = { enable_thinking: false };
      }
    } else if (config?.thinkingConfig) {
      const tc = config.thinkingConfig;
      const level =
        typeof tc.thinkingLevel === 'string'
          ? tc.thinkingLevel.toUpperCase()
          : undefined;
      if (
        tc.includeThoughts === false ||
        tc.thinkingBudget === 0 ||
        level === 'MINIMAL'
      ) {
        body['chat_template_kwargs'] = { enable_thinking: false };
      } else {
        if (level === 'LOW' || level === 'MEDIUM' || level === 'HIGH') {
          body['reasoning_effort'] = level.toLowerCase();
        }
        if (typeof tc.thinkingBudget === 'number' && tc.thinkingBudget > 0) {
          body['reasoning_budget'] = tc.thinkingBudget;
        }
      }
    }

    return { body, resolvedModel, toolSchemasByName };
  }

  async generateContent(
    request: GenerateContentParameters,
    userPromptId: string,
    role: LlmRole,
  ): Promise<GenerateContentResponse> {
    const stream = await this.generateContentStream(request, userPromptId, role);

    const consolidatedParts: Part[] = [];
    let finishReason: FinishReason | undefined;
    let usageMetadata: GenerateContentResponseUsageMetadata | undefined;
    let responseId: string | undefined;
    let modelVersion: string | undefined;

    for await (const chunk of stream) {
      if (chunk.responseId) {
        responseId = chunk.responseId;
      }
      if (chunk.modelVersion) {
        modelVersion = chunk.modelVersion;
      }
      if (chunk.usageMetadata) {
        usageMetadata = chunk.usageMetadata;
      }
      const candidate = chunk.candidates?.[0];
      if (candidate?.finishReason) {
        finishReason = candidate.finishReason;
      }
      for (const part of candidate?.content?.parts ?? []) {
        const last = consolidatedParts[consolidatedParts.length - 1];
        if (
          part.thought &&
          typeof part.text === 'string' &&
          last?.thought &&
          typeof last.text === 'string'
        ) {
          last.text += part.text;
        } else if (
          !part.thought &&
          typeof part.text === 'string' &&
          !part.functionCall &&
          last &&
          !last.thought &&
          typeof last.text === 'string' &&
          !last.functionCall
        ) {
          last.text += part.text;
        } else {
          consolidatedParts.push({ ...part });
        }
      }
    }

    return createGenerateContentResponse({
      parts: consolidatedParts,
      finishReason: finishReason ?? FinishReason.STOP,
      usageMetadata,
      responseId,
      modelVersion,
    });
  }

  async generateContentStream(
    request: GenerateContentParameters,
    _userPromptId: string,
    _role: LlmRole,
  ): Promise<AsyncGenerator<GenerateContentResponse>> {
    const abortSignal = request.config?.abortSignal;
    if (abortSignal?.aborted) {
      throw createAbortError();
    }

    const { body, resolvedModel, toolSchemasByName } =
      this.buildChatCompletionBody(request);

    let response: Response;
    try {
      response = await fetch(`${this.rootUrl}/v1/chat/completions`, {
        method: 'POST',
        headers: this.buildHeaders(),
        body: JSON.stringify(body),
        signal: abortSignal,
      });
    } catch (error) {
      if (abortSignal?.aborted) {
        throw createAbortError();
      }
      throw error;
    }

    if (!response.ok) {
      const errorText = await response.text().catch(() => '');
      let message = `OpenAI API error (${response.status})`;
      if (errorText) {
        try {
          const parsed: unknown = JSON.parse(errorText);
          if (
            isPlainObject(parsed) &&
            isPlainObject(parsed['error']) &&
            typeof parsed['error']['message'] === 'string'
          ) {
            message = parsed['error']['message'];
          } else if (
            isPlainObject(parsed) &&
            typeof parsed['message'] === 'string'
          ) {
            message = parsed['message'];
          } else {
            message = `${message}: ${errorText}`;
          }
        } catch {
          message = `${message}: ${errorText}`;
        }
      }
      throw createHttpStatusError(message, response.status);
    }

    if (!response.body) {
      throw new Error('Response body is missing from streaming chat completion.');
    }

    const reader = response.body.getReader();
    return this.readSseStream(
      reader,
      resolvedModel,
      toolSchemasByName,
      abortSignal,
    );
  }

  private async *readSseStream(
    reader: ReadableStreamDefaultReader<Uint8Array>,
    fallbackModel: string,
    toolSchemasByName: Map<string, Record<string, unknown>>,
    abortSignal?: AbortSignal,
  ): AsyncGenerator<GenerateContentResponse> {
    const decoder = new TextDecoder('utf-8');
    let lineBuffer = '';
    const pendingDataLines: string[] = [];

    let responseId: string | undefined;
    let modelVersion: string | undefined = fallbackModel;
    let rawFinishReason: string | null | undefined;
    let usageMetadata: GenerateContentResponseUsageMetadata | undefined;

    const toolCallsByIndex = new Map<
      number,
      { id?: string; name: string; arguments: string }
    >();

    // State for stripping and buffering Qwen XML <tool_call> blocks
    let textBuffer = '';
    let inXmlToolCall = false;
    let xmlBuffer = '';
    const capturedXmlBlocks: string[] = [];

    const flushVisibleText = (text: string): GenerateContentResponse =>
      createGenerateContentResponse({
        parts: [{ text }],
        responseId,
        modelVersion,
      });

    const processContentDelta = (
      contentDelta: string,
    ): GenerateContentResponse[] => {
      const emitted: GenerateContentResponse[] = [];
      textBuffer += contentDelta;

      while (textBuffer.length > 0) {
        if (inXmlToolCall) {
          xmlBuffer += textBuffer;
          textBuffer = '';
          const closeIdx = xmlBuffer.indexOf('</tool_call>');
          if (closeIdx === -1) {
            break;
          }
          const endPos = closeIdx + '</tool_call>'.length;
          capturedXmlBlocks.push(xmlBuffer.slice(0, endPos));
          const remainder = xmlBuffer.slice(endPos);
          xmlBuffer = '';
          inXmlToolCall = false;
          textBuffer = remainder;
          continue;
        }

        const openIdx = textBuffer.indexOf('<tool_call>');
        if (openIdx !== -1) {
          if (openIdx > 0) {
            emitted.push(flushVisibleText(textBuffer.slice(0, openIdx)));
          }
          textBuffer = textBuffer.slice(openIdx);
          inXmlToolCall = true;
          xmlBuffer = '';
          continue;
        }

        const partialLen = trailingPartialTagLength(textBuffer, '<tool_call>');
        if (partialLen > 0) {
          const safe = textBuffer.slice(0, textBuffer.length - partialLen);
          if (safe.length > 0) {
            emitted.push(flushVisibleText(safe));
          }
          textBuffer = textBuffer.slice(textBuffer.length - partialLen);
          break;
        }

        emitted.push(flushVisibleText(textBuffer));
        textBuffer = '';
      }

      return emitted;
    };

    const handleParsedChunk = (
      chunk: OpenAIStreamChunk,
    ): GenerateContentResponse[] => {
      if (chunk.error) {
        const errObj =
          typeof chunk.error === 'string'
            ? { message: chunk.error }
            : chunk.error;
        const msg = errObj.message || JSON.stringify(chunk.error);
        const status =
          typeof errObj.status === 'number'
            ? errObj.status
            : typeof errObj.code === 'number'
              ? errObj.code
              : undefined;
        throw status !== undefined
          ? createHttpStatusError(msg, status)
          : new Error(msg);
      }

      if (chunk.id) {
        responseId = chunk.id;
      }
      if (chunk.model) {
        modelVersion = chunk.model;
      }
      if (chunk.usage) {
        usageMetadata = mapUsageMetadata(chunk.usage);
      }

      const outputs: GenerateContentResponse[] = [];
      const choice = chunk.choices?.[0];
      if (!choice) {
        return outputs;
      }

      if (choice.finish_reason) {
        rawFinishReason = choice.finish_reason;
      }

      const delta = choice.delta;
      if (!delta) {
        return outputs;
      }

      if (
        typeof delta.reasoning_content === 'string' &&
        delta.reasoning_content.length > 0
      ) {
        outputs.push(
          createGenerateContentResponse({
            parts: [{ thought: true, text: delta.reasoning_content }],
            responseId,
            modelVersion,
          }),
        );
      }

      if (typeof delta.content === 'string' && delta.content.length > 0) {
        outputs.push(...processContentDelta(delta.content));
      }

      if (Array.isArray(delta.tool_calls)) {
        for (const tc of delta.tool_calls) {
          const idx =
            typeof tc.index === 'number' ? tc.index : toolCallsByIndex.size;
          let entry = toolCallsByIndex.get(idx);
          if (!entry) {
            entry = { id: undefined, name: '', arguments: '' };
            toolCallsByIndex.set(idx, entry);
          }
          if (tc.id) {
            entry.id = tc.id;
          }
          if (tc.function?.name) {
            if (!entry.name) {
              entry.name = tc.function.name;
            } else if (entry.name !== tc.function.name) {
              entry.name += tc.function.name;
            }
          }
          if (typeof tc.function?.arguments === 'string') {
            entry.arguments += tc.function.arguments;
          }
        }
      }

      return outputs;
    };

    const tryFlushDataLines = (
      force: boolean,
    ): { done: boolean; responses: GenerateContentResponse[] } => {
      if (pendingDataLines.length === 0) {
        return { done: false, responses: [] };
      }
      const joined = pendingDataLines.join('\n').trim();
      if (!joined) {
        pendingDataLines.length = 0;
        return { done: false, responses: [] };
      }
      if (joined === '[DONE]') {
        pendingDataLines.length = 0;
        return { done: true, responses: [] };
      }
      let parsed: OpenAIStreamChunk;
      try {
        parsed = JSON.parse(joined) as OpenAIStreamChunk;
      } catch (err) {
        if (force) {
          pendingDataLines.length = 0;
          throw err;
        }
        return { done: false, responses: [] };
      }
      pendingDataLines.length = 0;
      return { done: false, responses: handleParsedChunk(parsed) };
    };

    const processLine = (
      rawLine: string,
    ): { done: boolean; responses: GenerateContentResponse[] } => {
      const line = rawLine.replace(/\r$/, '');
      if (line === '') {
        return tryFlushDataLines(true);
      }
      if (line.startsWith(':')) {
        return { done: false, responses: [] };
      }
      if (line.startsWith('data:')) {
        const payload = line.slice(5).trimStart();
        if (payload === '[DONE]') {
          const flushed = tryFlushDataLines(true);
          pendingDataLines.length = 0;
          return { done: true, responses: flushed.responses };
        }
        pendingDataLines.push(payload);
        return tryFlushDataLines(false);
      }
      return { done: false, responses: [] };
    };

    try {
      let streamDone = false;
      while (!streamDone) {
        if (abortSignal?.aborted) {
          throw createAbortError();
        }
        const { value, done } = await reader.read();
        if (abortSignal?.aborted) {
          throw createAbortError();
        }
        if (done) {
          break;
        }
        lineBuffer += decoder.decode(value, { stream: true });
        const lines = lineBuffer.split('\n');
        lineBuffer = lines.pop() ?? '';
        for (const line of lines) {
          const result = processLine(line);
          for (const out of result.responses) {
            yield out;
          }
          if (result.done) {
            streamDone = true;
            break;
          }
        }
      }

      lineBuffer += decoder.decode();
      if (!streamDone && lineBuffer.length > 0) {
        const result = processLine(lineBuffer);
        for (const out of result.responses) {
          yield out;
        }
        streamDone = result.done;
      }

      if (!streamDone) {
        const flushed = tryFlushDataLines(true);
        for (const out of flushed.responses) {
          yield out;
        }
      }

      // Flush any trailing non-tool-call text or unclosed <tool_call> buffer
      if (inXmlToolCall && xmlBuffer.length > 0) {
        yield flushVisibleText(xmlBuffer);
        xmlBuffer = '';
        inXmlToolCall = false;
      }
      if (textBuffer.length > 0) {
        yield flushVisibleText(textBuffer);
        textBuffer = '';
      }

      // Assemble structured tool calls or fallback XML tool calls
      let syntheticSeq = 0;
      const finalParts: Part[] = [];
      let malformedToolCall = false;

      if (toolCallsByIndex.size > 0) {
        // Re-emit any captured XML blocks if structured tool_calls were already present
        for (const block of capturedXmlBlocks) {
          yield flushVisibleText(block);
        }

        const sortedEntries = [...toolCallsByIndex.entries()].sort(
          (a, b) => a[0] - b[0],
        );
        for (const [, tc] of sortedEntries) {
          const trimmedArgs = tc.arguments.trim();
          let parsedArgs: Record<string, unknown> = {};
          if (trimmedArgs.length > 0) {
            try {
              const parsed: unknown = JSON.parse(trimmedArgs);
              if (!isPlainObject(parsed)) {
                malformedToolCall = true;
                break;
              }
              parsedArgs = parsed;
            } catch {
              malformedToolCall = true;
              break;
            }
          }
          finalParts.push({
            functionCall: {
              id: tc.id || `call_${++syntheticSeq}`,
              name: tc.name.trim() || 'generic_tool',
              args: parsedArgs,
            },
          });
        }
      } else if (capturedXmlBlocks.length > 0) {
        for (const block of capturedXmlBlocks) {
          const fnCall = parseQwenXmlToolCallBlock(
            block,
            toolSchemasByName,
            () => `call_${++syntheticSeq}`,
          );
          if (fnCall) {
            finalParts.push({ functionCall: fnCall });
          } else {
            yield flushVisibleText(block);
          }
        }
      }

      if (malformedToolCall) {
        yield createGenerateContentResponse({
          parts: [],
          finishReason: FinishReason.MALFORMED_FUNCTION_CALL,
          usageMetadata,
          responseId,
          modelVersion,
        });
        return;
      }

      const finalFinishReason =
        mapFinishReason(rawFinishReason) ?? FinishReason.STOP;

      yield createGenerateContentResponse({
        parts: finalParts,
        finishReason: finalFinishReason,
        usageMetadata,
        responseId,
        modelVersion,
      });
    } catch (error) {
      if (abortSignal?.aborted) {
        throw createAbortError();
      }
      throw error;
    } finally {
      await reader.cancel().catch(() => {});
    }
  }

  async countTokens(request: CountTokensParameters): Promise<CountTokensResponse> {
    const resolvedModel = this.resolveModelName(request.model);
    const normalizedContents = normalizeContents(request.contents);
    const systemInstruction = request.config?.systemInstruction;
    const { serialized, parts } = serializeContentsForTokenize(
      normalizedContents,
      systemInstruction,
    );

    if (serialized.length === 0) {
      return { totalTokens: 0 };
    }

    const cacheKey = `${resolvedModel}\0${serialized}`;
    const cached = this.tokenizeCache.get(cacheKey);
    if (cached !== undefined) {
      // Refresh insertion order for LRU eviction
      this.tokenizeCache.delete(cacheKey);
      this.tokenizeCache.set(cacheKey, cached);
      return { totalTokens: cached };
    }

    const controller = new AbortController();
    const timer = setTimeout(() => {
      controller.abort();
    }, TOKENIZE_TIMEOUT_MS);

    const externalSignal = request.config?.abortSignal;
    const onExternalAbort = () => controller.abort();
    if (externalSignal) {
      if (externalSignal.aborted) {
        clearTimeout(timer);
        return { totalTokens: estimateTokenCountSync(parts) };
      }
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }

    try {
      const response = await fetch(`${this.rootUrl}/tokenize`, {
        method: 'POST',
        headers: this.buildHeaders(),
        body: JSON.stringify({ content: serialized }),
        signal: controller.signal,
      });

      if (!response.ok) {
        return { totalTokens: estimateTokenCountSync(parts) };
      }

      const payload: unknown = await response.json();
      if (isPlainObject(payload) && Array.isArray(payload['tokens'])) {
        const count = payload['tokens'].length;
        if (this.tokenizeCache.size >= TOKENIZE_CACHE_MAX_SIZE) {
          const oldestKey = this.tokenizeCache.keys().next().value;
          if (oldestKey !== undefined) {
            this.tokenizeCache.delete(oldestKey);
          }
        }
        this.tokenizeCache.set(cacheKey, count);
        return { totalTokens: count };
      }
    } catch {
      // Fall back to local estimation
    } finally {
      clearTimeout(timer);
      externalSignal?.removeEventListener('abort', onExternalAbort);
    }

    return { totalTokens: estimateTokenCountSync(parts) };
  }

  async embedContent(
    request: EmbedContentParameters,
  ): Promise<EmbedContentResponse> {
    const texts = extractTextsForEmbeddings(request.contents);
    const model = request.model || this.defaultModel || FALLBACK_MODEL;

    const response = await fetch(`${this.rootUrl}/v1/embeddings`, {
      method: 'POST',
      headers: this.buildHeaders(),
      body: JSON.stringify({
        model,
        input: texts,
      }),
    });

    if (!response.ok) {
      const errorText = await response.text().catch(() => '');
      throw createHttpStatusError(
        `Embeddings endpoint (${this.rootUrl}/v1/embeddings) is unsupported or failed with HTTP ${response.status}${errorText ? `: ${errorText}` : ''}`,
        response.status,
      );
    }

    const payload: unknown = await response.json();
    if (!isPlainObject(payload) || !Array.isArray(payload['data'])) {
      throw new Error(
        `Invalid embeddings response from ${this.rootUrl}/v1/embeddings: missing data array`,
      );
    }

    const items = [...payload['data']].sort((a, b) => {
      const idxA =
        isPlainObject(a) && typeof a['index'] === 'number' ? a['index'] : 0;
      const idxB =
        isPlainObject(b) && typeof b['index'] === 'number' ? b['index'] : 0;
      return idxA - idxB;
    });

    const embeddings = items.map((item) => {
      if (!isPlainObject(item) || !Array.isArray(item['embedding'])) {
        throw new Error(
          `Invalid embeddings entry from ${this.rootUrl}/v1/embeddings: missing embedding array`,
        );
      }
      return {
        values: item['embedding'].filter(
          (v): v is number => typeof v === 'number',
        ),
      };
    });

    return { embeddings };
  }
}
