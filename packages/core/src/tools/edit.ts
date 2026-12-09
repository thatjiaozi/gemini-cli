/**
 * @license
 * Copyright 2025 Google LLC
 * SPDX-License-Identifier: Apache-2.0
 */

import * as fsPromises from 'node:fs/promises';
import * as path from 'node:path';
import * as os from 'node:os';
import * as crypto from 'node:crypto';
import * as Diff from 'diff';
import {
  BaseDeclarativeTool,
  BaseToolInvocation,
  Kind,
  type ToolCallConfirmationDetails,
  type ToolConfirmationOutcome,
  type ToolEditConfirmationDetails,
  type ToolInvocation,
  type ToolLocation,
  type ToolResult,
  type ToolResultDisplay,
  type PolicyUpdateOptions,
  type ExecuteOptions,
  type FileDiff,
} from './tools.js';
import { buildFilePathArgsPattern } from '../policy/utils.js';
import type { MessageBus } from '../confirmation-bus/message-bus.js';
import { ToolErrorType } from './tool-error.js';
import {
  makeRelative,
  shortenPath,
  resolveDefensiveToolPath,
  resolveToRealPath,
} from '../utils/paths.js';
import { isNodeError } from '../utils/errors.js';
import { withPathLock } from '../utils/pathMutex.js';
import {
  correctPath,
  resolveActiveWorkspaceDir,
} from '../utils/pathCorrector.js';
import type { Config } from '../config/config.js';
import { CoreToolCallStatus } from '../scheduler/types.js';

import { DEFAULT_DIFF_OPTIONS, getDiffStat } from './diffOptions.js';
import { getDiffContextSnippet } from './diff-utils.js';
import {
  type ModifiableDeclarativeTool,
  type ModifyContext,
} from './modifiable-tool.js';
import { IdeClient } from '../ide/ide-client.js';
import { FixLLMEditWithInstruction } from '../utils/llm-edit-fixer.js';
import { safeLiteralReplace, detectLineEnding } from '../utils/textUtils.js';
import { EditStrategyEvent, EditCorrectionEvent } from '../telemetry/types.js';
import {
  logEditStrategy,
  logEditCorrectionEvent,
} from '../telemetry/loggers.js';

import { EDIT_TOOL_NAME, EDIT_DISPLAY_NAME } from './tool-names.js';
import { debugLogger } from '../utils/debugLogger.js';
import levenshtein from 'fast-levenshtein';
import { EDIT_DEFINITION } from './definitions/coreTools.js';
import { resolveToolDeclaration } from './definitions/resolver.js';
import { detectOmissionPlaceholders } from './omissionPlaceholderDetector.js';
import { discoverJitContext, appendJitContext } from './jit-context.js';
import { resolveAndValidatePlanPath } from '../utils/planUtils.js';
import { isBuildFile } from '../utils/buildFileUtils.js';
import { recordModifiedBuildFile } from '../utils/untrustedContextTracker.js';

const ENABLE_FUZZY_MATCH_RECOVERY = true;
const FUZZY_MATCH_THRESHOLD = 0.1; // Allow up to 10% weighted difference
const WHITESPACE_PENALTY_FACTOR = 0.1; // Whitespace differences cost 10% of a character difference
interface ReplacementContext {
  params: EditToolParams;
  currentContent: string;
  abortSignal: AbortSignal;
}

interface ReplacementResult {
  newContent: string;
  occurrences: number;
  finalOldString: string;
  finalNewString: string;
  strategy?: 'exact' | 'flexible' | 'regex' | 'fuzzy';
  matchRanges?: Array<{ start: number; end: number }>;
}

export function applyReplacement(
  currentContent: string | null,
  oldString: string,
  newString: string,
  isNewFile: boolean,
): string {
  if (isNewFile) {
    return newString;
  }
  if (currentContent === null) {
    // Should not happen if not a new file, but defensively return empty or newString if oldString is also empty
    return oldString === '' ? newString : '';
  }
  // If oldString is empty and it's not a new file, do not modify the content.
  if (oldString === '' && !isNewFile) {
    return currentContent;
  }

  // Use intelligent replacement that handles $ sequences safely
  return safeLiteralReplace(currentContent, oldString, newString);
}

/**
 * Creates a SHA256 hash of the given content.
 * @param content The string content to hash.
 * @returns A hex-encoded hash string.
 */
function hashContent(content: string): string {
  return crypto.createHash('sha256').update(content).digest('hex');
}

function restoreTrailingNewline(
  originalContent: string,
  modifiedContent: string,
): string {
  const hadTrailingNewline = originalContent.endsWith('\n');
  if (hadTrailingNewline && !modifiedContent.endsWith('\n')) {
    return modifiedContent + '\n';
  } else if (!hadTrailingNewline && modifiedContent.endsWith('\n')) {
    return modifiedContent.replace(/\n$/, '');
  }
  return modifiedContent;
}

/**
 * Escapes characters with special meaning in regular expressions.
 * @param str The string to escape.
 * @returns The escaped string.
 */
function escapeRegex(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); // $& means the whole matched string
}

async function calculateExactReplacement(
  context: ReplacementContext,
): Promise<ReplacementResult | null> {
  const { currentContent, params } = context;
  const { old_string = '', new_string = '' } = params;

  const normalizedCode = currentContent;
  const normalizedSearch = old_string.replace(/\r\n/g, '\n');
  const normalizedReplace = new_string.replace(/\r\n/g, '\n');

  const exactOccurrences = normalizedCode.split(normalizedSearch).length - 1;

  if (!params.allow_multiple && exactOccurrences > 1) {
    return {
      newContent: currentContent,
      occurrences: exactOccurrences,
      finalOldString: normalizedSearch,
      finalNewString: normalizedReplace,
    };
  }

  if (exactOccurrences > 0) {
    let modifiedCode = safeLiteralReplace(
      normalizedCode,
      normalizedSearch,
      normalizedReplace,
    );
    modifiedCode = restoreTrailingNewline(currentContent, modifiedCode);
    return {
      newContent: modifiedCode,
      occurrences: exactOccurrences,
      finalOldString: normalizedSearch,
      finalNewString: normalizedReplace,
    };
  }

  return null;
}

async function calculateFlexibleReplacement(
  context: ReplacementContext,
): Promise<ReplacementResult | null> {
  const { currentContent, params } = context;
  const { old_string = '', new_string = '' } = params;

  const normalizedCode = currentContent;
  const normalizedSearch = old_string.replace(/\r\n/g, '\n');
  const normalizedReplace = new_string.replace(/\r\n/g, '\n');

  const sourceLines = normalizedCode.match(/.*(?:\n|$)/g)?.slice(0, -1) ?? [];
  const searchLinesStripped = normalizedSearch
    .split('\n')
    .map((line: string) => line.trim());
  const replaceLines = normalizedReplace.split('\n');

  let flexibleOccurrences = 0;
  let i = 0;
  while (i <= sourceLines.length - searchLinesStripped.length) {
    const window = sourceLines.slice(i, i + searchLinesStripped.length);
    const windowStripped = window.map((line: string) => line.trim());
    const isMatch = windowStripped.every(
      (line: string, index: number) => line === searchLinesStripped[index],
    );

    if (isMatch) {
      flexibleOccurrences++;
      const firstLineInMatch = window[0];
      const indentationMatch = firstLineInMatch.match(/^([ \t]*)/);
      const indentation = indentationMatch ? indentationMatch[1] : '';
      const newBlockWithIndent = applyIndentation(replaceLines, indentation);

      let replacementText = newBlockWithIndent.join('\n');
      if (
        new_string !== '' &&
        window[window.length - 1].endsWith('\n') &&
        !replacementText.endsWith('\n')
      ) {
        replacementText += '\n';
      }

      sourceLines.splice(i, searchLinesStripped.length, replacementText);
    }
    i++;
  }

  if (flexibleOccurrences > 0) {
    let modifiedCode = sourceLines.join('');
    modifiedCode = restoreTrailingNewline(currentContent, modifiedCode);
    return {
      newContent: modifiedCode,
      occurrences: flexibleOccurrences,
      finalOldString: normalizedSearch,
      finalNewString: normalizedReplace,
    };
  }

  return null;
}

async function calculateRegexReplacement(
  context: ReplacementContext,
): Promise<ReplacementResult | null> {
  const { currentContent, params } = context;
  const { old_string = '', new_string = '' } = params;

  // Normalize line endings for consistent processing.
  const normalizedSearch = old_string.replace(/\r\n/g, '\n');
  const normalizedReplace = new_string.replace(/\r\n/g, '\n');

  // This logic is ported from your Python implementation.
  // It builds a flexible, multi-line regex from a search string.
  const delimiters = ['(', ')', ':', '[', ']', '{', '}', '>', '<', '='];

  let processedString = normalizedSearch;
  for (const delim of delimiters) {
    processedString = processedString.split(delim).join(` ${delim} `);
  }

  // Split by any whitespace and remove empty strings.
  const tokens = processedString.split(/\s+/).filter(Boolean);

  if (tokens.length === 0) {
    return null;
  }

  const escapedTokens = tokens.map(escapeRegex);
  // Join tokens with `\s*` to allow for flexible whitespace between them.
  const pattern = escapedTokens.join('\\s*');

  // The final pattern captures leading whitespace (indentation) and then matches the token pattern.
  // 'm' flag enables multi-line mode, so '^' matches the start of any line.
  const finalPattern = `^([ \t]*)${pattern}`;

  // Always use a global regex to count all potential occurrences for accurate validation.
  const globalRegex = new RegExp(finalPattern, 'gm');
  const matches = currentContent.match(globalRegex);

  if (!matches) {
    return null;
  }

  const occurrences = matches.length;
  const newLines = normalizedReplace.split('\n');

  // Use the appropriate regex for replacement based on allow_multiple.
  const replaceRegex = new RegExp(
    finalPattern,
    params.allow_multiple ? 'gm' : 'm',
  );

  const modifiedCode = currentContent.replace(
    replaceRegex,
    (_match, indentation) =>
      applyIndentation(newLines, indentation || '').join('\n'),
  );

  return {
    newContent: restoreTrailingNewline(currentContent, modifiedCode),
    occurrences,
    finalOldString: normalizedSearch,
    finalNewString: normalizedReplace,
  };
}

export async function calculateReplacement(
  config: Config,
  context: ReplacementContext,
): Promise<ReplacementResult> {
  const { currentContent, params } = context;
  const { old_string = '', new_string = '' } = params;
  const normalizedSearch = old_string.replace(/\r\n/g, '\n');
  const normalizedReplace = new_string.replace(/\r\n/g, '\n');

  if (normalizedSearch === '') {
    return {
      newContent: currentContent,
      occurrences: 0,
      finalOldString: normalizedSearch,
      finalNewString: normalizedReplace,
    };
  }

  const exactResult = await calculateExactReplacement(context);
  if (exactResult) {
    const event = new EditStrategyEvent('exact');
    logEditStrategy(config, event);
    return exactResult;
  }

  const flexibleResult = await calculateFlexibleReplacement(context);
  if (flexibleResult) {
    const event = new EditStrategyEvent('flexible');
    logEditStrategy(config, event);
    return flexibleResult;
  }

  const regexResult = await calculateRegexReplacement(context);
  if (regexResult) {
    const event = new EditStrategyEvent('regex');
    logEditStrategy(config, event);
    return regexResult;
  }

  let fuzzyResult;
  if (
    ENABLE_FUZZY_MATCH_RECOVERY &&
    (fuzzyResult = await calculateFuzzyReplacement(config, context))
  ) {
    return fuzzyResult;
  }

  return {
    newContent: currentContent,
    occurrences: 0,
    finalOldString: normalizedSearch,
    finalNewString: normalizedReplace,
  };
}

export function getErrorReplaceResult(
  params: EditToolParams,
  occurrences: number,
  finalOldString: string,
  finalNewString: string,
) {
  let error: { display: string; raw: string; type: ToolErrorType } | undefined =
    undefined;
  if (occurrences === 0) {
    error = {
      display: `Could not find an exact match for old_string in '${params.file_path}'.`,
      raw: `Could not find an exact match for 'old_string' in '${params.file_path}'. If previous edits modified the file or you are modifying lines outside your recent read window, please use ReadFile to inspect the target lines before retrying with an exact 'old_string'.`,
      type: ToolErrorType.EDIT_NO_OCCURRENCE_FOUND,
    };
  } else if (!params.allow_multiple && occurrences !== 1) {
    error = {
      display: `Failed to edit, expected 1 occurrence but found ${occurrences}.`,
      raw: `Failed to edit, Expected 1 occurrence but found ${occurrences} for old_string in file: ${params.file_path}. If you intended to replace multiple occurrences, set 'allow_multiple' to true.`,
      type: ToolErrorType.EDIT_EXPECTED_OCCURRENCE_MISMATCH,
    };
  } else if (finalOldString === finalNewString) {
    error = {
      display: `No changes to apply. The old_string and new_string are identical.`,
      raw: `No changes to apply. The old_string and new_string are identical in file: ${params.file_path}`,
      type: ToolErrorType.EDIT_NO_CHANGE,
    };
  }
  return error;
}

/**
 * A single search-and-replace hunk within a multi-hunk edit.
 */
export interface EditHunk {
  old_string: string;
  new_string: string;
  allow_multiple?: boolean;
}

/**
 * Parameters for the Edit tool
 */
export interface EditToolParams {
  /**
   * The path to the file to modify
   */
  file_path: string;

  /**
   * The text to replace (required when `edits` is not provided)
   */
  old_string?: string;

  /**
   * The text to replace it with (required when `edits` is not provided)
   */
  new_string?: string;

  /**
   * Optional list of sequential search-and-replace hunks applied atomically to the same file
   */
  edits?: EditHunk[];

  /**
   * If true, the tool will replace all occurrences of `old_string` with `new_string`.
   * If false (default), the tool will only succeed if exactly one occurrence is found.
   */
  allow_multiple?: boolean;

  /**
   * The instruction for what needs to be done.
   */
  instruction?: string;

  /**
   * Whether the edit was modified manually by the user.
   */
  modified_by_user?: boolean;

  /**
   * Initially proposed content.
   */
  ai_proposed_content?: string;
}

export function isEditToolParams(args: unknown): args is EditToolParams {
  if (typeof args !== 'object' || args === null) {
    return false;
  }
  if (!('file_path' in args) || typeof args.file_path !== 'string') {
    return false;
  }
  const hasSingle =
    'old_string' in args &&
    typeof args.old_string === 'string' &&
    'new_string' in args &&
    typeof args.new_string === 'string';
  const hasEdits =
    'edits' in args &&
    Array.isArray(args.edits) &&
    args.edits.length > 0 &&
    args.edits.every(
      (hunk) =>
        typeof hunk === 'object' &&
        hunk !== null &&
        'old_string' in hunk &&
        typeof hunk.old_string === 'string' &&
        'new_string' in hunk &&
        typeof hunk.new_string === 'string',
    );
  return hasSingle || hasEdits;
}

function fileDiffToSummary(diff: FileDiff, editData: CalculatedEdit) {
  return diff.diffStat
    ? `${diff.diffStat.model_added_lines} added, ${diff.diffStat.model_removed_lines} removed`
    : `${editData.occurrences} replacements`;
}

interface CalculatedEdit {
  currentContent: string | null;
  newContent: string;
  occurrences: number;
  error?: { display: string; raw: string; type: ToolErrorType };
  isNewFile: boolean;
  originalLineEnding: '\r\n' | '\n';
  strategy?: 'exact' | 'flexible' | 'regex' | 'fuzzy';
  matchRanges?: Array<{ start: number; end: number }>;
}

class EditToolInvocation
  extends BaseToolInvocation<EditToolParams, ToolResult>
  implements ToolInvocation<EditToolParams, ToolResult>
{
  private readonly resolvedPath: string;

  constructor(
    private readonly config: Config,
    params: EditToolParams,
    messageBus: MessageBus,
    toolName?: string,
    displayName?: string,
  ) {
    super(
      params,
      messageBus,
      toolName,
      displayName,
      undefined,
      undefined,
      true,
      () => this.config.getApprovalMode(),
    );
    if (this.config.isPlanMode()) {
      try {
        const cleanFilePath = this.params.file_path.replace(/\0/g, '');
        const planPath = resolveAndValidatePlanPath(
          cleanFilePath,
          this.config.storage.getPlansDir(),
          this.config.getProjectRoot(),
        );
        this.resolvedPath = resolveToRealPath(planPath);
      } catch (e) {
        debugLogger.error(
          'Failed to resolve plan path during EditTool invocation setup',
          e,
        );
        // Validation fails, set resolvedPath to something that will fail validation downstream or just the raw path.
        // It's safer to store it so validation in execute() or getConfirmationDetails() catches it.
        this.resolvedPath = this.params.file_path.replace(/\0/g, '');
      }
    } else if (!path.isAbsolute(this.params.file_path)) {
      const targetDir = resolveActiveWorkspaceDir(
        this.config,
        this.params.file_path,
      );
      const result =
        this.params.old_string === ''
          ? ({ success: false, error: '' } as const)
          : correctPath(this.params.file_path, this.config);
      if (result.success) {
        try {
          this.resolvedPath = resolveToRealPath(result.correctedPath);
        } catch {
          this.resolvedPath = result.correctedPath;
        }
      } else {
        const sanitizedPath = resolveDefensiveToolPath(
          this.params.file_path,
          targetDir,
        );
        try {
          this.resolvedPath = resolveToRealPath(
            path.resolve(targetDir, sanitizedPath),
          );
        } catch {
          this.resolvedPath = path.resolve(targetDir, sanitizedPath);
        }
      }
    } else {
      const cleanPath = this.params.file_path.replace(/\0/g, '');
      try {
        this.resolvedPath = resolveToRealPath(cleanPath);
      } catch {
        this.resolvedPath = cleanPath;
      }
    }
  }

  override toolLocations(): ToolLocation[] {
    return [{ path: this.resolvedPath }];
  }

  override getPolicyUpdateOptions(
    _outcome: ToolConfirmationOutcome,
  ): PolicyUpdateOptions | undefined {
    return {
      argsPattern: buildFilePathArgsPattern(this.params.file_path),
    };
  }

  private async attemptSelfCorrection(
    params: EditToolParams,
    currentContent: string,
    initialError: { display: string; raw: string; type: ToolErrorType },
    abortSignal: AbortSignal,
    originalLineEnding: '\r\n' | '\n',
  ): Promise<CalculatedEdit> {
    // Fail fast without invoking FixLLMEditWithInstruction when old_string is empty
    if (!params.old_string || params.old_string.trim() === '') {
      return {
        currentContent,
        newContent: currentContent,
        occurrences: 0,
        isNewFile: false,
        error: {
          display: "Edit failed: 'old_string' cannot be empty.",
          raw: "The 'old_string' parameter is required. The Edit tool performs localized search-and-replace. If you are modifying a section of the file you have not viewed recently, call ReadFile on the target line range to inspect the current code, then provide the exact matching lines in 'old_string'.",
          type: ToolErrorType.INVALID_TOOL_PARAMS,
        },
        originalLineEnding,
      };
    }

    // In order to keep from clobbering edits made outside our system,
    // check if the file has been modified since we first read it.
    let errorForLlmEditFixer = initialError.raw;
    let contentForLlmEditFixer = currentContent;

    const initialContentHash = hashContent(currentContent);
    const onDiskContent = await this.config
      .getFileSystemService()
      .readTextFile(this.resolvedPath);
    const onDiskContentHash = hashContent(onDiskContent.replace(/\r\n/g, '\n'));

    if (initialContentHash !== onDiskContentHash) {
      // The file has changed on disk since we first read it.
      // Use the latest content for the correction attempt.
      contentForLlmEditFixer = onDiskContent.replace(/\r\n/g, '\n');
      errorForLlmEditFixer = `The initial edit attempt failed with the following error: "${initialError.raw}". However, the file has been modified by either the user or an external process since that edit attempt. The file content provided to you is the latest version. Please base your correction on this new content.`;
    }

    const fixedEdit = await FixLLMEditWithInstruction(
      params.instruction ?? 'Apply the requested edit.',
      params.old_string,
      params.new_string ?? '',
      errorForLlmEditFixer,
      contentForLlmEditFixer,
      this.config.getBaseLlmClient(),
      abortSignal,
    );

    // If the self-correction attempt timed out, return the original error.
    if (fixedEdit === null) {
      return {
        currentContent: contentForLlmEditFixer,
        newContent: currentContent,
        occurrences: 0,
        isNewFile: false,
        error: initialError,
        originalLineEnding,
      };
    }

    if (fixedEdit.noChangesRequired) {
      return {
        currentContent,
        newContent: currentContent,
        occurrences: 0,
        isNewFile: false,
        error: {
          display: `No changes required. The file already meets the specified conditions.`,
          raw: `A secondary check by an LLM determined that no changes were necessary to fulfill the instruction. Explanation: ${fixedEdit.explanation}. Original error with the parameters given: ${initialError.raw}`,
          type: ToolErrorType.EDIT_NO_CHANGE_LLM_JUDGEMENT,
        },
        originalLineEnding,
      };
    }

    const secondAttemptResult = await calculateReplacement(this.config, {
      params: {
        ...params,
        old_string: fixedEdit.search,
        new_string: fixedEdit.replace,
      },
      currentContent: contentForLlmEditFixer,
      abortSignal,
    });

    const secondError = getErrorReplaceResult(
      params,
      secondAttemptResult.occurrences,
      secondAttemptResult.finalOldString,
      secondAttemptResult.finalNewString,
    );

    if (secondError) {
      // The fix failed, log failure and return the original error
      const event = new EditCorrectionEvent('failure');
      logEditCorrectionEvent(this.config, event);

      return {
        currentContent: contentForLlmEditFixer,
        newContent: currentContent,
        occurrences: 0,
        isNewFile: false,
        error: initialError,
        originalLineEnding,
      };
    }

    const event = new EditCorrectionEvent(CoreToolCallStatus.Success);
    logEditCorrectionEvent(this.config, event);

    return {
      currentContent: contentForLlmEditFixer,
      newContent: secondAttemptResult.newContent,
      occurrences: secondAttemptResult.occurrences,
      isNewFile: false,
      error: undefined,
      originalLineEnding,
      strategy: secondAttemptResult.strategy,
      matchRanges: secondAttemptResult.matchRanges,
    };
  }

  /**
   * Calculates the potential outcome of an edit operation.
   * @param params Parameters for the edit operation
   * @returns An object describing the potential edit outcome
   * @throws File system errors if reading the file fails unexpectedly (e.g., permissions)
   */
  private async calculateEdit(
    params: EditToolParams,
    abortSignal: AbortSignal,
  ): Promise<CalculatedEdit> {
    let currentContent: string | null = null;
    let fileExists = false;
    let originalLineEnding: '\r\n' | '\n' = '\n'; // Default for new files

    try {
      currentContent = await this.config
        .getFileSystemService()
        .readTextFile(this.resolvedPath);
      originalLineEnding = detectLineEnding(currentContent);
      currentContent = currentContent.replace(/\r\n/g, '\n');
      fileExists = true;
    } catch (err: unknown) {
      if (!isNodeError(err) || err.code !== 'ENOENT') {
        throw err;
      }
      fileExists = false;
    }

    const hasMultiEdits = Array.isArray(params.edits) && params.edits.length > 0;
    const oldString = params.old_string ?? '';
    const newString = params.new_string ?? '';
    const isNewFile = !hasMultiEdits && oldString === '' && !fileExists;

    if (isNewFile) {
      return {
        currentContent,
        newContent: newString,
        occurrences: 1,
        isNewFile: true,
        error: undefined,
        originalLineEnding,
      };
    }

    // after this point, it's not a new file/edit
    if (!fileExists) {
      return {
        currentContent,
        newContent: '',
        occurrences: 0,
        isNewFile: false,
        error: {
          display: `File not found. Cannot apply edit. Use an empty old_string to create a new file.`,
          raw: `File not found: ${this.resolvedPath}`,
          type: ToolErrorType.FILE_NOT_FOUND,
        },
        originalLineEnding,
      };
    }

    if (currentContent === null) {
      return {
        currentContent,
        newContent: '',
        occurrences: 0,
        isNewFile: false,
        error: {
          display: `Failed to read content of file.`,
          raw: `Failed to read content of existing file: ${this.resolvedPath}`,
          type: ToolErrorType.READ_CONTENT_FAILURE,
        },
        originalLineEnding,
      };
    }

    if (hasMultiEdits && params.edits) {
      let workingContent = currentContent;
      let totalOccurrences = 0;
      let lastStrategy: ReplacementResult['strategy'];
      const allMatchRanges: Array<{ start: number; end: number }> = [];

      for (let i = 0; i < params.edits.length; i++) {
        const hunk = params.edits[i];
        if (hunk.old_string === '') {
          return {
            currentContent,
            newContent: currentContent,
            occurrences: 0,
            isNewFile: false,
            error: {
              display: `Hunk ${i + 1}/${params.edits.length} failed: 'old_string' cannot be empty.`,
              raw: `Hunk ${i + 1}/${params.edits.length} failed: 'old_string' cannot be empty for multi-hunk edits.`,
              type: ToolErrorType.INVALID_TOOL_PARAMS,
            },
            originalLineEnding,
          };
        }

        const hunkParams: EditToolParams = {
          ...params,
          old_string: hunk.old_string,
          new_string: hunk.new_string,
          allow_multiple: hunk.allow_multiple,
        };

        const hunkResult = await calculateReplacement(this.config, {
          params: hunkParams,
          currentContent: workingContent,
          abortSignal,
        });

        const hunkError = getErrorReplaceResult(
          hunkParams,
          hunkResult.occurrences,
          hunkResult.finalOldString,
          hunkResult.finalNewString,
        );

        if (hunkError) {
          const hint =
            hunkError.type === ToolErrorType.EDIT_NO_OCCURRENCE_FOUND
              ? findClosestRegionSnippet(workingContent, hunk.old_string)
              : null;
          const prefix = `Hunk ${i + 1}/${params.edits.length} failed: `;
          return {
            currentContent,
            newContent: currentContent,
            occurrences: 0,
            isNewFile: false,
            error: {
              display: `${prefix}${hunkError.display}`,
              raw: `${prefix}${hunkError.raw}${hint ?? ''}`,
              type: hunkError.type,
            },
            originalLineEnding,
          };
        }

        workingContent = hunkResult.newContent;
        totalOccurrences += hunkResult.occurrences;
        if (hunkResult.strategy) {
          lastStrategy = hunkResult.strategy;
        }
        if (hunkResult.matchRanges) {
          allMatchRanges.push(...hunkResult.matchRanges);
        }
      }

      return {
        currentContent,
        newContent: workingContent,
        occurrences: totalOccurrences,
        isNewFile: false,
        error: undefined,
        originalLineEnding,
        strategy: lastStrategy,
        matchRanges: allMatchRanges.length > 0 ? allMatchRanges : undefined,
      };
    }

    if (oldString === '') {
      return {
        currentContent,
        newContent: currentContent,
        occurrences: 0,
        isNewFile: false,
        error: {
          display: `Failed to edit. Attempted to create a file that already exists.`,
          raw: `File already exists, cannot create: ${this.resolvedPath}`,
          type: ToolErrorType.ATTEMPT_TO_CREATE_EXISTING_FILE,
        },
        originalLineEnding,
      };
    }

    const replacementResult = await calculateReplacement(this.config, {
      params,
      currentContent,
      abortSignal,
    });

    const initialError = getErrorReplaceResult(
      params,
      replacementResult.occurrences,
      replacementResult.finalOldString,
      replacementResult.finalNewString,
    );

    if (!initialError) {
      return {
        currentContent,
        newContent: replacementResult.newContent,
        occurrences: replacementResult.occurrences,
        isNewFile: false,
        error: undefined,
        originalLineEnding,
        strategy: replacementResult.strategy,
        matchRanges: replacementResult.matchRanges,
      };
    }

    const fileExt = path.extname(this.resolvedPath).toLowerCase();
    const isJsonOrIpynb = ['.json', '.ipynb', '.jsonc', '.json5'].includes(
      fileExt,
    );
    const skipLlmCorrection =
      this.config.getDisableLLMCorrection() ||
      this.config.isLocalModelMode?.() === true ||
      isJsonOrIpynb;

    if (skipLlmCorrection) {
      if (initialError.type === ToolErrorType.EDIT_NO_OCCURRENCE_FOUND) {
        const hint = findClosestRegionSnippet(currentContent, oldString);
        if (hint) {
          initialError.raw += hint;
        }
      }
      return {
        currentContent,
        newContent: currentContent,
        occurrences: replacementResult.occurrences,
        isNewFile: false,
        error: initialError,
        originalLineEnding,
      };
    }

    // If there was an error, try to self-correct.
    return this.attemptSelfCorrection(
      params,
      currentContent,
      initialError,
      abortSignal,
      originalLineEnding,
    );
  }

  /**
   * Handles the confirmation prompt for the Edit tool in the CLI.
   * It needs to calculate the diff to show the user.
   */
  protected override async getConfirmationDetails(
    abortSignal: AbortSignal,
  ): Promise<ToolCallConfirmationDetails | false> {
    let editData: CalculatedEdit;
    try {
      editData = await this.calculateEdit(this.params, abortSignal);
    } catch (error) {
      if (abortSignal.aborted) {
        throw error;
      }
      const errorMsg = error instanceof Error ? error.message : String(error);
      debugLogger.log(`Error preparing edit: ${errorMsg}`);
      return false;
    }

    if (editData.error) {
      debugLogger.log(`Error: ${editData.error.display}`);
      return false;
    }

    const fileName = path.basename(this.resolvedPath);
    const fileDiff = Diff.createPatch(
      fileName,
      editData.currentContent ?? '',
      editData.newContent,
      'Current',
      'Proposed',
      DEFAULT_DIFF_OPTIONS,
    );
    const ideClient = await IdeClient.getInstance();
    const ideConfirmation =
      this.config.getIdeMode() && ideClient.isDiffingEnabled()
        ? ideClient.openDiff(this.resolvedPath, editData.newContent)
        : undefined;

    const targetDir = resolveActiveWorkspaceDir(
      this.config,
      this.params.file_path,
    );
    const confirmationDetails: ToolEditConfirmationDetails = {
      type: 'edit',
      title: `Confirm Edit: ${shortenPath(makeRelative(this.resolvedPath, targetDir))}`,
      fileName,
      filePath: this.resolvedPath,
      fileDiff,
      originalContent: editData.currentContent,
      newContent: editData.newContent,
      isBuildFile: isBuildFile(this.resolvedPath),
      onConfirm: async (_outcome: ToolConfirmationOutcome) => {
        // Mode transitions (e.g. AUTO_EDIT) and policy updates are now
        // handled centrally by the scheduler.

        if (ideConfirmation) {
          const result = await ideConfirmation;
          if (result.status === 'accepted' && result.content) {
            // TODO(chrstn): See https://github.com/google-gemini/gemini-cli/pull/5618#discussion_r2255413084
            // for info on a possible race condition where the file is modified on disk while being edited.
            this.params.old_string = editData.currentContent ?? '';
            this.params.new_string = result.content;
            this.params.edits = undefined;
          }
        }
      },
      ideConfirmation,
    };
    return confirmationDetails;
  }

  getDescription(): string {
    const relativePath = makeRelative(
      this.resolvedPath,
      resolveActiveWorkspaceDir(this.config, this.params.file_path),
    );
    if (this.params.edits && this.params.edits.length > 0) {
      return `${shortenPath(relativePath)} (${this.params.edits.length} ${this.params.edits.length === 1 ? 'edit' : 'edits'})`;
    }
    const oldString = this.params.old_string ?? '';
    const newString = this.params.new_string ?? '';
    if (oldString === '') {
      return `Create ${shortenPath(relativePath)}`;
    }

    const oldStringSnippet =
      oldString.split('\n')[0].substring(0, 30) +
      (oldString.length > 30 ? '...' : '');
    const newStringSnippet =
      newString.split('\n')[0].substring(0, 30) +
      (newString.length > 30 ? '...' : '');

    if (oldString === newString) {
      return `No file changes to ${shortenPath(relativePath)}`;
    }
    return `${shortenPath(relativePath)}: ${oldStringSnippet} => ${newStringSnippet}`;
  }

  /**
   * Executes the edit operation with the given parameters.
   * @param params Parameters for the edit operation
   * @returns Result of the edit operation
   */
  async execute({ abortSignal: signal }: ExecuteOptions): Promise<ToolResult> {
    const validationError = this.config.validatePathAccess(this.resolvedPath);
    if (validationError) {
      return {
        llmContent: validationError,
        returnDisplay: 'Error: Path not in workspace.',
        error: {
          message: validationError,
          type: ToolErrorType.PATH_NOT_IN_WORKSPACE,
        },
      };
    }

    // Serialize the whole read-modify-write against other writers of this
    // path. Two edits scheduled in parallel (common with sub-agents) would
    // otherwise both read the original content, and whichever wrote second
    // would silently discard the other's edit while still reporting success.
    let lockKey = path.resolve(this.config.getTargetDir(), this.resolvedPath);
    try {
      lockKey = resolveToRealPath(lockKey);
    } catch {
      try {
        const dir = path.dirname(lockKey);
        const base = path.basename(lockKey);
        lockKey = path.join(resolveToRealPath(dir), base);
      } catch {
        // Keep unresolved lockKey
      }
    }
    try {
      return await withPathLock(lockKey, () => this.applyEdit(signal), signal);
    } catch (err) {
      if (err instanceof Error && err.message === 'Aborted') {
        throw new Error('Edit aborted');
      }
      throw err;
    }
  }

  /**
   * Computes and applies the edit.
   *
   * Must be called while holding the path lock for `this.resolvedPath`, so
   * that the read in `calculateEdit` and the subsequent write cannot be
   * interleaved with another writer of the same file.
   */
  private async applyEdit(signal: AbortSignal): Promise<ToolResult> {
    if (signal.aborted) {
      throw new Error('Edit aborted');
    }
    let editData: CalculatedEdit;
    try {
      editData = await this.calculateEdit(this.params, signal);
    } catch (error) {
      if (signal.aborted) {
        throw error;
      }
      const errorMsg = error instanceof Error ? error.message : String(error);
      return {
        llmContent: `Error preparing edit: ${errorMsg}`,
        returnDisplay: `Error preparing edit: ${errorMsg}`,
        error: {
          message: errorMsg,
          type: ToolErrorType.EDIT_PREPARATION_FAILURE,
        },
      };
    }

    if (editData.error) {
      return {
        llmContent: editData.error.raw,
        returnDisplay: `Error: ${editData.error.display}`,
        error: {
          message: editData.error.raw,
          type: editData.error.type,
        },
      };
    }

    try {
      await this.ensureParentDirectoriesExistAsync(this.resolvedPath);
      let finalContent = editData.newContent;

      // Restore original line endings if they were CRLF, or use OS default for new files
      const useCRLF =
        (!editData.isNewFile && editData.originalLineEnding === '\r\n') ||
        (editData.isNewFile && os.EOL === '\r\n');

      if (useCRLF) {
        finalContent = finalContent.replace(/\r?\n/g, '\r\n');
      }
      await this.config
        .getFileSystemService()
        .writeTextFile(this.resolvedPath, finalContent);

      if (isBuildFile(this.resolvedPath)) {
        recordModifiedBuildFile(this.resolvedPath, this.config);
      }

      let displayResult: ToolResultDisplay;
      if (editData.isNewFile) {
        const targetDir = resolveActiveWorkspaceDir(
          this.config,
          this.params.file_path,
        );
        displayResult = `Created ${shortenPath(makeRelative(this.resolvedPath, targetDir))}`;
      } else {
        // Generate diff for display, even though core logic doesn't technically need it
        // The CLI wrapper will use this part of the ToolResult
        const fileName = path.basename(this.resolvedPath);
        const fileDiff = Diff.createPatch(
          fileName,
          editData.currentContent ?? '', // Should not be null here if not isNewFile
          editData.newContent,
          'Current',
          'Proposed',
          DEFAULT_DIFF_OPTIONS,
        );

        // Determine the full content as originally proposed by the AI to ensure accurate diff stats.
        let fullAiProposedContent = editData.newContent;
        if (
          this.params.modified_by_user &&
          this.params.ai_proposed_content !== undefined
        ) {
          try {
            const aiReplacement = await calculateReplacement(this.config, {
              params: {
                ...this.params,
                new_string: this.params.ai_proposed_content,
              },
              currentContent: editData.currentContent ?? '',
              abortSignal: signal,
            });
            fullAiProposedContent = aiReplacement.newContent;
          } catch (error) {
            const errorMsg =
              error instanceof Error ? error.message : String(error);
            debugLogger.log(`AI replacement fallback: ${errorMsg}`);
            // Fallback to newContent if speculative calculation fails
            fullAiProposedContent = editData.newContent;
          }
        }

        const diffStat = getDiffStat(
          fileName,
          editData.currentContent ?? '',
          fullAiProposedContent,
          editData.newContent,
        );
        displayResult = {
          fileDiff,
          fileName,
          filePath: this.resolvedPath,
          originalContent: editData.currentContent,
          newContent: editData.newContent,
          diffStat,
          isNewFile: editData.isNewFile,
          isBuildFile: isBuildFile(this.resolvedPath),
        };
      }

      const llmSuccessMessageParts = [
        editData.isNewFile
          ? `Created new file: ${this.resolvedPath} with provided content.`
          : `Successfully modified file: ${this.resolvedPath} (${editData.occurrences} replacements).`,
      ];

      // Return a diff of the file before and after the write so that the agent
      // can avoid the need to spend a turn doing a verification read.
      const snippet = getDiffContextSnippet(
        editData.currentContent ?? '',
        finalContent,
        5,
      );
      llmSuccessMessageParts.push(`Here is the updated code:
${snippet}`);
      const fuzzyFeedback = getFuzzyMatchFeedback(editData);
      if (fuzzyFeedback) {
        llmSuccessMessageParts.push(fuzzyFeedback);
      }
      if (this.params.modified_by_user) {
        llmSuccessMessageParts.push(
          `The confirmation step modified the \`new_string\` content to be: ${this.params.new_string ?? ''}.`,
        );
      }

      // Discover JIT subdirectory context for the edited file path
      const jitContext = await discoverJitContext(
        this.config,
        this.resolvedPath,
      );
      let llmContent = llmSuccessMessageParts.join(' ');
      if (jitContext) {
        llmContent = appendJitContext(llmContent, jitContext);
      }

      const resultSummary =
        typeof displayResult === 'string'
          ? displayResult
          : fileDiffToSummary(displayResult, editData);

      return {
        llmContent,
        display: {
          name: this._toolDisplayName,
          description: this.getDescription(),
          resultSummary,
          result: {
            type: 'diff',
            path: this.resolvedPath,
            beforeText: editData.currentContent ?? '',
            afterText: editData.newContent,
          },
        },
        returnDisplay: displayResult,
      };
    } catch (error) {
      const errorMsg = error instanceof Error ? error.message : String(error);
      return {
        llmContent: `Error executing edit: ${errorMsg}`,
        returnDisplay: `Error writing file: ${errorMsg}`,
        error: {
          message: errorMsg,
          type: ToolErrorType.FILE_WRITE_FAILURE,
        },
      };
    }
  }

  /**
   * Creates parent directories if they don't exist
   */
  private async ensureParentDirectoriesExistAsync(
    filePath: string,
  ): Promise<void> {
    const dirName = path.dirname(filePath);
    try {
      await fsPromises.access(dirName);
    } catch {
      await fsPromises.mkdir(dirName, { recursive: true });
    }
  }
}

/**
 * Implementation of the Edit tool logic
 */
export class EditTool
  extends BaseDeclarativeTool<EditToolParams, ToolResult>
  implements ModifiableDeclarativeTool<EditToolParams>
{
  static readonly Name = EDIT_TOOL_NAME;

  constructor(
    private readonly config: Config,
    messageBus: MessageBus,
  ) {
    super(
      EditTool.Name,
      EDIT_DISPLAY_NAME,
      EDIT_DEFINITION.base.description!,
      Kind.Edit,
      EDIT_DEFINITION.base.parametersJsonSchema,
      messageBus,
      true, // isOutputMarkdown
      false, // canUpdateOutput
    );
  }

  override validateToolParams(params: EditToolParams): string | null {
    if (
      params &&
      typeof params === 'object' &&
      'edits' in params &&
      params.edits !== undefined
    ) {
      if (typeof params.file_path !== 'string' || !params.file_path) {
        return "The 'file_path' parameter must be non-empty.";
      }
      if (!Array.isArray(params.edits) || params.edits.length === 0) {
        return "The 'edits' parameter must be a non-empty array.";
      }
      for (let i = 0; i < params.edits.length; i++) {
        const hunk = params.edits[i];
        if (!hunk || typeof hunk !== 'object' || Array.isArray(hunk)) {
          return `edits[${i}] must be an object with 'old_string' and 'new_string'.`;
        }
        if (typeof hunk.old_string !== 'string') {
          return `edits[${i}].old_string must be a string.`;
        }
        if (hunk.old_string === '') {
          return `edits[${i}].old_string must be non-empty for multi-hunk edits.`;
        }
        if (typeof hunk.new_string !== 'string') {
          return `edits[${i}].new_string must be a string.`;
        }
        if (
          hunk.allow_multiple !== undefined &&
          typeof hunk.allow_multiple !== 'boolean'
        ) {
          return `edits[${i}].allow_multiple must be a boolean.`;
        }
      }
      if (
        params.instruction !== undefined &&
        typeof params.instruction !== 'string'
      ) {
        return "The 'instruction' parameter must be a string.";
      }
      return this.validateToolParamValues(params);
    }
    return super.validateToolParams(params);
  }

  /**
   * Validates the parameters for the Edit tool
   * @param params Parameters to validate
   * @returns Error message string or null if valid
   */
  protected override validateToolParamValues(
    params: EditToolParams,
  ): string | null {
    if (!params.file_path) {
      return "The 'file_path' parameter must be non-empty.";
    }

    let resolvedPath: string;
    if (this.config.isPlanMode()) {
      try {
        const cleanFilePath = params.file_path.replace(/\0/g, '');
        const planPath = resolveAndValidatePlanPath(
          cleanFilePath,
          this.config.storage.getPlansDir(),
          this.config.getProjectRoot(),
        );
        resolvedPath = resolveToRealPath(planPath);
      } catch (err) {
        return err instanceof Error ? err.message : String(err);
      }
    } else if (!path.isAbsolute(params.file_path)) {
      const targetDir = resolveActiveWorkspaceDir(
        this.config,
        params.file_path,
      );
      const result =
        params.old_string === ''
          ? ({ success: false, error: '' } as const)
          : correctPath(params.file_path, this.config);
      if (result.success) {
        try {
          resolvedPath = resolveToRealPath(result.correctedPath);
        } catch (err) {
          return err instanceof Error ? err.message : String(err);
        }
      } else {
        const sanitizedPath = resolveDefensiveToolPath(
          params.file_path,
          targetDir,
        );
        try {
          resolvedPath = resolveToRealPath(
            path.resolve(targetDir, sanitizedPath),
          );
        } catch (err) {
          return err instanceof Error ? err.message : String(err);
        }
      }
    } else {
      const cleanPath = params.file_path.replace(/\0/g, '');
      try {
        resolvedPath = resolveToRealPath(cleanPath);
      } catch (err) {
        return err instanceof Error ? err.message : String(err);
      }
    }

    const hunksToCheck: Array<{ old_string: string; new_string: string }> =
      params.edits && params.edits.length > 0
        ? params.edits
        : [
            {
              old_string: params.old_string ?? '',
              new_string: params.new_string ?? '',
            },
          ];

    for (const hunk of hunksToCheck) {
      const newPlaceholders = detectOmissionPlaceholders(hunk.new_string);
      if (newPlaceholders.length > 0) {
        const oldPlaceholders = new Set(
          detectOmissionPlaceholders(hunk.old_string),
        );

        for (const placeholder of newPlaceholders) {
          if (!oldPlaceholders.has(placeholder)) {
            return "`new_string` contains an omission placeholder (for example 'rest of methods ...'). Provide exact literal replacement text.";
          }
        }
      }
    }

    return this.config.validatePathAccess(resolvedPath);
  }

  protected createInvocation(
    params: EditToolParams,
    messageBus: MessageBus,
  ): ToolInvocation<EditToolParams, ToolResult> {
    return new EditToolInvocation(
      this.config,
      params,
      messageBus,
      this.name,
      this.displayName,
    );
  }

  override getSchema(modelId?: string) {
    return resolveToolDeclaration(EDIT_DEFINITION, modelId);
  }

  getModifyContext(abortSignal: AbortSignal): ModifyContext<EditToolParams> {
    const resolvePath = (params: EditToolParams): string => {
      let pathBeforeRealResolve: string;

      try {
        if (this.config.isPlanMode()) {
          const cleanFilePath = params.file_path.replace(/\0/g, '');
          pathBeforeRealResolve = resolveAndValidatePlanPath(
            cleanFilePath,
            this.config.storage.getPlansDir(),
            this.config.getProjectRoot(),
          );
        } else if (!path.isAbsolute(params.file_path)) {
          const targetDir = resolveActiveWorkspaceDir(
            this.config,
            params.file_path,
          );
          const result =
            params.old_string === ''
              ? ({ success: false, error: '' } as const)
              : correctPath(params.file_path, this.config);
          if (result.success) {
            pathBeforeRealResolve = result.correctedPath;
          } else {
            const sanitizedPath = resolveDefensiveToolPath(
              params.file_path,
              targetDir,
            );
            pathBeforeRealResolve = path.resolve(targetDir, sanitizedPath);
          }
        } else {
          pathBeforeRealResolve = params.file_path.replace(/\0/g, '');
        }
      } catch (err) {
        throw new Error(
          'Failed to resolve path: ' +
            (err instanceof Error ? err.message : String(err)),
        );
      }

      let resolved: string;
      try {
        resolved = resolveToRealPath(pathBeforeRealResolve);
      } catch (err) {
        throw new Error(
          'Failed to resolve path: ' +
            (err instanceof Error ? err.message : String(err)),
        );
      }

      const validationError = this.config.validatePathAccess(resolved);
      if (validationError) {
        throw new Error(validationError);
      }
      return resolved;
    };

    return {
      getFilePath: (params: EditToolParams) => params.file_path,
      getCurrentContent: async (params: EditToolParams): Promise<string> => {
        try {
          const resolvedPath = resolvePath(params);
          return await this.config
            .getFileSystemService()
            .readTextFile(resolvedPath);
        } catch (err) {
          if (!isNodeError(err) || err.code !== 'ENOENT') throw err;
          return '';
        }
      },
      getProposedContent: async (params: EditToolParams): Promise<string> => {
        try {
          const resolvedPath = resolvePath(params);
          const currentContent = await this.config
            .getFileSystemService()
            .readTextFile(resolvedPath);
          if (params.edits && params.edits.length > 0) {
            let working = currentContent;
            for (const hunk of params.edits) {
              const res = await calculateReplacement(this.config, {
                params: {
                  ...params,
                  old_string: hunk.old_string,
                  new_string: hunk.new_string,
                  allow_multiple: hunk.allow_multiple,
                },
                currentContent: working,
                abortSignal,
              });
              working = res.newContent;
            }
            return working;
          }
          const oldString = params.old_string ?? '';
          const newString = params.new_string ?? '';
          return applyReplacement(
            currentContent,
            oldString,
            newString,
            oldString === '' && currentContent === '',
          );
        } catch (err) {
          if (!isNodeError(err) || err.code !== 'ENOENT') throw err;
          return '';
        }
      },
      createUpdatedParams: (
        oldContent: string,
        modifiedProposedContent: string,
        originalParams: EditToolParams,
      ): EditToolParams => {
        const content = originalParams.new_string ?? '';
        return {
          ...originalParams,
          ai_proposed_content: content,
          old_string: oldContent,
          new_string: modifiedProposedContent,
          edits: undefined,
          modified_by_user: true,
        };
      },
    };
  }
}

function stripWhitespace(str: string): string {
  return str.replace(/\s/g, '');
}

/**
 * Applies the target indentation to the lines, while preserving relative indentation.
 * It identifies the common indentation of the provided lines and replaces it with the target indentation.
 */
function applyIndentation(
  lines: string[],
  targetIndentation: string,
): string[] {
  if (lines.length === 0) return [];

  // Use the first line as the reference for indentation, even if it's empty/whitespace.
  // This is because flexible/fuzzy matching identifies the indentation of the START of the match.
  const referenceLine = lines[0];
  const refIndentMatch = referenceLine.match(/^([ \t]*)/);
  const refIndent = refIndentMatch ? refIndentMatch[1] : '';

  return lines.map((line) => {
    if (line.trim() === '') {
      return '';
    }
    if (line.startsWith(refIndent)) {
      return targetIndentation + line.slice(refIndent.length);
    }
    return targetIndentation + line.trimStart();
  });
}

function getFuzzyMatchFeedback(editData: CalculatedEdit): string | null {
  if (
    editData.strategy === 'fuzzy' &&
    editData.matchRanges &&
    editData.matchRanges.length > 0
  ) {
    const ranges = editData.matchRanges
      .map((r) => (r.start === r.end ? `${r.start}` : `${r.start}-${r.end}`))
      .join(', ');
    return `Applied fuzzy match at line${editData.matchRanges.length > 1 ? 's' : ''} ${ranges}.`;
  }
  return null;
}

async function calculateFuzzyReplacement(
  config: Config,
  context: ReplacementContext,
): Promise<ReplacementResult | null> {
  const { currentContent, params } = context;
  const { old_string = '', new_string = '' } = params;

  // Pre-check: Don't fuzzy match very short strings to avoid false positives
  if (old_string.length < 10) {
    return null;
  }

  const normalizedCode = currentContent.replace(/\r\n/g, '\n');
  const normalizedSearch = old_string.replace(/\r\n/g, '\n');
  const normalizedReplace = new_string.replace(/\r\n/g, '\n');

  const sourceLines = normalizedCode.match(/.*(?:\n|$)/g)?.slice(0, -1) ?? [];
  const searchLines = normalizedSearch
    .match(/.*(?:\n|$)/g)
    ?.slice(0, -1)
    .map((l) => l.trimEnd()); // Trim end of search lines to be more robust

  // Limit the scope of the fuzzy match to reduce impact on responsivesness.
  // Each comparison takes roughly O(L^2) time.
  // We perform sourceLines.length comparisons (sliding window).
  // Total complexity proxy: sourceLines.length * old_string.length^2
  // Limit to 4e8 for < 1 second.
  if (sourceLines.length * Math.pow(old_string.length, 2) > 400_000_000) {
    return null;
  }

  if (!searchLines || searchLines.length === 0) {
    return null;
  }

  const N = searchLines.length;
  const candidates: Array<{ index: number; score: number }> = [];
  const searchBlock = searchLines.join('\n');

  // Sliding window
  for (let i = 0; i <= sourceLines.length - N; i++) {
    const windowLines = sourceLines.slice(i, i + N);
    const windowText = windowLines.map((l) => l.trimEnd()).join('\n'); // Normalized join for comparison

    // Length Heuristic Optimization
    const lengthDiff = Math.abs(windowText.length - searchBlock.length);
    if (
      lengthDiff / searchBlock.length >
      FUZZY_MATCH_THRESHOLD / WHITESPACE_PENALTY_FACTOR
    ) {
      continue;
    }

    // Tiered Scoring
    const d_raw = levenshtein.get(windowText, searchBlock);
    const d_norm = levenshtein.get(
      stripWhitespace(windowText),
      stripWhitespace(searchBlock),
    );

    const weightedDist = d_norm + (d_raw - d_norm) * WHITESPACE_PENALTY_FACTOR;
    const score = weightedDist / searchBlock.length;

    if (score <= FUZZY_MATCH_THRESHOLD) {
      candidates.push({ index: i, score });
    }
  }

  if (candidates.length === 0) {
    return null;
  }

  // Select best non-overlapping matches
  // Sort by score ascending. If scores equal, prefer earlier index (stable sort).
  candidates.sort((a, b) => a.score - b.score || a.index - b.index);

  const selectedMatches: Array<{ index: number; score: number }> = [];
  for (const candidate of candidates) {
    // Check for overlap with already selected matches
    // Two windows overlap if their start indices are within N lines of each other
    // (Assuming window size N. Actually overlap is |i - j| < N)
    const overlaps = selectedMatches.some(
      (m) => Math.abs(m.index - candidate.index) < N,
    );
    if (!overlaps) {
      selectedMatches.push(candidate);
    }
  }

  // If we found matches, apply them
  if (selectedMatches.length > 0) {
    const event = new EditStrategyEvent('fuzzy');
    logEditStrategy(config, event);

    // Calculate match ranges before sorting for replacement
    // Indices in selectedMatches are 0-based line indices
    const matchRanges = selectedMatches
      .map((m) => ({ start: m.index + 1, end: m.index + N }))
      .sort((a, b) => a.start - b.start);

    // Sort matches by index descending to apply replacements from bottom to top
    // so that indices remain valid
    selectedMatches.sort((a, b) => b.index - a.index);

    const newLines = normalizedReplace.split('\n');

    for (const match of selectedMatches) {
      // If we want to preserve the indentation of the first line of the match:
      const firstLineMatch = sourceLines[match.index];
      const indentationMatch = firstLineMatch.match(/^([ \t]*)/);
      const indentation = indentationMatch ? indentationMatch[1] : '';

      const indentedReplaceLines = applyIndentation(newLines, indentation);

      let replacementText = indentedReplaceLines.join('\n');
      // If the last line of the match had a newline, preserve it in the replacement
      // to avoid merging with the next line or losing a blank line separator.
      if (sourceLines[match.index + N - 1].endsWith('\n')) {
        replacementText += '\n';
      }

      sourceLines.splice(match.index, N, replacementText);
    }

    let modifiedCode = sourceLines.join('');
    modifiedCode = restoreTrailingNewline(currentContent, modifiedCode);

    return {
      newContent: modifiedCode,
      occurrences: selectedMatches.length,
      finalOldString: normalizedSearch,
      finalNewString: normalizedReplace,
      strategy: 'fuzzy',
      matchRanges,
    };
  }

  return null;
}

const CLOSEST_REGION_TIME_BUDGET_MS = 4;
const CLOSEST_REGION_CONTEXT_LINES = 5;
const CLOSEST_REGION_MAX_SNIPPET_LINES = 20;
const CLOSEST_REGION_MIN_SCORE = 0.4;

function extractSubTokens(line: string): string[] {
  return line
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

function isTrivialCodeLine(trimmed: string): boolean {
  return trimmed.length <= 2 || /^[{}()[\];,]+$/.test(trimmed);
}

function tokenDiceSimilarity(
  aTokens: Set<string>,
  bTokens: Set<string>,
): number {
  if (aTokens.size === 0 || bTokens.size === 0) return 0;
  let overlap = 0;
  const [smaller, larger] =
    aTokens.size <= bTokens.size ? [aTokens, bTokens] : [bTokens, aTokens];
  for (const tok of smaller) {
    if (larger.has(tok)) overlap++;
  }
  return overlap === 0 ? 0 : (2 * overlap) / (aTokens.size + bTokens.size);
}

function computeAnchorLineSimilarity(
  trimmedFileLine: string,
  fileTokens: Set<string>,
  anchorTrimmed: string,
  anchorTokens: Set<string>,
): number {
  if (trimmedFileLine === anchorTrimmed) {
    return isTrivialCodeLine(trimmedFileLine) ? 0.1 : 1.0;
  }
  const minLen = Math.min(trimmedFileLine.length, anchorTrimmed.length);
  const maxLen = Math.max(trimmedFileLine.length, anchorTrimmed.length);
  if (
    minLen >= 6 &&
    (trimmedFileLine.includes(anchorTrimmed) ||
      anchorTrimmed.includes(trimmedFileLine))
  ) {
    return 0.6 + 0.35 * (minLen / maxLen);
  }
  const dice = tokenDiceSimilarity(fileTokens, anchorTokens);
  if (isTrivialCodeLine(anchorTrimmed) || isTrivialCodeLine(trimmedFileLine)) {
    return Math.min(dice, 0.1);
  }
  return dice;
}

/**
 * Finds the closest candidate region in `content` when `oldString` fails to match,
 * bounded to <5ms so huge files never lag. Returns a 1-based line-numbered context
 * snippet or null when no plausible region is found.
 */
export function findClosestRegionSnippet(
  content: string,
  oldString: string,
): string | null {
  if (!content || !oldString) {
    return null;
  }
  const startTime = performance.now();
  const normalizedContent = content.replace(/\r\n/g, '\n');
  const rawLines = normalizedContent.split('\n');
  if (
    rawLines.length > 1 &&
    rawLines[rawLines.length - 1] === '' &&
    normalizedContent.endsWith('\n')
  ) {
    rawLines.pop();
  }
  if (rawLines.length === 0) {
    return null;
  }

  const normalizedSearch = oldString.replace(/\r\n/g, '\n');
  const searchLines = normalizedSearch.split('\n');
  const nonEmptyTrimmed = searchLines
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  if (nonEmptyTrimmed.length === 0) {
    return null;
  }

  // Prioritize up to 12 most informative anchor lines (longest lines first)
  const uniqueAnchors = Array.from(new Set(nonEmptyTrimmed));
  const selectedAnchors =
    uniqueAnchors.length <= 12
      ? uniqueAnchors
      : [...uniqueAnchors].sort((a, b) => b.length - a.length).slice(0, 12);

  const anchors = selectedAnchors.map((trimmed) => ({
    trimmed: trimmed.slice(0, 500),
    tokens: new Set(extractSubTokens(trimmed.slice(0, 500))),
  }));
  const exactAnchorSet = new Set(anchors.map((a) => a.trimmed));
  const allAnchorTokens = new Set<string>();
  for (const anchor of anchors) {
    for (const tok of anchor.tokens) {
      allAnchorTokens.add(tok);
    }
  }

  const singleWordAnchor =
    anchors.length === 1 &&
    !/\s/.test(anchors[0].trimmed) &&
    anchors[0].trimmed.length >= 4
      ? anchors[0].trimmed.toLowerCase()
      : null;

  const lineScores = new Float64Array(rawLines.length);
  let bestLineIdx = -1;
  let bestLineScore = 0;

  for (let i = 0; i < rawLines.length; i++) {
    if ((i & 255) === 0 && i > 0) {
      if (performance.now() - startTime > CLOSEST_REGION_TIME_BUDGET_MS) {
        break;
      }
    }
    const trimmed = rawLines[i].trim();
    if (!trimmed) {
      continue;
    }
    const capped = trimmed.length > 500 ? trimmed.slice(0, 500) : trimmed;

    if (exactAnchorSet.has(capped)) {
      const score = isTrivialCodeLine(capped) ? 0.1 : 1.0;
      lineScores[i] = score;
      if (score > bestLineScore) {
        bestLineScore = score;
        bestLineIdx = i;
      }
      continue;
    }

    const tokenList = extractSubTokens(capped);
    let hasSharedToken = false;
    for (const tok of tokenList) {
      if (allAnchorTokens.has(tok)) {
        hasSharedToken = true;
        break;
      }
    }

    let maxScore = 0;
    if (hasSharedToken) {
      const fileTokens = new Set(tokenList);
      for (const anchor of anchors) {
        const score = computeAnchorLineSimilarity(
          capped,
          fileTokens,
          anchor.trimmed,
          anchor.tokens,
        );
        if (score > maxScore) {
          maxScore = score;
        }
      }
    } else {
      for (const anchor of anchors) {
        if (
          anchor.trimmed.length >= 6 &&
          (capped.includes(anchor.trimmed) || anchor.trimmed.includes(capped))
        ) {
          const minLen = Math.min(capped.length, anchor.trimmed.length);
          const maxLen = Math.max(capped.length, anchor.trimmed.length);
          const score = 0.6 + 0.35 * (minLen / maxLen);
          if (score > maxScore) {
            maxScore = score;
          }
        }
      }
    }

    // Fast Levenshtein fallback for single-word / identifier typos inside a line
    if (
      maxScore < 0.65 &&
      singleWordAnchor !== null &&
      performance.now() - startTime < CLOSEST_REGION_TIME_BUDGET_MS * 0.75
    ) {
      const targetLen = singleWordAnchor.length;
      const rawWords = capped.toLowerCase().split(/[^a-z0-9_]+/);
      for (const word of rawWords) {
        if (
          word.length < targetLen * 0.5 ||
          word.length > targetLen * 2
        ) {
          continue;
        }
        const maxLen = Math.max(word.length, targetLen);
        const dist = levenshtein.get(word, singleWordAnchor);
        const sim = 1 - dist / maxLen;
        if (sim >= 0.65 && sim > maxScore) {
          maxScore = sim;
        }
      }
    }

    if (maxScore > 0) {
      lineScores[i] = maxScore;
      if (maxScore > bestLineScore) {
        bestLineScore = maxScore;
        bestLineIdx = i;
      }
    }
  }

  if (bestLineIdx === -1 || bestLineScore < CLOSEST_REGION_MIN_SCORE) {
    return null;
  }

  const windowSize = Math.min(
    rawLines.length,
    Math.max(1, searchLines.length),
  );
  let winStart = bestLineIdx;
  let winEnd = bestLineIdx;

  if (windowSize > 1) {
    let currentSum = 0;
    for (let i = 0; i < windowSize; i++) {
      currentSum += lineScores[i];
    }
    let bestSum = currentSum;
    let bestStart = 0;
    for (let i = windowSize; i < rawLines.length; i++) {
      currentSum += lineScores[i] - lineScores[i - windowSize];
      if (currentSum > bestSum) {
        bestSum = currentSum;
        bestStart = i - windowSize + 1;
      }
    }
    let windowPeak = 0;
    for (let i = bestStart; i < bestStart + windowSize; i++) {
      if (lineScores[i] > windowPeak) {
        windowPeak = lineScores[i];
      }
    }
    if (windowPeak >= CLOSEST_REGION_MIN_SCORE) {
      winStart = bestStart;
      winEnd = bestStart + windowSize - 1;
    }
  }

  let snippetStart = Math.max(0, winStart - CLOSEST_REGION_CONTEXT_LINES);
  let snippetEnd = Math.min(
    rawLines.length - 1,
    winEnd + CLOSEST_REGION_CONTEXT_LINES,
  );
  if (snippetEnd - snippetStart + 1 > CLOSEST_REGION_MAX_SNIPPET_LINES) {
    let peakInWin = winStart;
    for (let i = winStart; i <= winEnd; i++) {
      if (lineScores[i] > lineScores[peakInWin]) {
        peakInWin = i;
      }
    }
    const half = Math.floor(CLOSEST_REGION_MAX_SNIPPET_LINES / 2);
    snippetStart = Math.max(0, peakInWin - half);
    snippetEnd = Math.min(
      rawLines.length - 1,
      snippetStart + CLOSEST_REGION_MAX_SNIPPET_LINES - 1,
    );
    snippetStart = Math.max(
      0,
      snippetEnd - CLOSEST_REGION_MAX_SNIPPET_LINES + 1,
    );
  }

  const startLineNum = snippetStart + 1;
  const endLineNum = snippetEnd + 1;
  const width = String(endLineNum).length;
  const snippetLines: string[] = [];
  for (let i = snippetStart; i <= snippetEnd; i++) {
    const lineText =
      rawLines[i].length > 200
        ? rawLines[i].slice(0, 200) + '...'
        : rawLines[i];
    snippetLines.push(`${String(i + 1).padStart(width, ' ')} | ${lineText}`);
  }
  return `\n\nClosest region in file (lines ${startLineNum}-${endLineNum}):\n${snippetLines.join('\n')}`;
}
