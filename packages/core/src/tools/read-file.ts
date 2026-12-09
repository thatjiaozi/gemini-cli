/**
 * @license
 * Copyright 2025 Google LLC
 * SPDX-License-Identifier: Apache-2.0
 */

import type { MessageBus } from '../confirmation-bus/message-bus.js';
import fsPromises from 'node:fs/promises';
import path from 'node:path';
import {
  makeRelative,
  shortenPath,
  resolveDefensiveToolPath,
  resolveToRealPath,
} from '../utils/paths.js';
import { resolveActiveWorkspaceDir } from '../utils/pathCorrector.js';
import {
  BaseDeclarativeTool,
  BaseToolInvocation,
  Kind,
  type ToolInvocation,
  type ToolLocation,
  type ToolResult,
  type PolicyUpdateOptions,
  type ToolConfirmationOutcome,
  type ExecuteOptions,
} from './tools.js';
import { ToolErrorType } from './tool-error.js';
import { buildFilePathArgsPattern } from '../policy/utils.js';

import type { PartListUnion } from '@google/genai';
import {
  processSingleFileContent,
  getSpecificMimeType,
} from '../utils/fileUtils.js';
import type { Config } from '../config/config.js';
import { FileOperation } from '../telemetry/metrics.js';
import { getProgrammingLanguage } from '../telemetry/telemetry-utils.js';
import { logFileOperation } from '../telemetry/loggers.js';
import { FileOperationEvent } from '../telemetry/types.js';
import { READ_FILE_TOOL_NAME, READ_FILE_DISPLAY_NAME } from './tool-names.js';
import { FileDiscoveryService } from '../services/fileDiscoveryService.js';
import { READ_FILE_DEFINITION } from './definitions/coreTools.js';
import { resolveToolDeclaration } from './definitions/resolver.js';
import {
  discoverJitContext,
  appendJitContext,
  appendJitContextToParts,
} from './jit-context.js';

/**
 * Parameters for the ReadFile tool
 */
export interface ReadFileToolParams {
  /**
   * The path to the file to read
   */
  file_path: string;

  /**
   * The line number to start reading from (optional, 1-based)
   */
  start_line?: number;

  /**
   * The line number to end reading at (optional, 1-based, inclusive)
   */
  end_line?: number;

  /**
   * Whether to prefix each text line with its 1-based line number (optional)
   */
  show_line_numbers?: boolean;
}

function detectBinaryMagicFormat(buf: Buffer): string {
  if (
    buf.length >= 4 &&
    buf[0] === 0x7f &&
    buf[1] === 0x45 &&
    buf[2] === 0x4c &&
    buf[3] === 0x46
  ) {
    return 'ELF';
  }
  if (buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) {
    return 'PE/MZ';
  }
  if (
    buf.length >= 4 &&
    ((buf[0] === 0xfe &&
      buf[1] === 0xed &&
      buf[2] === 0xfa &&
      buf[3] === 0xce) ||
      (buf[0] === 0xce &&
        buf[1] === 0xfa &&
        buf[2] === 0xed &&
        buf[3] === 0xfe) ||
      (buf[0] === 0xfe &&
        buf[1] === 0xed &&
        buf[2] === 0xfa &&
        buf[3] === 0xcf) ||
      (buf[0] === 0xcf &&
        buf[1] === 0xfa &&
        buf[2] === 0xed &&
        buf[3] === 0xfe) ||
      (buf[0] === 0xbe &&
        buf[1] === 0xba &&
        buf[2] === 0xfe &&
        buf[3] === 0xca) ||
      (buf[0] === 0xca &&
        buf[1] === 0xfe &&
        buf[2] === 0xba &&
        buf[3] === 0xbf) ||
      (buf[0] === 0xbf &&
        buf[1] === 0xba &&
        buf[2] === 0xfe &&
        buf[3] === 0xca) ||
      (buf[0] === 0xca &&
        buf[1] === 0xfe &&
        buf[2] === 0xba &&
        buf[3] === 0xbe &&
        (buf.length < 8 || buf.readUInt32BE(4) <= 20)))
  ) {
    return 'Mach-O';
  }
  if (
    buf.length >= 15 &&
    buf.subarray(0, 15).toString('ascii') === 'SQLite format 3'
  ) {
    return 'SQLite';
  }
  if (
    buf.length >= 4 &&
    buf[0] === 0x50 &&
    buf[1] === 0x4b &&
    ((buf[2] === 0x03 && buf[3] === 0x04) ||
      (buf[2] === 0x05 && buf[3] === 0x06) ||
      (buf[2] === 0x07 && buf[3] === 0x08))
  ) {
    return 'ZIP/JAR';
  }
  if (buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) {
    return 'GZIP';
  }
  return 'unknown';
}

async function buildLocalBinaryTriageMessage(
  filePath: string,
  relPath: string,
): Promise<string | null> {
  let fileHandle: fsPromises.FileHandle | undefined;
  try {
    fileHandle = await fsPromises.open(filePath, 'r');
    const stats = await fileHandle.stat();
    const buffer = Buffer.alloc(64);
    const { bytesRead } = await fileHandle.read(buffer, 0, 64, 0);
    const header = buffer.subarray(0, bytesRead);
    const format = detectBinaryMagicFormat(header);
    const preview = header.subarray(0, 16);
    const hex =
      preview.length > 0
        ? Array.from(preview, (b) => b.toString(16).padStart(2, '0')).join(' ')
        : '(empty)';
    return `Cannot display raw text of binary file: ${relPath} (${stats.size} bytes, detected: ${format}, magic: ${hex}). Use 'binary_inspect' on this file to inspect headers, security mitigations, sections, symbols, disassembly, strings, or hexdump.`;
  } catch {
    return null;
  } finally {
    await fileHandle?.close().catch(() => {});
  }
}

class ReadFileToolInvocation extends BaseToolInvocation<
  ReadFileToolParams,
  ToolResult
> {
  private readonly resolvedPath: string;
  constructor(
    private config: Config,
    params: ReadFileToolParams,
    messageBus: MessageBus,
    _toolName?: string,
    _toolDisplayName?: string,
  ) {
    super(params, messageBus, _toolName, _toolDisplayName);
    const targetDir = resolveActiveWorkspaceDir(
      this.config,
      this.params.file_path,
    );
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

  getDescription(): string {
    const relativePath = makeRelative(
      this.resolvedPath,
      resolveActiveWorkspaceDir(this.config, this.params.file_path),
    );
    return shortenPath(relativePath);
  }

  override toolLocations(): ToolLocation[] {
    return [
      {
        path: this.resolvedPath,
        line: this.params.start_line,
      },
    ];
  }

  override getPolicyUpdateOptions(
    _outcome: ToolConfirmationOutcome,
  ): PolicyUpdateOptions | undefined {
    return {
      argsPattern: buildFilePathArgsPattern(this.params.file_path),
    };
  }

  async execute(_options: ExecuteOptions): Promise<ToolResult> {
    const targetDir = resolveActiveWorkspaceDir(
      this.config,
      this.params.file_path,
    );
    const sanitizedPath = resolveDefensiveToolPath(
      this.params.file_path,
      targetDir,
    );
    let targetPathToRead = this.resolvedPath;
    try {
      targetPathToRead = resolveToRealPath(
        path.resolve(targetDir, sanitizedPath),
      );
    } catch {
      targetPathToRead = path.resolve(targetDir, sanitizedPath);
    }

    const validationError = this.config.validatePathAccess(
      targetPathToRead,
      'read',
    );
    if (validationError) {
      return {
        llmContent: validationError,
        returnDisplay: 'Path not in workspace.',
        error: {
          message: validationError,
          type: ToolErrorType.PATH_NOT_IN_WORKSPACE,
        },
      };
    }

    const result = await processSingleFileContent(
      targetPathToRead,
      targetDir,
      this.config.getFileSystemService(),
      this.params.start_line,
      this.params.end_line,
      this.params.show_line_numbers,
    );

    if (result.error) {
      return {
        llmContent: result.llmContent,
        returnDisplay: result.returnDisplay || 'Error reading file',
        error: {
          message: result.error,
          type: result.errorType,
        },
      };
    }

    let llmContent: PartListUnion;
    if (result.isTruncated) {
      const [start, end] = result.linesShown!;
      const total = result.originalLineCount!;

      llmContent = `
IMPORTANT: The file content has been truncated.
Status: Showing lines ${start}-${end} of ${total} total lines.
Action: To read more of the file, you can use the 'start_line' and 'end_line' parameters in a subsequent 'read_file' call. For example, to read the next section of the file, use start_line: ${
        end + 1
      }.

--- FILE CONTENT (truncated) ---
${result.llmContent}`;
    } else {
      const binaryPrefix = 'Cannot display content of binary file: ';
      if (
        this.config.isLocalModelMode?.() === true &&
        typeof result.llmContent === 'string' &&
        result.llmContent.startsWith(binaryPrefix)
      ) {
        const relPath = result.llmContent.slice(binaryPrefix.length);
        const triageMessage = await buildLocalBinaryTriageMessage(
          targetPathToRead,
          relPath,
        );
        llmContent = triageMessage ?? result.llmContent;
      } else {
        llmContent = result.llmContent || '';
      }
    }

    const lines =
      typeof result.llmContent === 'string'
        ? result.llmContent.split('\n').length
        : undefined;
    const mimetype = getSpecificMimeType(targetPathToRead);
    const programming_language = getProgrammingLanguage({
      file_path: targetPathToRead,
    });
    logFileOperation(
      this.config,
      new FileOperationEvent(
        READ_FILE_TOOL_NAME,
        FileOperation.READ,
        lines,
        mimetype,
        path.extname(targetPathToRead),
        programming_language,
      ),
    );

    // Discover JIT subdirectory context for the accessed file path
    const jitContext = await discoverJitContext(this.config, targetPathToRead);
    if (jitContext) {
      if (typeof llmContent === 'string') {
        llmContent = appendJitContext(llmContent, jitContext);
      } else {
        llmContent = appendJitContextToParts(llmContent, jitContext);
      }
    }

    const displayResultSummary = result.isTruncated
      ? `${result.linesShown![0]}-${result.linesShown![1]} of ${result.originalLineCount}`
      : lines !== undefined
        ? `${lines} lines`
        : undefined;

    return {
      llmContent,
      display: {
        name: READ_FILE_DISPLAY_NAME,
        description: this.getDescription(),
        resultSummary: displayResultSummary,
        result: { type: 'text', text: result.returnDisplay || '' },
      },
      returnDisplay: result.returnDisplay || '',
    };
  }
}

/**
 * Implementation of the ReadFile tool logic
 */
export class ReadFileTool extends BaseDeclarativeTool<
  ReadFileToolParams,
  ToolResult
> {
  static readonly Name = READ_FILE_TOOL_NAME;
  private readonly fileDiscoveryService: FileDiscoveryService;

  constructor(
    private config: Config,
    messageBus: MessageBus,
  ) {
    super(
      ReadFileTool.Name,
      READ_FILE_DISPLAY_NAME,
      READ_FILE_DEFINITION.base.description!,
      Kind.Read,
      READ_FILE_DEFINITION.base.parametersJsonSchema,
      messageBus,
      true,
      false,
    );
    this.fileDiscoveryService = new FileDiscoveryService(
      config.getTargetDir(),
      config.getFileFilteringOptions(),
    );
  }

  protected override validateToolParamValues(
    params: ReadFileToolParams,
  ): string | null {
    if (params.file_path.trim() === '') {
      return "The 'file_path' parameter must be non-empty.";
    }

    const targetDir = resolveActiveWorkspaceDir(this.config, params.file_path);
    const sanitizedPath = resolveDefensiveToolPath(params.file_path, targetDir);

    let resolvedPath: string;
    try {
      resolvedPath = resolveToRealPath(path.resolve(targetDir, sanitizedPath));
    } catch (err) {
      return `Failed to resolve path: ${err instanceof Error ? err.message : String(err)}`;
    }

    const validationError = this.config.validatePathAccess(
      resolvedPath,
      'read',
    );
    if (validationError) {
      return validationError;
    }

    if (
      params.start_line !== undefined &&
      params.end_line !== undefined &&
      params.start_line > params.end_line
    ) {
      return 'start_line cannot be greater than end_line';
    }

    const fileFilteringOptions = this.config.getFileFilteringOptions();
    if (
      this.fileDiscoveryService.shouldIgnoreFile(
        sanitizedPath,
        fileFilteringOptions,
      ) ||
      this.fileDiscoveryService.shouldIgnoreFile(
        resolvedPath,
        fileFilteringOptions,
      )
    ) {
      return `File path '${resolvedPath}' is ignored by configured ignore patterns.`;
    }

    return null;
  }

  protected createInvocation(
    params: ReadFileToolParams,
    messageBus: MessageBus,
    _toolName?: string,
    _toolDisplayName?: string,
  ): ToolInvocation<ReadFileToolParams, ToolResult> {
    return new ReadFileToolInvocation(
      this.config,
      params,
      messageBus,
      _toolName,
      _toolDisplayName,
    );
  }

  override getSchema(modelId?: string) {
    return resolveToolDeclaration(READ_FILE_DEFINITION, modelId);
  }
}
