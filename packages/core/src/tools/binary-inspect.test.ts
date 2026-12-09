/**
 * @license
 * Copyright 2026 Google LLC
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as fsp from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import type { Config } from '../config/config.js';
import { ApprovalMode, PolicyDecision } from '../policy/types.js';
import { PolicyEngine } from '../policy/policy-engine.js';
import { loadPoliciesFromToml } from '../policy/toml-loader.js';
import { createMockMessageBus } from '../test-utils/mock-message-bus.js';
import { createMockWorkspaceContext } from '../test-utils/mockWorkspaceContext.js';
import { isSubpath } from '../utils/paths.js';
import { BinaryInspectTool, type BinaryInspectParams } from './binary-inspect.js';
import { ToolErrorType } from './tool-error.js';
import {
  ALL_BUILTIN_TOOL_NAMES,
  BINARY_INSPECT_DISPLAY_NAME,
  BINARY_INSPECT_TOOL_NAME,
  PLAN_MODE_TOOLS,
  TOOLS_REQUIRING_NARROWING,
} from './tool-names.js';

function buildSyntheticElf64(options?: {
  fullRelro?: boolean;
  rwxSegment?: boolean;
  execStack?: boolean;
  includeCanaryAndFortify?: boolean;
  stripped?: boolean;
}): Buffer {
  const fullRelro = options?.fullRelro ?? true;
  const rwxSegment = options?.rwxSegment ?? false;
  const execStack = options?.execStack ?? false;
  const includeCanary = options?.includeCanaryAndFortify ?? true;
  const stripped = options?.stripped ?? false;

  const buf = Buffer.alloc(0x1000, 0);

  // ELF64 Header (0x00..0x40)
  buf[0] = 0x7f;
  buf[1] = 0x45; // E
  buf[2] = 0x4c; // L
  buf[3] = 0x46; // F
  buf[4] = 2; // EI_CLASS = ELF64
  buf[5] = 1; // EI_DATA = ELFDATA2LSB
  buf[6] = 1; // EI_VERSION
  buf.writeUInt16LE(3, 0x10); // e_type = ET_DYN
  buf.writeUInt16LE(62, 0x12); // e_machine = EM_X86_64
  buf.writeUInt32LE(1, 0x14); // e_version
  buf.writeBigUInt64LE(0x1000n, 0x18); // e_entry
  buf.writeBigUInt64LE(0x40n, 0x20); // e_phoff
  buf.writeBigUInt64LE(0x800n, 0x28); // e_shoff
  buf.writeUInt16LE(64, 0x34); // e_ehsize
  buf.writeUInt16LE(56, 0x36); // e_phentsize
  buf.writeUInt16LE(5, 0x38); // e_phnum
  buf.writeUInt16LE(64, 0x3a); // e_shentsize
  buf.writeUInt16LE(stripped ? 7 : 9, 0x3c); // e_shnum
  buf.writeUInt16LE(1, 0x3e); // e_shstrndx = 1

  const writePhdr = (
    idx: number,
    type: number,
    flags: number,
    offset: bigint,
    vaddr: bigint,
    filesz: bigint,
    memsz: bigint,
    align: bigint,
  ) => {
    const off = 0x40 + idx * 56;
    buf.writeUInt32LE(type, off);
    buf.writeUInt32LE(flags, off + 4);
    buf.writeBigUInt64LE(offset, off + 8);
    buf.writeBigUInt64LE(vaddr, off + 16);
    buf.writeBigUInt64LE(vaddr, off + 24);
    buf.writeBigUInt64LE(filesz, off + 32);
    buf.writeBigUInt64LE(memsz, off + 40);
    buf.writeBigUInt64LE(align, off + 48);
  };

  // Phdr 0: PT_LOAD
  writePhdr(0, 1, rwxSegment ? 7 : 5, 0n, 0n, 0x1000n, 0x1000n, 0x1000n);
  // Phdr 1: PT_INTERP
  writePhdr(1, 3, 4, 0x200n, 0x200n, 28n, 28n, 1n);
  // Phdr 2: PT_DYNAMIC
  writePhdr(2, 2, 6, 0x240n, 0x240n, 112n, 112n, 8n);
  // Phdr 3: PT_GNU_STACK
  writePhdr(3, 0x6474e551, execStack ? 7 : 6, 0n, 0n, 0n, 0n, 16n);
  // Phdr 4: PT_GNU_RELRO
  writePhdr(4, 0x6474e552, 4, 0x240n, 0x240n, 0x100n, 0x100n, 1n);

  // .interp at 0x200
  buf.write('/lib64/ld-linux-x86-64.so.2\0', 0x200, 'ascii');

  // .dynstr at 0x300
  const dynStrings = [
    '',
    'libc.so.6',
    '$ORIGIN/lib',
    '__stack_chk_fail',
    '__printf_chk',
    'main',
  ];
  const dynStrOffsets: Record<string, number> = {};
  let dynCursor = 0;
  for (const s of dynStrings) {
    dynStrOffsets[s] = dynCursor;
    buf.write(s + '\0', 0x300 + dynCursor, 'ascii');
    dynCursor += Buffer.byteLength(s) + 1;
  }

  // .dynamic at 0x240 (7 * 16 = 112 bytes)
  const dynEntries: Array<[bigint, bigint]> = [
    [1n, BigInt(dynStrOffsets['libc.so.6'])], // DT_NEEDED
    [29n, BigInt(dynStrOffsets['$ORIGIN/lib'])], // DT_RUNPATH
    [5n, 0x300n], // DT_STRTAB
    [10n, 0x80n], // DT_STRSZ
    fullRelro ? [24n, 0n] : [0n, 0n], // DT_BIND_NOW or DT_NULL
    [0x6ffffffbn, fullRelro ? 0x08000001n : 0x08000000n], // DT_FLAGS_1 (DF_1_PIE | DF_1_NOW)
    [0n, 0n], // DT_NULL
  ];
  dynEntries.forEach(([tag, val], idx) => {
    const off = 0x240 + idx * 16;
    buf.writeBigUInt64LE(tag, off);
    buf.writeBigUInt64LE(val, off + 8);
  });

  // .dynsym at 0x380 (4 * 24 = 96 bytes)
  const writeSym = (
    baseOff: number,
    idx: number,
    nameOff: number,
    info: number,
    shndx: number,
    value: bigint,
    size: bigint,
  ) => {
    const off = baseOff + idx * 24;
    buf.writeUInt32LE(nameOff, off);
    buf.writeUInt8(info, off + 4);
    buf.writeUInt8(0, off + 5);
    buf.writeUInt16LE(shndx, off + 6);
    buf.writeBigUInt64LE(value, off + 8);
    buf.writeBigUInt64LE(size, off + 16);
  };

  if (includeCanary) {
    writeSym(0x380, 1, dynStrOffsets['__stack_chk_fail'], 0x12, 0, 0n, 0n);
    writeSym(0x380, 2, dynStrOffsets['__printf_chk'], 0x12, 0, 0n, 0n);
  } else {
    writeSym(0x380, 1, dynStrOffsets['main'], 0x12, 5, 0x1000n, 0x20n);
  }
  if (includeCanary) {
    writeSym(0x380, 3, dynStrOffsets['main'], 0x12, 5, 0x1000n, 0x20n);
  }

  // Optional .strtab at 0x600 & .symtab at 0x680
  if (!stripped) {
    buf.write('\0internal_helper\0', 0x600, 'ascii');
    writeSym(0x680, 1, 1, 0x02, 5, 0x1020n, 0x10n); // LOCAL FUNC internal_helper
  }

  // .shstrtab at 0x400
  const shNames = [
    '',
    '.shstrtab',
    '.interp',
    '.dynamic',
    '.dynstr',
    '.text',
    '.dynsym',
    '.strtab',
    '.symtab',
  ];
  const shNameOffsets: Record<string, number> = {};
  let shCursor = 0;
  for (const s of shNames) {
    shNameOffsets[s] = shCursor;
    buf.write(s + '\0', 0x400 + shCursor, 'ascii');
    shCursor += Buffer.byteLength(s) + 1;
  }

  // .text dummy bytes at 0x500
  buf.writeUInt8(0xc3, 0x500); // ret

  const writeShdr = (
    idx: number,
    name: string,
    type: number,
    flags: bigint,
    addr: bigint,
    offset: bigint,
    size: bigint,
    link: number,
    entsize: bigint,
  ) => {
    const off = 0x800 + idx * 64;
    buf.writeUInt32LE(shNameOffsets[name] ?? 0, off);
    buf.writeUInt32LE(type, off + 4);
    buf.writeBigUInt64LE(flags, off + 8);
    buf.writeBigUInt64LE(addr, off + 16);
    buf.writeBigUInt64LE(offset, off + 24);
    buf.writeBigUInt64LE(size, off + 32);
    buf.writeUInt32LE(link, off + 40);
    buf.writeUInt32LE(0, off + 44);
    buf.writeBigUInt64LE(8n, off + 48);
    buf.writeBigUInt64LE(entsize, off + 56);
  };

  writeShdr(0, '', 0, 0n, 0n, 0n, 0n, 0, 0n);
  writeShdr(1, '.shstrtab', 3, 0n, 0n, 0x400n, 0x80n, 0, 0n);
  writeShdr(2, '.interp', 1, 2n, 0x200n, 0x200n, 28n, 0, 0n);
  writeShdr(3, '.dynamic', 6, 3n, 0x240n, 0x240n, 112n, 4, 16n);
  writeShdr(4, '.dynstr', 3, 2n, 0x300n, 0x300n, 0x80n, 0, 0n);
  writeShdr(5, '.text', 1, 6n, 0x1000n, 0x500n, 0x20n, 0, 0n);
  writeShdr(6, '.dynsym', 11, 2n, 0x380n, 0x380n, 96n, 4, 24n);
  if (!stripped) {
    writeShdr(7, '.strtab', 3, 0n, 0n, 0x600n, 0x40n, 0, 0n);
    writeShdr(8, '.symtab', 2, 0n, 0n, 0x680n, 48n, 7, 24n);
  }

  return buf;
}

function buildSyntheticPe64(options?: {
  rwxText?: boolean;
  disableDepAndAslr?: boolean;
}): Buffer {
  const buf = Buffer.alloc(0x1000, 0);

  // DOS header
  buf.write('MZ', 0, 'ascii');
  buf.writeUInt32LE(0x80, 0x3c); // e_lfanew

  // PE\0\0 at 0x80
  buf.write('PE\0\0', 0x80, 'ascii');

  // COFF File Header at 0x84 (20 bytes)
  buf.writeUInt16LE(0x8664, 0x84); // Machine = AMD64
  buf.writeUInt16LE(2, 0x86); // NumberOfSections
  buf.writeUInt32LE(0x65000000, 0x88); // TimeDateStamp
  buf.writeUInt16LE(240, 0x94); // SizeOfOptionalHeader
  buf.writeUInt16LE(0x0022, 0x96); // Characteristics

  // Optional Header PE32+ at 0x98 (240 bytes)
  const opt = 0x98;
  buf.writeUInt16LE(0x020b, opt); // Magic = PE32+
  buf.writeUInt32LE(0x1000, opt + 16); // AddressOfEntryPoint
  buf.writeBigUInt64LE(0x140000000n, opt + 24); // ImageBase
  buf.writeUInt32LE(0x4000, opt + 56); // SizeOfImage
  buf.writeUInt32LE(0x400, opt + 60); // SizeOfHeaders
  buf.writeUInt16LE(3, opt + 68); // Subsystem = Windows CUI
  const dllChars = options?.disableDepAndAslr ? 0x0400 : 0x4160; // HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | GUARD_CF
  buf.writeUInt16LE(dllChars, opt + 70);
  buf.writeUInt32LE(16, opt + 108); // NumberOfRvaAndSizes

  // Data Directories starting at opt + 112 = 0x108
  const dd = opt + 112;
  // [0] Export Directory
  buf.writeUInt32LE(0x2000, dd);
  buf.writeUInt32LE(0x100, dd + 4);
  // [1] Import Directory
  buf.writeUInt32LE(0x2100, dd + 8);
  buf.writeUInt32LE(0x40, dd + 12);
  // [10] Load Config Directory
  buf.writeUInt32LE(0x2300, dd + 80);
  buf.writeUInt32LE(0x100, dd + 84);

  // Section Headers at 0x188 (2 * 40 bytes)
  const writePeSec = (
    idx: number,
    name: string,
    vSize: number,
    vAddr: number,
    rawSize: number,
    rawPtr: number,
    chars: number,
  ) => {
    const off = 0x188 + idx * 40;
    buf.write(name.slice(0, 8), off, 'ascii');
    buf.writeUInt32LE(vSize, off + 8);
    buf.writeUInt32LE(vAddr, off + 12);
    buf.writeUInt32LE(rawSize, off + 16);
    buf.writeUInt32LE(rawPtr, off + 20);
    buf.writeUInt32LE(chars >>> 0, off + 36);
  };

  writePeSec(
    0,
    '.text',
    0x200,
    0x1000,
    0x200,
    0x400,
    options?.rwxText ? 0xe0000020 : 0x60000020,
  );
  writePeSec(1, '.rdata', 0x600, 0x2000, 0x600, 0x600, 0x40000040);

  // Export Directory at 0x600 (RVA 0x2000)
  buf.writeUInt32LE(0x2050, 0x600 + 12); // Name RVA
  buf.writeUInt32LE(1, 0x600 + 16); // Base
  buf.writeUInt32LE(1, 0x600 + 20); // NumberOfFunctions
  buf.writeUInt32LE(1, 0x600 + 24); // NumberOfNames
  buf.writeUInt32LE(0x2030, 0x600 + 28); // AddressOfFunctions
  buf.writeUInt32LE(0x2034, 0x600 + 32); // AddressOfNames
  buf.writeUInt32LE(0x2038, 0x600 + 36); // AddressOfNameOrdinals
  buf.writeUInt32LE(0x1010, 0x630); // func[0] RVA
  buf.writeUInt32LE(0x2060, 0x634); // name[0] RVA
  buf.writeUInt16LE(0, 0x638); // ord[0]
  buf.write('sample.dll\0', 0x650, 'ascii');
  buf.write('ExportedFunc\0', 0x660, 'ascii');

  // Import Directory at 0x700 (RVA 0x2100)
  buf.writeUInt32LE(0x2200, 0x700); // OriginalFirstThunk
  buf.writeUInt32LE(0x2240, 0x700 + 12); // Name RVA
  buf.writeUInt32LE(0x2220, 0x700 + 16); // FirstThunk
  // ILT at 0x800 (RVA 0x2200)
  buf.writeBigUInt64LE(0x2260n, 0x800);
  buf.writeBigUInt64LE(0n, 0x808);
  buf.write('KERNEL32.dll\0', 0x840, 'ascii');
  buf.writeUInt16LE(0, 0x860);
  buf.write('VirtualAlloc\0', 0x862, 'ascii');

  // Load Config at 0x900 (RVA 0x2300)
  buf.writeUInt32LE(0x100, 0x900); // Size
  buf.writeBigUInt64LE(0x140003000n, 0x900 + 88); // SecurityCookie

  return buf;
}

describe('BinaryInspectTool', () => {
  let tempRootDir: string;
  let outsideDir: string;
  let tool: BinaryInspectTool;
  const abortSignal = new AbortController().signal;

  beforeEach(async () => {
    const realTmp = await fsp.realpath(os.tmpdir());
    tempRootDir = await fsp.mkdtemp(path.join(realTmp, 'binary-inspect-root-'));
    outsideDir = await fsp.mkdtemp(path.join(realTmp, 'binary-inspect-out-'));

    const mockConfig = {
      getTargetDir: () => tempRootDir,
      getWorkspaceContext: () => createMockWorkspaceContext(tempRootDir),
      storage: {
        getProjectTempDir: () => path.join(tempRootDir, '.temp'),
      },
      isPathAllowed(this: Config, absolutePath: string): boolean {
        if (this.getWorkspaceContext().isPathWithinWorkspace(absolutePath)) {
          return true;
        }
        return isSubpath(
          path.resolve(this.storage.getProjectTempDir()),
          absolutePath,
        );
      },
      validatePathAccess(this: Config, absolutePath: string): string | null {
        if (this.isPathAllowed(absolutePath)) {
          return null;
        }
        return `Path not in workspace: Attempted path "${absolutePath}" resolves outside workspace.`;
      },
    } as unknown as Config;

    tool = new BinaryInspectTool(mockConfig, createMockMessageBus());
  });

  afterEach(async () => {
    await fsp.rm(tempRootDir, { recursive: true, force: true });
    await fsp.rm(outsideDir, { recursive: true, force: true });
  });

  describe('registration, schema, and policy integration', () => {
    it('exports expected names in tool-names sets', () => {
      expect(BINARY_INSPECT_TOOL_NAME).toBe('binary_inspect');
      expect(BINARY_INSPECT_DISPLAY_NAME).toBe('InspectBinary');
      expect(TOOLS_REQUIRING_NARROWING.has(BINARY_INSPECT_TOOL_NAME)).toBe(
        true,
      );
      expect(
        (ALL_BUILTIN_TOOL_NAMES as readonly string[]).includes(
          BINARY_INSPECT_TOOL_NAME,
        ),
      ).toBe(true);
      expect(
        (PLAN_MODE_TOOLS as readonly string[]).includes(
          BINARY_INSPECT_TOOL_NAME,
        ),
      ).toBe(true);
    });

    it('strips wait_for_previous for local Qwen models', () => {
      const qwenSchema = tool.getSchema('qwen3-32b');
      const geminiSchema = tool.getSchema('gemini-2.5-pro');
      const qwenProps = (
        qwenSchema.parametersJsonSchema as {
          properties: Record<string, unknown>;
        }
      ).properties;
      const geminiProps = (
        geminiSchema.parametersJsonSchema as {
          properties: Record<string, unknown>;
        }
      ).properties;

      expect(qwenProps['wait_for_previous']).toBeUndefined();
      expect(geminiProps['wait_for_previous']).toBeDefined();
    });

    it('is allowed by read-only.toml in both Default and Plan modes', async () => {
      const policiesDir = path.resolve(__dirname, '../policy/policies');
      const loaded = await loadPoliciesFromToml([policiesDir], () => 1);

      const defaultEngine = new PolicyEngine({
        rules: loaded.rules,
        approvalMode: ApprovalMode.DEFAULT,
      });
      const planEngine = new PolicyEngine({
        rules: loaded.rules,
        approvalMode: ApprovalMode.PLAN,
      });

      const defCheck = await defaultEngine.check(
        { name: BINARY_INSPECT_TOOL_NAME, args: { file_path: 'a.out' } },
        undefined,
      );
      const planCheck = await planEngine.check(
        { name: BINARY_INSPECT_TOOL_NAME, args: { file_path: 'a.out' } },
        undefined,
      );

      expect(defCheck.decision).toBe(PolicyDecision.ALLOW);
      expect(planCheck.decision).toBe(PolicyDecision.ALLOW);
    });
  });

  describe('security and parameter validation', () => {
    it('rejects paths outside workspace and symlink escapes', async () => {
      const outsideFile = path.join(outsideDir, 'secret.bin');
      await fsp.writeFile(outsideFile, buildSyntheticElf64());

      expect(() => tool.build({ file_path: outsideFile })).toThrow(
        /Path not in workspace/,
      );

      const linkPath = path.join(tempRootDir, 'escape-link.bin');
      await fsp.symlink(outsideFile, linkPath);
      expect(() => tool.build({ file_path: linkPath })).toThrow(
        /Path not in workspace/,
      );
    });

    it('rejects directories and reports missing files gracefully', async () => {
      const subDir = path.join(tempRootDir, 'subdir');
      await fsp.mkdir(subDir);

      const dirRes = await tool.buildAndExecute(
        { file_path: subDir },
        abortSignal,
      );
      expect(dirRes.error?.type).toBe(ToolErrorType.TARGET_IS_DIRECTORY);

      const missingRes = await tool.buildAndExecute(
        { file_path: 'does-not-exist.bin' },
        abortSignal,
      );
      expect(missingRes.error?.type).toBe(ToolErrorType.FILE_NOT_FOUND);
    });

    it('rejects invalid offsets and address ranges', () => {
      expect(() =>
        tool.build({ file_path: 'bin', offset: '0xZZ' }),
      ).toThrow(/offset/);
      expect(() =>
        tool.build({ file_path: 'bin', start_address: 'not-an-addr' }),
      ).toThrow(/Invalid address/);
      expect(() =>
        tool.build({
          file_path: 'bin',
          start_address: '0x2000',
          end_address: '0x1000',
        }),
      ).toThrow(/end_address/);
    });

    it('handles shell metacharacters in filename safely without injection', async () => {
      const marker = path.join(tempRootDir, 'pwned');
      const weirdName = 'evil;touch pwned;.bin';
      const fullWeirdPath = path.join(tempRootDir, weirdName);
      await fsp.writeFile(fullWeirdPath, buildSyntheticElf64());

      const res = await tool.buildAndExecute(
        { file_path: weirdName, mode: 'summary' },
        abortSignal,
      );
      expect(res.error).toBeUndefined();
      expect(String(res.llmContent)).toContain('ELF64');
      expect(fs.existsSync(marker)).toBe(false);
    });
  });

  describe('ELF64 inspection (summary, mitigations, sections, symbols)', () => {
    it('reports summary and hardened mitigations accurately', async () => {
      const elfPath = path.join(tempRootDir, 'hardened.elf');
      await fsp.writeFile(elfPath, buildSyntheticElf64());

      const sumRes = await tool.buildAndExecute(
        { file_path: 'hardened.elf' },
        abortSignal,
      );
      expect(sumRes.error).toBeUndefined();
      const sumText = String(sumRes.llmContent);
      expect(sumText).toContain('ELF64 (Little-Endian)');
      expect(sumText).toContain('x86_64');
      expect(sumText).toContain('SHA-256:');
      expect(sumText).toContain('libc.so.6');
      expect(sumText).toContain('Full RELRO');
      expect(sumText).toContain('Found (__stack_chk_fail)');
      expect(sumText).toContain('NX (No-Execute): Enabled');
      expect(sumText).toContain('PIE enabled');
      expect(sumText).toContain('1 _chk symbol(s) (__printf_chk)');
      expect(sumText).toContain('RWX Segments: None');
      expect(sumText).toContain('RUNPATH=$ORIGIN/lib [WARNING');
      expect(sumText).toContain('Not stripped');
    });

    it('detects insecure ELF64 binaries (RWX, exec stack, no RELRO, no canary, stripped)', async () => {
      const elfPath = path.join(tempRootDir, 'insecure.elf');
      await fsp.writeFile(
        elfPath,
        buildSyntheticElf64({
          fullRelro: false,
          rwxSegment: true,
          execStack: true,
          includeCanaryAndFortify: false,
          stripped: true,
        }),
      );

      const mitRes = await tool.buildAndExecute(
        { file_path: elfPath, mode: 'mitigations' },
        abortSignal,
      );
      expect(mitRes.error).toBeUndefined();
      const text = String(mitRes.llmContent);
      expect(text).toContain('Partial RELRO');
      expect(text).toContain('Stack Canary: Not found');
      expect(text).toContain('Disabled (executable stack!)');
      expect(text).toContain('RWX Segments: FOUND');
      expect(text).toContain('Stripped (no .symtab');
    });

    it('lists and filters ELF sections and symbols', async () => {
      const elfPath = path.join(tempRootDir, 'sample.elf');
      await fsp.writeFile(elfPath, buildSyntheticElf64());

      const secRes = await tool.buildAndExecute(
        { file_path: elfPath, mode: 'sections', filter: 'dyn' },
        abortSignal,
      );
      expect(secRes.error).toBeUndefined();
      const secText = String(secRes.llmContent);
      expect(secText).toContain('.dynamic');
      expect(secText).toContain('.dynsym');
      expect(secText).not.toContain('| .text |');

      const symRes = await tool.buildAndExecute(
        { file_path: elfPath, mode: 'symbols', filter: 'internal|main', limit: 10 },
        abortSignal,
      );
      expect(symRes.error).toBeUndefined();
      const symText = String(symRes.llmContent);
      expect(symText).toContain('main');
      expect(symText).toContain('internal_helper');
      expect(symText).not.toContain('__stack_chk_fail');
    });
  });

  describe('PE32+ inspection (summary, mitigations, sections, symbols)', () => {
    it('parses hardened PE32+ headers, mitigations, exports, and imports', async () => {
      const pePath = path.join(tempRootDir, 'hardened.exe');
      await fsp.writeFile(pePath, buildSyntheticPe64());

      const mitRes = await tool.buildAndExecute(
        { file_path: 'hardened.exe', mode: 'mitigations' },
        abortSignal,
      );
      expect(mitRes.error).toBeUndefined();
      const mitText = String(mitRes.llmContent);
      expect(mitText).toContain('PE32+');
      expect(mitText).toContain('x64 (AMD64)');
      expect(mitText).toContain('ASLR (DYNAMIC_BASE): Enabled');
      expect(mitText).toContain('High Entropy VA (64-bit ASLR): Enabled');
      expect(mitText).toContain('DEP / NX (NX_COMPAT): Enabled');
      expect(mitText).toContain('Control Flow Guard (GUARD_CF): Enabled');
      expect(mitText).toContain('GS Stack Cookie (Load Config): Enabled (SecurityCookie=0x140003000)');
      expect(mitText).toContain('RWX Sections: None');

      const secRes = await tool.buildAndExecute(
        { file_path: 'hardened.exe', mode: 'sections' },
        abortSignal,
      );
      expect(secRes.error).toBeUndefined();
      expect(String(secRes.llmContent)).toContain('.text');
      expect(String(secRes.llmContent)).toContain('.rdata');

      const symRes = await tool.buildAndExecute(
        { file_path: 'hardened.exe', mode: 'symbols' },
        abortSignal,
      );
      expect(symRes.error).toBeUndefined();
      const symText = String(symRes.llmContent);
      expect(symText).toContain('ExportedFunc');
      expect(symText).toContain('KERNEL32.dll');
      expect(symText).toContain('VirtualAlloc');
    });

    it('detects RWX sections and disabled ASLR/DEP in PE32+', async () => {
      const pePath = path.join(tempRootDir, 'vuln.exe');
      await fsp.writeFile(
        pePath,
        buildSyntheticPe64({ rwxText: true, disableDepAndAslr: true }),
      );

      const mitRes = await tool.buildAndExecute(
        { file_path: pePath, mode: 'mitigations' },
        abortSignal,
      );
      expect(mitRes.error).toBeUndefined();
      const text = String(mitRes.llmContent);
      expect(text).toContain('ASLR (DYNAMIC_BASE): Disabled');
      expect(text).toContain('DEP / NX (NX_COMPAT): Disabled');
      expect(text).toContain('RWX Sections: FOUND (.text');
    });
  });

  describe('strings and hexdump modes', () => {
    it('extracts ASCII and UTF-16LE strings with offset, filter, and min_length', async () => {
      const blob = Buffer.alloc(128, 0);
      blob.write('hello_ascii_world\0', 0x04, 'ascii');
      blob.write('ab\0', 0x20, 'ascii'); // shorter than default min_length=4
      blob.write('secret_utf16_key\0', 0x30, 'utf16le');

      const blobPath = path.join(tempRootDir, 'strings.bin');
      await fsp.writeFile(blobPath, blob);

      const res = await tool.buildAndExecute(
        { file_path: blobPath, mode: 'strings' },
        abortSignal,
      );
      expect(res.error).toBeUndefined();
      const text = String(res.llmContent);
      expect(text).toContain('0x00000004: [ascii] hello_ascii_world');
      expect(text).toContain('0x00000030: [utf16le] secret_utf16_key');
      expect(text).not.toContain('ab');

      const filtered = await tool.buildAndExecute(
        {
          file_path: blobPath,
          mode: 'strings',
          offset: '0x10',
          filter: 'utf16',
        },
        abortSignal,
      );
      expect(filtered.error).toBeUndefined();
      expect(String(filtered.llmContent)).toContain('secret_utf16_key');
      expect(String(filtered.llmContent)).not.toContain('hello_ascii_world');
    });

    it('produces canonical xxd-style hexdump with hex offset', async () => {
      const data = Buffer.from(
        '\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00ABCDEFGH01234567',
        'latin1',
      );
      const binPath = path.join(tempRootDir, 'dump.bin');
      await fsp.writeFile(binPath, data);

      const res = await tool.buildAndExecute(
        { file_path: binPath, mode: 'hexdump', offset: '0x00', length: 16 },
        abortSignal,
      );
      expect(res.error).toBeUndefined();
      const text = String(res.llmContent);
      expect(text).toContain(
        '00000000: 7f45 4c46 0201 0100 0000 0000 0000 0000  .ELF............',
      );
      expect(text).toContain('Continue with `offset: "0x10"`');

      const res2 = await tool.buildAndExecute(
        { file_path: binPath, mode: 'hexdump', offset: '0x10', length: 16 },
        abortSignal,
      );
      expect(res2.error).toBeUndefined();
      expect(String(res2.llmContent)).toContain(
        '00000010: 4142 4344 4546 4748 3031 3233 3435 3637  ABCDEFGH01234567',
      );
    });

    it('truncates long strings at 200 chars and supports strings pagination', async () => {
      const longStr = 'A'.repeat(250);
      const buf = Buffer.concat([
        Buffer.from('str_one\0', 'ascii'),
        Buffer.from('str_two\0', 'ascii'),
        Buffer.from(longStr + '\0', 'ascii'),
      ]);
      const p = path.join(tempRootDir, 'longstr.bin');
      await fsp.writeFile(p, buf);

      const page1 = await tool.buildAndExecute(
        { file_path: p, mode: 'strings', limit: 2 },
        abortSignal,
      );
      expect(page1.error).toBeUndefined();
      const text1 = String(page1.llmContent);
      expect(text1).toContain('str_one');
      expect(text1).toContain('str_two');
      expect(text1).toContain('Output capped at 2 string(s)');
      const offMatch = /offset: "(0x[0-9a-fA-F]+)"/.exec(text1);
      expect(offMatch).not.toBeNull();

      const page2 = await tool.buildAndExecute(
        { file_path: p, mode: 'strings', offset: offMatch![1], limit: 5 },
        abortSignal,
      );
      expect(page2.error).toBeUndefined();
      const text2 = String(page2.llmContent);
      expect(text2).toContain('A'.repeat(200) + '...');
      expect(text2).not.toContain('A'.repeat(201));
    });
  });

  describe('additional formats (ELF32 BE, section-stripped ELF64, PE32, Mach-O 64, raw)', () => {
    it('parses ELF32 Big-Endian and section-stripped ELF64 via PT_DYNAMIC', async () => {
      // ELF32 Big-Endian (MIPS, ET_EXEC)
      const elf32 = Buffer.alloc(0x200, 0);
      elf32[0] = 0x7f;
      elf32[1] = 0x45;
      elf32[2] = 0x4c;
      elf32[3] = 0x46;
      elf32[4] = 1; // ELF32
      elf32[5] = 2; // MSB (Big-Endian)
      elf32[6] = 1;
      elf32.writeUInt16BE(2, 0x10); // ET_EXEC
      elf32.writeUInt16BE(8, 0x12); // EM_MIPS
      elf32.writeUInt32BE(0x00400100, 0x18); // e_entry
      elf32.writeUInt32BE(52, 0x1c); // e_phoff
      elf32.writeUInt16BE(52, 0x28);
      elf32.writeUInt16BE(32, 0x2a);
      elf32.writeUInt16BE(1, 0x2c); // 1 phdr
      // Phdr 0: PT_GNU_STACK (R|W)
      elf32.writeUInt32BE(0x6474e551, 52);
      elf32.writeUInt32BE(6, 52 + 0x18);

      const elf32Path = path.join(tempRootDir, 'mips32be.elf');
      await fsp.writeFile(elf32Path, elf32);
      const res32 = await tool.buildAndExecute(
        { file_path: elf32Path, mode: 'mitigations' },
        abortSignal,
      );
      expect(res32.error).toBeUndefined();
      const t32 = String(res32.llmContent);
      expect(t32).toContain('ELF32 (Big-Endian)');
      expect(t32).toContain('MIPS');
      expect(t32).toContain('No PIE (fixed base)');
      expect(t32).toContain('NX (No-Execute): Enabled');

      // Section-stripped ELF64 (e_shoff = 0, resolves DT_NEEDED via PT_LOAD + PT_DYNAMIC)
      const stripped64 = buildSyntheticElf64();
      stripped64.writeBigUInt64LE(0n, 0x28); // wipe e_shoff
      stripped64.writeUInt16LE(0, 0x3c); // wipe e_shnum
      const strippedPath = path.join(tempRootDir, 'no_shdr.elf');
      await fsp.writeFile(strippedPath, stripped64);
      const sumStripped = await tool.buildAndExecute(
        { file_path: strippedPath, mode: 'summary' },
        abortSignal,
      );
      expect(sumStripped.error).toBeUndefined();
      const sumText = String(sumStripped.llmContent);
      expect(sumText).toContain('libc.so.6');
      expect(sumText).toContain('Full RELRO');
    });

    it('parses 32-bit PE32, Mach-O 64, and unknown raw binaries cleanly', async () => {
      // 32-bit PE32 with Load Config SecurityCookie at offset 60
      const pe32 = Buffer.alloc(0x800, 0);
      pe32.write('MZ', 0, 'ascii');
      pe32.writeUInt32LE(0x80, 0x3c);
      pe32.write('PE\0\0', 0x80, 'ascii');
      pe32.writeUInt16LE(0x014c, 0x84); // i386
      pe32.writeUInt16LE(1, 0x86); // 1 section
      pe32.writeUInt16LE(224, 0x94); // Optional header size
      pe32.writeUInt16LE(0x0102, 0x96);
      const opt = 0x98;
      pe32.writeUInt16LE(0x010b, opt); // PE32
      pe32.writeUInt32LE(0x1000, opt + 16);
      pe32.writeUInt32LE(0x00400000, opt + 28); // ImageBase
      pe32.writeUInt32LE(0x400, opt + 60); // SizeOfHeaders
      pe32.writeUInt16LE(2, opt + 68); // Windows GUI
      pe32.writeUInt16LE(0x0140, opt + 70); // DYNAMIC_BASE | NX_COMPAT
      pe32.writeUInt32LE(16, opt + 92); // NumberOfRvaAndSizes
      pe32.writeUInt32LE(0x1000, opt + 96 + 80); // Load Config RVA
      pe32.writeUInt32LE(0x60, opt + 96 + 84);
      const secOff = opt + 224;
      pe32.write('.rdata', secOff, 'ascii');
      pe32.writeUInt32LE(0x200, secOff + 8);
      pe32.writeUInt32LE(0x1000, secOff + 12);
      pe32.writeUInt32LE(0x200, secOff + 16);
      pe32.writeUInt32LE(0x400, secOff + 20);
      pe32.writeUInt32LE(0x40000040, secOff + 36);
      pe32.writeUInt32LE(0x60, 0x400); // LoadConfig Size
      pe32.writeUInt32LE(0x00402000, 0x400 + 60); // SecurityCookie

      const pe32Path = path.join(tempRootDir, 'app32.exe');
      await fsp.writeFile(pe32Path, pe32);
      const peRes = await tool.buildAndExecute(
        { file_path: pe32Path, mode: 'mitigations' },
        abortSignal,
      );
      expect(peRes.error).toBeUndefined();
      const peText = String(peRes.llmContent);
      expect(peText).toContain('PE32 (Executable)');
      expect(peText).toContain('x86 (i386)');
      expect(peText).toContain('N/A (32-bit PE32)');
      expect(peText).toContain('SecurityCookie=0x402000');

      // Mach-O 64 Little-Endian with 1 LC_SEGMENT_64
      const macho = Buffer.alloc(128, 0);
      macho.writeUInt32LE(0xfeedfacf, 0); // MH_MAGIC_64 (LE bytes: cf fa ed fe)
      macho.writeInt32LE(0x0100000c, 4); // ARM64
      macho.writeUInt32LE(2, 12); // MH_EXECUTE
      macho.writeUInt32LE(1, 16); // ncmds = 1
      macho.writeUInt32LE(72, 20); // sizeofcmds
      macho.writeUInt32LE(0x200000, 24); // MH_PIE
      macho.writeUInt32LE(0x19, 32); // LC_SEGMENT_64
      macho.writeUInt32LE(72, 36);
      macho.write('__TEXT\0', 40, 'ascii');
      macho.writeBigUInt64LE(0x100000000n, 56);
      macho.writeBigUInt64LE(0x4000n, 64);
      macho.writeUInt32LE(5, 92); // initprot R-X

      const machoPath = path.join(tempRootDir, 'mac_arm64');
      await fsp.writeFile(machoPath, macho);
      const machoMit = await tool.buildAndExecute(
        { file_path: machoPath, mode: 'mitigations' },
        abortSignal,
      );
      expect(machoMit.error).toBeUndefined();
      expect(String(machoMit.llmContent)).toContain('Mach-O 64');
      expect(String(machoMit.llmContent)).toContain('ARM64');
      expect(String(machoMit.llmContent)).toContain('PIE (MH_PIE): Enabled');

      const machoSec = await tool.buildAndExecute(
        { file_path: machoPath, mode: 'sections' },
        abortSignal,
      );
      expect(machoSec.error).toBeUndefined();
      expect(String(machoSec.llmContent)).toContain('__TEXT');

      // Unknown raw binary & empty file
      const rawPath = path.join(tempRootDir, 'blob.raw');
      await fsp.writeFile(rawPath, Buffer.from([0xde, 0xad, 0xbe, 0xef]));
      const rawRes = await tool.buildAndExecute(
        { file_path: rawPath, mode: 'summary' },
        abortSignal,
      );
      expect(rawRes.error).toBeUndefined();
      expect(String(rawRes.llmContent)).toContain('de ad be ef');
    });
  });

  describe.runIf(process.platform === 'linux' && fs.existsSync('/bin/sh'))(
    'disasm mode on Linux system binary',
    () => {
      it('disassembles symbol, bounded address range with truncation continuation, and entry point', async () => {
        const localSh = path.join(tempRootDir, 'sh_copy');
        await fsp.copyFile('/bin/sh', localSh);

        const symRes = await tool.buildAndExecute(
          { file_path: 'sh_copy', mode: 'disasm', symbol: 'main', limit: 25 },
          abortSignal,
        );
        expect(symRes.error).toBeUndefined();
        const symText = String(symRes.llmContent);
        expect(symText).toContain('<main>:');
        expect(symText).toContain('Truncated at 25');
        expect(symText).toContain('Continue with `start_address: "0x');

        const nextMatch = /start_address: "(0x[0-9a-fA-F]+)"/.exec(symText);
        expect(nextMatch).not.toBeNull();
        const nextAddr = nextMatch![1];

        const rangeRes = await tool.buildAndExecute(
          {
            file_path: 'sh_copy',
            mode: 'disasm',
            start_address: nextAddr,
            limit: 15,
          },
          abortSignal,
        );
        expect(rangeRes.error).toBeUndefined();
        expect(String(rangeRes.llmContent)).toContain('```asm');

        const entryRes = await tool.buildAndExecute(
          { file_path: 'sh_copy', mode: 'disasm', limit: 20 } as BinaryInspectParams,
          abortSignal,
        );
        expect(entryRes.error).toBeUndefined();
        expect(String(entryRes.llmContent)).toContain('entry point');

        const undRes = await tool.buildAndExecute(
          { file_path: 'sh_copy', mode: 'disasm', symbol: 'abort' },
          abortSignal,
        );
        expect(undRes.error).toBeUndefined();
        expect(String(undRes.llmContent)).toContain('undefined external import');
      });
    },
  );
});
