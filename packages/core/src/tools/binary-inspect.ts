/**
 * @license
 * Copyright 2026 Google LLC
 * SPDX-License-Identifier: Apache-2.0
 */

import * as crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import * as fs from 'node:fs';
import * as fsp from 'node:fs/promises';
import * as path from 'node:path';
import { promisify } from 'node:util';
import type { Config } from '../config/config.js';
import type { MessageBus } from '../confirmation-bus/message-bus.js';
import { SafeRegExp } from '../policy/safe-regex.js';
import { buildFilePathArgsPattern } from '../policy/utils.js';
import { isNodeError } from '../utils/errors.js';
import { resolveActiveWorkspaceDir } from '../utils/pathCorrector.js';
import {
  makeRelative,
  resolveDefensiveToolPath,
  resolveToRealPath,
  shortenPath,
} from '../utils/paths.js';
import {
  BINARY_INSPECT_DISPLAY_NAME,
  BINARY_INSPECT_TOOL_NAME,
} from './tool-names.js';
import { ToolErrorType } from './tool-error.js';
import {
  BaseDeclarativeTool,
  BaseToolInvocation,
  Kind,
  type ExecuteOptions,
  type PolicyUpdateOptions,
  type ToolConfirmationOutcome,
  type ToolInvocation,
  type ToolLocation,
  type ToolResult,
} from './tools.js';

const execFileAsync = promisify(execFile);

export type BinaryInspectMode =
  | 'summary'
  | 'mitigations'
  | 'sections'
  | 'symbols'
  | 'disasm'
  | 'strings'
  | 'hexdump';

const VALID_MODES = new Set<BinaryInspectMode>([
  'summary',
  'mitigations',
  'sections',
  'symbols',
  'disasm',
  'strings',
  'hexdump',
]);

export interface BinaryInspectParams {
  file_path: string;
  mode?: BinaryInspectMode;
  symbol?: string;
  start_address?: string;
  end_address?: string;
  offset?: string | number;
  length?: number;
  filter?: string;
  min_length?: number;
  limit?: number;
}

const MAX_HASH_FILE_SIZE = 128 * 1024 * 1024;
const MAX_STRINGS_SCAN_BYTES = 64 * 1024 * 1024;
const MAX_TABLE_READ_BYTES = 32 * 1024 * 1024;
const STRINGS_CHUNK_BYTES = 64 * 1024;
const MAX_STRING_DISPLAY_CHARS = 200;
const MAX_ELF_PHDRS = 4096;
const MAX_ELF_SHDRS = 16384;
const MAX_ELF_SYMBOLS = 200_000;
const MAX_PE_SECTIONS = 256;
const MAX_PE_SYMBOLS = 65536;
const MAX_MACHO_CMDS = 4096;
const DEFAULT_HEXDUMP_LENGTH = 256;
const MAX_HEXDUMP_LENGTH = 8192;
const DEFAULT_STRINGS_MIN_LENGTH = 4;
const MIN_STRINGS_MIN_LENGTH = 2;
const MAX_STRINGS_MIN_LENGTH = 128;
const DEFAULT_LIST_LIMIT = 100;
const MAX_LIST_LIMIT = 500;
const DEFAULT_DISASM_LIMIT = 150;
const MAX_DISASM_LIMIT = 600;
const EXEC_TIMEOUT_MS = 15_000;
const EXEC_MAX_BUFFER = 8 * 1024 * 1024;

const BINARY_INSPECT_DESCRIPTION =
  'Inspect binary executables, libraries, object files, and raw blobs safely (read-only) with bounded output. Supports format/header summary, ELF/PE security mitigations (checksec), sections/segments, symbols (imports/exports), bounded disassembly (objdump), ASCII/UTF-16LE strings, and hexdump.';

const BINARY_INSPECT_SCHEMA = {
  type: 'object',
  properties: {
    file_path: {
      type: 'string',
      description: 'Path to the binary or file to inspect.',
    },
    mode: {
      type: 'string',
      enum: [
        'summary',
        'mitigations',
        'sections',
        'symbols',
        'disasm',
        'strings',
        'hexdump',
      ],
      description:
        "Inspection mode (default: 'summary'). Modes: 'summary', 'mitigations', 'sections', 'symbols', 'disasm', 'strings', 'hexdump'.",
    },
    symbol: {
      type: 'string',
      description: "Function or symbol name for mode 'disasm'.",
    },
    start_address: {
      type: 'string',
      description:
        "Start virtual address (e.g. '0x401000') for mode 'disasm'.",
    },
    end_address: {
      type: 'string',
      description: "Stop virtual address (e.g. '0x401100') for mode 'disasm'.",
    },
    offset: {
      type: 'string',
      description:
        "Byte offset (decimal or '0x...' hex string, default '0') for mode 'hexdump' or 'strings'.",
    },
    length: {
      type: 'integer',
      minimum: 1,
      maximum: MAX_HEXDUMP_LENGTH,
      description: `Byte count for mode 'hexdump' (default ${DEFAULT_HEXDUMP_LENGTH}, max ${MAX_HEXDUMP_LENGTH}).`,
    },
    filter: {
      type: 'string',
      description:
        "Case-insensitive substring or regex filter for 'symbols', 'strings', or 'sections'.",
    },
    min_length: {
      type: 'integer',
      minimum: MIN_STRINGS_MIN_LENGTH,
      maximum: MAX_STRINGS_MIN_LENGTH,
      description: `Minimum printable string length for mode 'strings' (default ${DEFAULT_STRINGS_MIN_LENGTH}, range ${MIN_STRINGS_MIN_LENGTH}-${MAX_STRINGS_MIN_LENGTH}).`,
    },
    limit: {
      type: 'integer',
      minimum: 1,
      maximum: MAX_DISASM_LIMIT,
      description: `Max items/lines for 'symbols', 'strings' (default ${DEFAULT_LIST_LIMIT}, max ${MAX_LIST_LIMIT}), or 'disasm' (default ${DEFAULT_DISASM_LIMIT}, max ${MAX_DISASM_LIMIT}).`,
    },
  },
  required: ['file_path'],
};

// --- Parsing & Utility Helpers ---

type ParseResult<T> = { ok: true; value: T } | { ok: false; error: string };

function parseByteOffset(raw: string | number | undefined): ParseResult<number> {
  if (raw === undefined) {
    return { ok: true, value: 0 };
  }
  if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw) || raw < 0) {
      return {
        ok: false,
        error: "'offset' must be a non-negative safe integer.",
      };
    }
    return { ok: true, value: raw };
  }
  const trimmed = raw.trim();
  if (!/^(?:0x[0-9a-fA-F]+|\d+)$/.test(trimmed)) {
    return {
      ok: false,
      error: "'offset' must be a non-negative decimal or '0x...' hex integer.",
    };
  }
  const parsed = BigInt(trimmed);
  if (parsed > BigInt(Number.MAX_SAFE_INTEGER)) {
    return {
      ok: false,
      error: "'offset' exceeds maximum safe file offset.",
    };
  }
  return { ok: true, value: Number(parsed) };
}

function parseAddress(raw: string): ParseResult<bigint> {
  const trimmed = raw.trim();
  if (!/^(?:0x[0-9a-fA-F]+|\d+)$/.test(trimmed)) {
    return {
      ok: false,
      error: `Invalid address '${raw}'. Expected hex ('0x...') or decimal non-negative integer.`,
    };
  }
  return { ok: true, value: BigInt(trimmed) };
}

function compileFilterMatcher(
  filter?: string,
): (candidate: string) => boolean {
  if (!filter || filter.length === 0) {
    return () => true;
  }
  try {
    const regex = SafeRegExp.compile(`(?i)(?:${filter})`);
    return (candidate: string) => regex.test(candidate);
  } catch {
    const needle = filter.toLowerCase();
    return (candidate: string) => candidate.toLowerCase().includes(needle);
  }
}

function formatHex(val: number | bigint, padWidth: number = 0): string {
  const hex = val.toString(16);
  return '0x' + (padWidth > 0 ? hex.padStart(padWidth, '0') : hex);
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${bytes} B (${(bytes / 1024).toFixed(1)} KiB)`;
  }
  return `${bytes} B (${(bytes / (1024 * 1024)).toFixed(2)} MiB)`;
}

function resolveInspectPath(config: Config, rawFilePath: string): string {
  const targetDir = resolveActiveWorkspaceDir(config, rawFilePath);
  const sanitizedPath = resolveDefensiveToolPath(rawFilePath, targetDir);
  return resolveToRealPath(path.resolve(targetDir, sanitizedPath));
}

async function readExactRange(
  fh: fsp.FileHandle,
  fileSize: number,
  offset: number,
  length: number,
  maxBytes: number = MAX_TABLE_READ_BYTES,
): Promise<Buffer> {
  if (
    !Number.isSafeInteger(offset) ||
    !Number.isSafeInteger(length) ||
    offset < 0 ||
    length <= 0 ||
    offset >= fileSize
  ) {
    return Buffer.alloc(0);
  }
  const toRead = Math.min(length, fileSize - offset, maxBytes);
  const buf = Buffer.allocUnsafe(toRead);
  let totalRead = 0;
  while (totalRead < toRead) {
    const { bytesRead } = await fh.read(
      buf,
      totalRead,
      toRead - totalRead,
      offset + totalRead,
    );
    if (bytesRead === 0) {
      break;
    }
    totalRead += bytesRead;
  }
  return totalRead === toRead ? buf : buf.subarray(0, totalRead);
}

async function computeSha256(
  filePath: string,
  fileSize: number,
  abortSignal: AbortSignal,
): Promise<string> {
  if (fileSize > MAX_HASH_FILE_SIZE) {
    return `(skipped: file exceeds ${formatBytes(MAX_HASH_FILE_SIZE)})`;
  }
  return new Promise<string>((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(filePath);
    const onAbort = () => {
      stream.destroy(new Error('Aborted'));
    };
    if (abortSignal.aborted) {
      stream.destroy(new Error('Aborted'));
      reject(new Error('Aborted'));
      return;
    }
    abortSignal.addEventListener('abort', onAbort, { once: true });
    stream.on('data', (chunk) => {
      hash.update(chunk);
    });
    stream.on('error', (err) => {
      abortSignal.removeEventListener('abort', onAbort);
      reject(err);
    });
    stream.on('end', () => {
      abortSignal.removeEventListener('abort', onAbort);
      resolve(hash.digest('hex'));
    });
  });
}

// --- Endian Buffer Reader ---

interface EndianReader {
  u8(off: number): number;
  u16(off: number): number;
  u32(off: number): number;
  u64(off: number): bigint;
}

function createReader(buf: Buffer, littleEndian: boolean): EndianReader {
  return {
    u8: (off: number) => buf.readUInt8(off),
    u16: (off: number) =>
      littleEndian ? buf.readUInt16LE(off) : buf.readUInt16BE(off),
    u32: (off: number) =>
      littleEndian ? buf.readUInt32LE(off) : buf.readUInt32BE(off),
    u64: (off: number) =>
      littleEndian ? buf.readBigUInt64LE(off) : buf.readBigUInt64BE(off),
  };
}

function readCString(buf: Buffer, offset: number, maxLen = 4096): string {
  if (offset < 0 || offset >= buf.length) {
    return '';
  }
  const limit = Math.min(buf.length, offset + maxLen);
  let end = offset;
  while (end < limit && buf[end] !== 0) {
    end++;
  }
  return buf.subarray(offset, end).toString('utf8');
}

function safeBigIntOffset(
  val: bigint,
  fileSize: number,
): number | null {
  if (val < 0n || val > BigInt(fileSize)) {
    return null;
  }
  return Number(val);
}

function safeBigIntClampedSize(val: bigint, maxSize: number): number {
  if (val <= 0n) {
    return 0;
  }
  return val > BigInt(maxSize) ? maxSize : Number(val);
}

// --- ELF32 / ELF64 Parser ---

const PT_LOAD = 1;
const PT_DYNAMIC = 2;
const PT_INTERP = 3;
const PT_NOTE = 4;
const PT_PHDR = 6;
const PT_TLS = 7;
const PT_GNU_EH_FRAME = 0x6474e550;
const PT_GNU_STACK = 0x6474e551;
const PT_GNU_RELRO = 0x6474e552;
const PT_GNU_PROPERTY = 0x6474e553;

const SHT_NULL = 0;
const SHT_PROGBITS = 1;
const SHT_SYMTAB = 2;
const SHT_STRTAB = 3;
const SHT_RELA = 4;
const SHT_HASH = 5;
const SHT_DYNAMIC = 6;
const SHT_NOTE = 7;
const SHT_NOBITS = 8;
const SHT_REL = 9;
const SHT_DYNSYM = 11;
const SHT_INIT_ARRAY = 14;
const SHT_FINI_ARRAY = 15;
const SHT_GNU_HASH = 0x6ffffff6;
const SHT_GNU_VERNEED = 0x6ffffffe;
const SHT_GNU_VERSYM = 0x6fffffff;

const DT_NULL = 0n;
const DT_NEEDED = 1n;
const DT_STRTAB = 5n;
const DT_STRSZ = 10n;
const DT_RPATH = 15n;
const DT_BIND_NOW = 24n;
const DT_RUNPATH = 29n;
const DT_FLAGS = 30n;
const DT_FLAGS_1 = 0x6ffffffbn;

const DF_BIND_NOW = 0x8n;
const DF_1_NOW = 0x1n;
const DF_1_PIE = 0x08000000n;

interface ElfPhdr {
  type: number;
  typeName: string;
  flags: number;
  offset: bigint;
  vaddr: bigint;
  paddr: bigint;
  filesz: bigint;
  memsz: bigint;
  align: bigint;
}

interface ElfShdr {
  index: number;
  name: string;
  nameOffset: number;
  type: number;
  typeName: string;
  flags: bigint;
  addr: bigint;
  offset: bigint;
  size: bigint;
  link: number;
  info: number;
  addralign: bigint;
  entsize: bigint;
}

interface ElfSymbol {
  name: string;
  value: bigint;
  size: bigint;
  bind: string;
  type: string;
  section: string;
  table: string;
}

interface ElfDynamicInfo {
  needed: string[];
  rpath: string[];
  runpath: string[];
  hasBindNow: boolean;
  flags: bigint;
  flags1: bigint;
}

interface ElfInfo {
  format: 'ELF32' | 'ELF64';
  is64: boolean;
  littleEndian: boolean;
  endianness: 'Little-Endian' | 'Big-Endian';
  machineId: number;
  machine: string;
  isX86: boolean;
  typeId: number;
  type: string;
  entry: bigint;
  interpreter: string | null;
  phdrs: ElfPhdr[];
  shdrs: ElfShdr[];
  dynamic: ElfDynamicInfo;
  symbols: ElfSymbol[];
  hasSymtab: boolean;
  dynsymCount: number;
  symtabCount: number;
  debugSections: string[];
}

function getElfMachineName(machine: number): { name: string; isX86: boolean } {
  switch (machine) {
    case 3:
      return { name: 'x86 (i386)', isX86: true };
    case 8:
      return { name: 'MIPS', isX86: false };
    case 20:
      return { name: 'PowerPC', isX86: false };
    case 21:
      return { name: 'PowerPC64', isX86: false };
    case 40:
      return { name: 'ARM', isX86: false };
    case 62:
      return { name: 'x86_64', isX86: true };
    case 183:
      return { name: 'AArch64', isX86: false };
    case 243:
      return { name: 'RISC-V', isX86: false };
    case 247:
      return { name: 'eBPF', isX86: false };
    case 258:
      return { name: 'LoongArch', isX86: false };
    default:
      return { name: `Unknown (${formatHex(machine)})`, isX86: false };
  }
}

function getElfTypeName(type: number): string {
  switch (type) {
    case 0:
      return 'NONE';
    case 1:
      return 'REL (Relocatable)';
    case 2:
      return 'EXEC (Executable)';
    case 3:
      return 'DYN (Shared / PIE)';
    case 4:
      return 'CORE';
    default:
      return `Unknown (${formatHex(type)})`;
  }
}

function getElfPhdrTypeName(type: number): string {
  switch (type) {
    case 0:
      return 'NULL';
    case PT_LOAD:
      return 'LOAD';
    case PT_DYNAMIC:
      return 'DYNAMIC';
    case PT_INTERP:
      return 'INTERP';
    case PT_NOTE:
      return 'NOTE';
    case 5:
      return 'SHLIB';
    case PT_PHDR:
      return 'PHDR';
    case PT_TLS:
      return 'TLS';
    case PT_GNU_EH_FRAME:
      return 'GNU_EH_FRAME';
    case PT_GNU_STACK:
      return 'GNU_STACK';
    case PT_GNU_RELRO:
      return 'GNU_RELRO';
    case PT_GNU_PROPERTY:
      return 'GNU_PROPERTY';
    default:
      return formatHex(type);
  }
}

function getElfShdrTypeName(type: number): string {
  switch (type) {
    case SHT_NULL:
      return 'NULL';
    case SHT_PROGBITS:
      return 'PROGBITS';
    case SHT_SYMTAB:
      return 'SYMTAB';
    case SHT_STRTAB:
      return 'STRTAB';
    case SHT_RELA:
      return 'RELA';
    case SHT_HASH:
      return 'HASH';
    case SHT_DYNAMIC:
      return 'DYNAMIC';
    case SHT_NOTE:
      return 'NOTE';
    case SHT_NOBITS:
      return 'NOBITS';
    case SHT_REL:
      return 'REL';
    case SHT_DYNSYM:
      return 'DYNSYM';
    case SHT_INIT_ARRAY:
      return 'INIT_ARRAY';
    case SHT_FINI_ARRAY:
      return 'FINI_ARRAY';
    case SHT_GNU_HASH:
      return 'GNU_HASH';
    case SHT_GNU_VERNEED:
      return 'VERNEED';
    case SHT_GNU_VERSYM:
      return 'VERSYM';
    default:
      return formatHex(type);
  }
}

function getElfSymBind(info: number): string {
  const bind = (info >> 4) & 0xf;
  switch (bind) {
    case 0:
      return 'LOCAL';
    case 1:
      return 'GLOBAL';
    case 2:
      return 'WEAK';
    case 10:
      return 'UNIQUE';
    default:
      return `BIND_${bind}`;
  }
}

function getElfSymType(info: number): string {
  const type = info & 0xf;
  switch (type) {
    case 0:
      return 'NOTYPE';
    case 1:
      return 'OBJECT';
    case 2:
      return 'FUNC';
    case 3:
      return 'SECTION';
    case 4:
      return 'FILE';
    case 5:
      return 'COMMON';
    case 6:
      return 'TLS';
    case 10:
      return 'IFUNC';
    default:
      return `TYPE_${type}`;
  }
}

function formatElfPhdrFlags(flags: number): string {
  return (
    (flags & 0x4 ? 'R' : '-') +
    (flags & 0x2 ? 'W' : '-') +
    (flags & 0x1 ? 'X' : '-')
  );
}

function formatElfShdrFlags(flags: bigint): string {
  const parts: string[] = [];
  if ((flags & 0x1n) !== 0n) parts.push('W');
  if ((flags & 0x2n) !== 0n) parts.push('A');
  if ((flags & 0x4n) !== 0n) parts.push('X');
  if ((flags & 0x400n) !== 0n) parts.push('T');
  return parts.length > 0 ? parts.join('') : '-';
}

function elfVaddrToFileOffset(
  phdrs: ElfPhdr[],
  vaddr: bigint,
  fileSize: number,
): number | null {
  for (const ph of phdrs) {
    if (ph.type !== PT_LOAD || ph.filesz === 0n) {
      continue;
    }
    if (vaddr >= ph.vaddr && vaddr < ph.vaddr + ph.filesz) {
      const off = ph.offset + (vaddr - ph.vaddr);
      return safeBigIntOffset(off, fileSize);
    }
  }
  return null;
}

async function parseElf(
  fh: fsp.FileHandle,
  fileSize: number,
  head: Buffer,
): Promise<ElfInfo | null> {
  if (head.length < 52) {
    return null;
  }
  const eiClass = head[4];
  const eiData = head[5];
  if ((eiClass !== 1 && eiClass !== 2) || (eiData !== 1 && eiData !== 2)) {
    return null;
  }
  const is64 = eiClass === 2;
  if (is64 && head.length < 64) {
    return null;
  }
  const littleEndian = eiData === 1;
  const r = createReader(head, littleEndian);

  const typeId = r.u16(0x10);
  const machineId = r.u16(0x12);
  const { name: machine, isX86 } = getElfMachineName(machineId);

  const entry = is64 ? r.u64(0x18) : BigInt(r.u32(0x18));
  const phoffBig = is64 ? r.u64(0x20) : BigInt(r.u32(0x1c));
  const shoffBig = is64 ? r.u64(0x28) : BigInt(r.u32(0x20));
  const phentsize = is64 ? r.u16(0x36) : r.u16(0x2a);
  let phnum = is64 ? r.u16(0x38) : r.u16(0x2c);
  const shentsize = is64 ? r.u16(0x3a) : r.u16(0x2e);
  let shnum = is64 ? r.u16(0x3c) : r.u16(0x30);
  let shstrndx = is64 ? r.u16(0x3e) : r.u16(0x32);

  const minShdrSize = is64 ? 64 : 40;
  const minPhdrSize = is64 ? 56 : 32;

  // Read section 0 header if extended counts are needed (SHN_XINDEX / PN_XNUM)
  const shoffNum = safeBigIntOffset(shoffBig, fileSize);
  if (
    shoffNum !== null &&
    shoffNum > 0 &&
    shentsize >= minShdrSize &&
    (shnum === 0 || shstrndx === 0xffff || phnum === 0xffff)
  ) {
    const s0Buf = await readExactRange(fh, fileSize, shoffNum, shentsize);
    if (s0Buf.length >= minShdrSize) {
      const s0r = createReader(s0Buf, littleEndian);
      if (shnum === 0) {
        const extShnum = is64 ? s0r.u64(0x20) : BigInt(s0r.u32(0x14));
        shnum =
          extShnum > BigInt(MAX_ELF_SHDRS) ? MAX_ELF_SHDRS : Number(extShnum);
      }
      if (shstrndx === 0xffff) {
        shstrndx = is64 ? s0r.u32(0x28) : s0r.u32(0x18);
      }
      if (phnum === 0xffff) {
        phnum = is64 ? s0r.u32(0x2c) : s0r.u32(0x1c);
      }
    }
  }

  // Parse Program Headers
  const phdrs: ElfPhdr[] = [];
  const phoffNum = safeBigIntOffset(phoffBig, fileSize);
  if (
    phoffNum !== null &&
    phoffNum > 0 &&
    phnum > 0 &&
    phentsize >= minPhdrSize
  ) {
    const cappedPhnum = Math.min(
      phnum,
      MAX_ELF_PHDRS,
      Math.floor((fileSize - phoffNum) / phentsize),
    );
    if (cappedPhnum > 0) {
      const phBuf = await readExactRange(
        fh,
        fileSize,
        phoffNum,
        cappedPhnum * phentsize,
      );
      const pr = createReader(phBuf, littleEndian);
      for (let i = 0; i < cappedPhnum; i++) {
        const base = i * phentsize;
        if (base + minPhdrSize > phBuf.length) {
          break;
        }
        const pType = pr.u32(base);
        const ph: ElfPhdr = is64
          ? {
              type: pType,
              typeName: getElfPhdrTypeName(pType),
              flags: pr.u32(base + 0x04),
              offset: pr.u64(base + 0x08),
              vaddr: pr.u64(base + 0x10),
              paddr: pr.u64(base + 0x18),
              filesz: pr.u64(base + 0x20),
              memsz: pr.u64(base + 0x28),
              align: pr.u64(base + 0x30),
            }
          : {
              type: pType,
              typeName: getElfPhdrTypeName(pType),
              offset: BigInt(pr.u32(base + 0x04)),
              vaddr: BigInt(pr.u32(base + 0x08)),
              paddr: BigInt(pr.u32(base + 0x0c)),
              filesz: BigInt(pr.u32(base + 0x10)),
              memsz: BigInt(pr.u32(base + 0x14)),
              flags: pr.u32(base + 0x18),
              align: BigInt(pr.u32(base + 0x1c)),
            };
        phdrs.push(ph);
      }
    }
  }

  // Parse Section Headers
  const shdrs: ElfShdr[] = [];
  if (
    shoffNum !== null &&
    shoffNum > 0 &&
    shnum > 0 &&
    shentsize >= minShdrSize
  ) {
    const cappedShnum = Math.min(
      shnum,
      MAX_ELF_SHDRS,
      Math.floor((fileSize - shoffNum) / shentsize),
    );
    if (cappedShnum > 0) {
      const shBuf = await readExactRange(
        fh,
        fileSize,
        shoffNum,
        cappedShnum * shentsize,
      );
      const sr = createReader(shBuf, littleEndian);
      for (let i = 0; i < cappedShnum; i++) {
        const base = i * shentsize;
        if (base + minShdrSize > shBuf.length) {
          break;
        }
        const shNameOff = sr.u32(base);
        const shType = sr.u32(base + 0x04);
        const sh: ElfShdr = is64
          ? {
              index: i,
              name: '',
              nameOffset: shNameOff,
              type: shType,
              typeName: getElfShdrTypeName(shType),
              flags: sr.u64(base + 0x08),
              addr: sr.u64(base + 0x10),
              offset: sr.u64(base + 0x18),
              size: sr.u64(base + 0x20),
              link: sr.u32(base + 0x28),
              info: sr.u32(base + 0x2c),
              addralign: sr.u64(base + 0x30),
              entsize: sr.u64(base + 0x38),
            }
          : {
              index: i,
              name: '',
              nameOffset: shNameOff,
              type: shType,
              typeName: getElfShdrTypeName(shType),
              flags: BigInt(sr.u32(base + 0x08)),
              addr: BigInt(sr.u32(base + 0x0c)),
              offset: BigInt(sr.u32(base + 0x10)),
              size: BigInt(sr.u32(base + 0x14)),
              link: sr.u32(base + 0x18),
              info: sr.u32(base + 0x1c),
              addralign: BigInt(sr.u32(base + 0x20)),
              entsize: BigInt(sr.u32(base + 0x24)),
            };
        shdrs.push(sh);
      }
    }
  }

  // Resolve section names from .shstrtab
  if (shstrndx < shdrs.length) {
    const strSec = shdrs[shstrndx];
    const strOff = safeBigIntOffset(strSec.offset, fileSize);
    const strSize = safeBigIntClampedSize(strSec.size, MAX_TABLE_READ_BYTES);
    if (strOff !== null && strSize > 0) {
      const shstrBuf = await readExactRange(fh, fileSize, strOff, strSize);
      for (const sec of shdrs) {
        sec.name = readCString(shstrBuf, sec.nameOffset);
      }
    }
  }

  // Parse PT_INTERP
  let interpreter: string | null = null;
  const interpPh = phdrs.find((p) => p.type === PT_INTERP);
  if (interpPh && interpPh.filesz > 0n && interpPh.filesz <= 4096n) {
    const off = safeBigIntOffset(interpPh.offset, fileSize);
    if (off !== null) {
      const interpBuf = await readExactRange(
        fh,
        fileSize,
        off,
        Number(interpPh.filesz),
      );
      interpreter = readCString(interpBuf, 0, interpBuf.length);
    }
  }

  // Parse .dynamic (section first, fallback to PT_DYNAMIC)
  const dynamic: ElfDynamicInfo = {
    needed: [],
    rpath: [],
    runpath: [],
    hasBindNow: false,
    flags: 0n,
    flags1: 0n,
  };

  let dynBuf: Buffer | null = null;
  let dynStrBuf: Buffer | null = null;
  const dynSec = shdrs.find((s) => s.type === SHT_DYNAMIC);
  if (dynSec) {
    const dynOff = safeBigIntOffset(dynSec.offset, fileSize);
    const dynLen = safeBigIntClampedSize(dynSec.size, MAX_TABLE_READ_BYTES);
    if (dynOff !== null && dynLen > 0) {
      dynBuf = await readExactRange(fh, fileSize, dynOff, dynLen);
    }
    if (dynSec.link > 0 && dynSec.link < shdrs.length) {
      const strSec = shdrs[dynSec.link];
      const strOff = safeBigIntOffset(strSec.offset, fileSize);
      const strLen = safeBigIntClampedSize(strSec.size, MAX_TABLE_READ_BYTES);
      if (strOff !== null && strLen > 0) {
        dynStrBuf = await readExactRange(fh, fileSize, strOff, strLen);
      }
    }
  } else {
    const dynPh = phdrs.find((p) => p.type === PT_DYNAMIC);
    if (dynPh && dynPh.filesz > 0n) {
      const dynOff = safeBigIntOffset(dynPh.offset, fileSize);
      const dynLen = safeBigIntClampedSize(dynPh.filesz, MAX_TABLE_READ_BYTES);
      if (dynOff !== null && dynLen > 0) {
        dynBuf = await readExactRange(fh, fileSize, dynOff, dynLen);
      }
    }
  }

  if (dynBuf) {
    const dynEntSize = is64 ? 16 : 8;
    const dr = createReader(dynBuf, littleEndian);
    const neededOffs: number[] = [];
    const rpathOffs: number[] = [];
    const runpathOffs: number[] = [];
    let dtStrtabAddr = 0n;
    let dtStrsz = 0n;

    for (let off = 0; off + dynEntSize <= dynBuf.length; off += dynEntSize) {
      const tag = is64 ? dr.u64(off) : BigInt(dr.u32(off));
      const val = is64 ? dr.u64(off + 8) : BigInt(dr.u32(off + 4));
      if (tag === DT_NULL) {
        break;
      }
      if (tag === DT_NEEDED) {
        neededOffs.push(Number(val));
      } else if (tag === DT_RPATH) {
        rpathOffs.push(Number(val));
      } else if (tag === DT_RUNPATH) {
        runpathOffs.push(Number(val));
      } else if (tag === DT_BIND_NOW) {
        dynamic.hasBindNow = true;
      } else if (tag === DT_FLAGS) {
        dynamic.flags = val;
      } else if (tag === DT_FLAGS_1) {
        dynamic.flags1 = val;
      } else if (tag === DT_STRTAB) {
        dtStrtabAddr = val;
      } else if (tag === DT_STRSZ) {
        dtStrsz = val;
      }
    }

    if (!dynStrBuf && dtStrtabAddr > 0n && dtStrsz > 0n) {
      const strOff = elfVaddrToFileOffset(phdrs, dtStrtabAddr, fileSize);
      const strLen = safeBigIntClampedSize(dtStrsz, MAX_TABLE_READ_BYTES);
      if (strOff !== null && strLen > 0) {
        dynStrBuf = await readExactRange(fh, fileSize, strOff, strLen);
      }
    }

    if (dynStrBuf) {
      for (const sOff of neededOffs) {
        const s = readCString(dynStrBuf, sOff);
        if (s) dynamic.needed.push(s);
      }
      for (const sOff of rpathOffs) {
        const s = readCString(dynStrBuf, sOff);
        if (s) dynamic.rpath.push(s);
      }
      for (const sOff of runpathOffs) {
        const s = readCString(dynStrBuf, sOff);
        if (s) dynamic.runpath.push(s);
      }
    }
  }

  // Parse Symbol Tables (.dynsym and .symtab)
  const symEntSize = is64 ? 24 : 16;
  const mergedMap = new Map<string, ElfSymbol>();
  let hasSymtab = false;
  let dynsymCount = 0;
  let symtabCount = 0;

  for (const sec of shdrs) {
    if (sec.type !== SHT_DYNSYM && sec.type !== SHT_SYMTAB) {
      continue;
    }
    const tableName = sec.type === SHT_DYNSYM ? 'dynsym' : 'symtab';
    if (sec.type === SHT_SYMTAB) {
      hasSymtab = true;
    }
    const symOff = safeBigIntOffset(sec.offset, fileSize);
    const symSize = safeBigIntClampedSize(sec.size, MAX_TABLE_READ_BYTES);
    if (symOff === null || symSize < symEntSize) {
      continue;
    }
    if (sec.link >= shdrs.length) {
      continue;
    }
    const strSec = shdrs[sec.link];
    const strOff = safeBigIntOffset(strSec.offset, fileSize);
    const strSize = safeBigIntClampedSize(strSec.size, MAX_TABLE_READ_BYTES);
    if (strOff === null || strSize === 0) {
      continue;
    }

    const [symBuf, strBuf] = await Promise.all([
      readExactRange(fh, fileSize, symOff, symSize),
      readExactRange(fh, fileSize, strOff, strSize),
    ]);
    const sr = createReader(symBuf, littleEndian);
    const stride =
      sec.entsize >= BigInt(symEntSize) && sec.entsize <= 128n
        ? Number(sec.entsize)
        : symEntSize;
    const count = Math.min(
      Math.floor(symBuf.length / stride),
      MAX_ELF_SYMBOLS,
    );

    if (sec.type === SHT_DYNSYM) {
      dynsymCount = Math.max(0, count - 1);
    } else {
      symtabCount = Math.max(0, count - 1);
    }

    for (let i = 1; i < count; i++) {
      const base = i * stride;
      if (base + symEntSize > symBuf.length) {
        break;
      }
      const nameOff = sr.u32(base);
      const name = readCString(strBuf, nameOff);
      if (!name) {
        continue;
      }
      const info = is64 ? sr.u8(base + 0x04) : sr.u8(base + 0x0c);
      const shndx = is64 ? sr.u16(base + 0x06) : sr.u16(base + 0x0e);
      const value = is64 ? sr.u64(base + 0x08) : BigInt(sr.u32(base + 0x04));
      const size = is64 ? sr.u64(base + 0x10) : BigInt(sr.u32(base + 0x08));

      let sectionLabel: string;
      if (shndx === 0) {
        sectionLabel = 'UND';
      } else if (shndx === 0xfff1) {
        sectionLabel = 'ABS';
      } else if (shndx === 0xfff2) {
        sectionLabel = 'COMMON';
      } else if (shndx < shdrs.length) {
        sectionLabel = shdrs[shndx].name || `[${shndx}]`;
      } else {
        sectionLabel = `[${shndx}]`;
      }

      const bind = getElfSymBind(info);
      const type = getElfSymType(info);
      const key = `${name}\0${value.toString(16)}\0${bind}\0${type}\0${sectionLabel}`;
      const existing = mergedMap.get(key);
      if (existing) {
        if (!existing.table.includes(tableName)) {
          existing.table = `${existing.table},${tableName}`;
        }
      } else {
        mergedMap.set(key, {
          name,
          value,
          size,
          bind,
          type,
          section: sectionLabel,
          table: tableName,
        });
      }
    }
  }

  const debugSections = shdrs
    .map((s) => s.name)
    .filter(
      (n) =>
        n.startsWith('.debug_') ||
        n.startsWith('.zdebug_') ||
        n === '.gnu_debuglink',
    );

  return {
    format: is64 ? 'ELF64' : 'ELF32',
    is64,
    littleEndian,
    endianness: littleEndian ? 'Little-Endian' : 'Big-Endian',
    machineId,
    machine,
    isX86,
    typeId,
    type: getElfTypeName(typeId),
    entry,
    interpreter,
    phdrs,
    shdrs,
    dynamic,
    symbols: Array.from(mergedMap.values()),
    hasSymtab,
    dynsymCount,
    symtabCount,
    debugSections,
  };
}

interface ElfMitigationReport {
  relro: string;
  canary: string;
  nx: string;
  pie: string;
  rwxSegments: string[];
  rwxSections: string[];
  fortifySymbols: string[];
  rpathEntries: Array<{ kind: 'RPATH' | 'RUNPATH'; path: string; suspicious: boolean }>;
  stripped: string;
  debugInfo: string;
}

function isSuspiciousRpath(entry: string): boolean {
  if (entry === '' || entry === '.' || entry === '..') {
    return true;
  }
  if (!entry.startsWith('/') && !entry.startsWith('$ORIGIN')) {
    return true;
  }
  return (
    entry.includes('$ORIGIN') ||
    entry.startsWith('/tmp') ||
    entry.startsWith('/var/tmp') ||
    entry.startsWith('/dev/shm')
  );
}

function analyzeElfMitigations(elf: ElfInfo): ElfMitigationReport {
  const hasRelro = elf.phdrs.some((p) => p.type === PT_GNU_RELRO);
  const hasBindNow =
    elf.dynamic.hasBindNow ||
    (elf.dynamic.flags & DF_BIND_NOW) !== 0n ||
    (elf.dynamic.flags1 & DF_1_NOW) !== 0n;
  let relro: string;
  if (hasRelro && hasBindNow) {
    relro = 'Full RELRO';
  } else if (hasRelro) {
    relro = 'Partial RELRO';
  } else {
    relro = 'No RELRO';
  }

  const canarySyms = new Set<string>();
  const fortifySyms = new Set<string>();
  for (const sym of elf.symbols) {
    const baseName = sym.name.split('@')[0];
    if (
      baseName === '__stack_chk_fail' ||
      baseName === '__stack_chk_guard' ||
      baseName === '__intel_security_cookie'
    ) {
      canarySyms.add(baseName);
    } else if (
      baseName.endsWith('_chk') &&
      !baseName.startsWith('__stack_chk')
    ) {
      fortifySyms.add(baseName);
    }
  }
  const canary =
    canarySyms.size > 0
      ? `Found (${Array.from(canarySyms).join(', ')})`
      : 'Not found';

  const gnuStack = elf.phdrs.find((p) => p.type === PT_GNU_STACK);
  let nx: string;
  if (!gnuStack) {
    nx = 'Missing PT_GNU_STACK';
  } else if ((gnuStack.flags & 0x1) === 0) {
    nx = 'Enabled';
  } else {
    nx = 'Disabled (executable stack!)';
  }

  let pie: string;
  if (elf.typeId === 3) {
    const hasPieFlag = (elf.dynamic.flags1 & DF_1_PIE) !== 0n;
    const hasInterp = elf.phdrs.some((p) => p.type === PT_INTERP);
    pie =
      hasPieFlag || hasInterp
        ? 'PIE enabled'
        : 'DSO (Shared Object)';
  } else if (elf.typeId === 2) {
    pie = 'No PIE (fixed base)';
  } else if (elf.typeId === 1) {
    pie = 'Relocatable object (.o / .ko)';
  } else {
    pie = `Other (${elf.type})`;
  }

  const rwxSegments = elf.phdrs
    .filter((p) => (p.flags & 0x7) === 0x7)
    .map(
      (p) =>
        `${p.typeName} @ ${formatHex(p.vaddr)} (memsz ${formatHex(p.memsz)})`,
    );

  const rwxSections = elf.shdrs
    .filter((s) => (s.flags & 0x7n) === 0x7n)
    .map(
      (s) =>
        `${s.name || `[${s.index}]`} @ ${formatHex(s.addr)} (size ${formatHex(s.size)})`,
    );

  const rpathEntries: ElfMitigationReport['rpathEntries'] = [];
  for (const raw of elf.dynamic.rpath) {
    for (const part of raw.split(':')) {
      rpathEntries.push({
        kind: 'RPATH',
        path: part || '(empty / CWD)',
        suspicious: isSuspiciousRpath(part),
      });
    }
  }
  for (const raw of elf.dynamic.runpath) {
    for (const part of raw.split(':')) {
      rpathEntries.push({
        kind: 'RUNPATH',
        path: part || '(empty / CWD)',
        suspicious: isSuspiciousRpath(part),
      });
    }
  }

  const stripped = elf.hasSymtab
    ? `Not stripped (.symtab: ${elf.symtabCount}, .dynsym: ${elf.dynsymCount})`
    : `Stripped (no .symtab; .dynsym: ${elf.dynsymCount})`;

  const debugInfo =
    elf.debugSections.length > 0
      ? `Present (${elf.debugSections.slice(0, 8).join(', ')}${elf.debugSections.length > 8 ? ', ...' : ''})`
      : 'None';

  return {
    relro,
    canary,
    nx,
    pie,
    rwxSegments,
    rwxSections,
    fortifySymbols: Array.from(fortifySyms),
    rpathEntries,
    stripped,
    debugInfo,
  };
}

// --- PE32 / PE32+ Parser ---

interface PeSection {
  index: number;
  name: string;
  virtualSize: number;
  virtualAddress: number;
  sizeOfRawData: number;
  pointerToRawData: number;
  characteristics: number;
}

interface PeDataDirectory {
  virtualAddress: number;
  size: number;
}

interface PeSymbol {
  kind: 'EXPORT' | 'IMPORT';
  dll: string;
  name: string;
  address: string;
  ordinal?: number;
}

interface PeInfo {
  format: 'PE32' | 'PE32+';
  is64: boolean;
  machineId: number;
  machine: string;
  isX86: boolean;
  timeDateStamp: number;
  characteristics: number;
  isDll: boolean;
  imageBase: bigint;
  entryPointRva: number;
  sizeOfHeaders: number;
  subsystem: number;
  subsystemName: string;
  dllCharacteristics: number;
  sections: PeSection[];
  hasLoadConfig: boolean;
  securityCookie: bigint;
  importedDlls: string[];
  symbols: PeSymbol[];
}

function getPeMachineName(machine: number): { name: string; isX86: boolean } {
  switch (machine) {
    case 0x014c:
      return { name: 'x86 (i386)', isX86: true };
    case 0x8664:
      return { name: 'x64 (AMD64)', isX86: true };
    case 0x01c0:
      return { name: 'ARM', isX86: false };
    case 0x01c4:
      return { name: 'ARMv7 Thumb-2', isX86: false };
    case 0xaa64:
      return { name: 'ARM64', isX86: false };
    case 0x0200:
      return { name: 'IA-64', isX86: false };
    default:
      return { name: `Unknown (${formatHex(machine, 4)})`, isX86: false };
  }
}

function getPeSubsystemName(subsys: number): string {
  switch (subsys) {
    case 1:
      return 'Native (Driver / Kernel)';
    case 2:
      return 'Windows GUI';
    case 3:
      return 'Windows CUI (Console)';
    case 5:
      return 'OS/2 CUI';
    case 7:
      return 'POSIX CUI';
    case 9:
      return 'Windows CE GUI';
    case 10:
      return 'EFI Application';
    case 11:
      return 'EFI Boot Service Driver';
    case 12:
      return 'EFI Runtime Driver';
    default:
      return `Subsystem ${subsys}`;
  }
}

function formatPeSectionFlags(chars: number): string {
  const u = chars >>> 0;
  const r = (u & 0x40000000) !== 0 ? 'R' : '-';
  const w = (u & 0x80000000) !== 0 ? 'W' : '-';
  const x = (u & 0x20000000) !== 0 ? 'X' : '-';
  const kinds: string[] = [];
  if ((u & 0x00000020) !== 0) kinds.push('CODE');
  if ((u & 0x00000040) !== 0) kinds.push('IDATA');
  if ((u & 0x00000080) !== 0) kinds.push('UDATA');
  return kinds.length > 0 ? `${r}${w}${x} (${kinds.join(',')})` : `${r}${w}${x}`;
}

function peRvaToOffset(
  sections: PeSection[],
  sizeOfHeaders: number,
  rva: number,
): number | null {
  if (rva <= 0) {
    return null;
  }
  const firstSectionVa =
    sections.length > 0
      ? Math.min(...sections.map((s) => s.virtualAddress))
      : sizeOfHeaders;
  if (rva < firstSectionVa && rva < sizeOfHeaders) {
    return rva;
  }
  for (const sec of sections) {
    const span = Math.max(sec.virtualSize, sec.sizeOfRawData);
    if (rva >= sec.virtualAddress && rva < sec.virtualAddress + span) {
      const delta = rva - sec.virtualAddress;
      if (delta < sec.sizeOfRawData) {
        return sec.pointerToRawData + delta;
      }
      return null;
    }
  }
  return null;
}

async function parsePe(
  fh: fsp.FileHandle,
  fileSize: number,
  head: Buffer,
): Promise<PeInfo | null> {
  if (head.length < 0x40 || head[0] !== 0x4d || head[1] !== 0x5a) {
    return null;
  }
  const eLfanew = head.readUInt32LE(0x3c);
  if (eLfanew < 4 || eLfanew + 24 > fileSize) {
    return null;
  }

  const hdrBuf = await readExactRange(fh, fileSize, eLfanew, 4096);
  if (
    hdrBuf.length < 24 ||
    hdrBuf[0] !== 0x50 ||
    hdrBuf[1] !== 0x45 ||
    hdrBuf[2] !== 0x00 ||
    hdrBuf[3] !== 0x00
  ) {
    return null;
  }

  const coffOff = 4;
  const machineId = hdrBuf.readUInt16LE(coffOff);
  const { name: machine, isX86 } = getPeMachineName(machineId);
  const numSections = Math.min(
    hdrBuf.readUInt16LE(coffOff + 2),
    MAX_PE_SECTIONS,
  );
  const timeDateStamp = hdrBuf.readUInt32LE(coffOff + 4);
  const sizeOfOpt = hdrBuf.readUInt16LE(coffOff + 16);
  const characteristics = hdrBuf.readUInt16LE(coffOff + 18);
  const isDll = (characteristics & 0x2000) !== 0;

  const optOff = coffOff + 20;
  if (sizeOfOpt < 24 || optOff + sizeOfOpt > hdrBuf.length) {
    // Re-read larger header slice if optional header + sections exceed 4096 bytes
    const needed = 24 + sizeOfOpt + numSections * 40;
    const bigHdr =
      needed > hdrBuf.length
        ? await readExactRange(fh, fileSize, eLfanew, needed)
        : hdrBuf;
    if (bigHdr.length < optOff + 24) {
      return null;
    }
    return parsePeFromHeaderBuffer(
      fh,
      fileSize,
      bigHdr,
      machineId,
      machine,
      isX86,
      numSections,
      timeDateStamp,
      sizeOfOpt,
      characteristics,
      isDll,
    );
  }

  const needed = 24 + sizeOfOpt + numSections * 40;
  const fullHdr =
    needed > hdrBuf.length
      ? await readExactRange(fh, fileSize, eLfanew, needed)
      : hdrBuf;

  return parsePeFromHeaderBuffer(
    fh,
    fileSize,
    fullHdr,
    machineId,
    machine,
    isX86,
    numSections,
    timeDateStamp,
    sizeOfOpt,
    characteristics,
    isDll,
  );
}

async function parsePeFromHeaderBuffer(
  fh: fsp.FileHandle,
  fileSize: number,
  hdrBuf: Buffer,
  machineId: number,
  machine: string,
  isX86: boolean,
  numSections: number,
  timeDateStamp: number,
  sizeOfOpt: number,
  characteristics: number,
  isDll: boolean,
): Promise<PeInfo | null> {
  const optOff = 24;
  if (optOff + 2 > hdrBuf.length) {
    return null;
  }
  const magic = hdrBuf.readUInt16LE(optOff);
  if (magic !== 0x010b && magic !== 0x020b) {
    return null;
  }
  const is64 = magic === 0x020b;
  const minOpt = is64 ? 112 : 96;
  if (optOff + minOpt > hdrBuf.length || sizeOfOpt < 72) {
    return null;
  }

  const entryPointRva = hdrBuf.readUInt32LE(optOff + 16);
  const imageBase = is64
    ? hdrBuf.readBigUInt64LE(optOff + 24)
    : BigInt(hdrBuf.readUInt32LE(optOff + 28));
  const sizeOfHeaders = hdrBuf.readUInt32LE(optOff + 60);
  const subsystem = hdrBuf.readUInt16LE(optOff + 68);
  const dllCharacteristics = hdrBuf.readUInt16LE(optOff + 70);

  const numDirsOff = optOff + (is64 ? 108 : 92);
  const dataDirsOff = optOff + (is64 ? 112 : 96);
  const numDirs =
    numDirsOff + 4 <= hdrBuf.length
      ? Math.min(hdrBuf.readUInt32LE(numDirsOff), 16)
      : 0;
  const dataDirs: PeDataDirectory[] = [];
  for (let i = 0; i < numDirs; i++) {
    const off = dataDirsOff + i * 8;
    if (off + 8 > hdrBuf.length || off + 8 > optOff + sizeOfOpt) {
      break;
    }
    dataDirs.push({
      virtualAddress: hdrBuf.readUInt32LE(off),
      size: hdrBuf.readUInt32LE(off + 4),
    });
  }

  // Sections table
  const secStart = optOff + sizeOfOpt;
  const sections: PeSection[] = [];
  for (let i = 0; i < numSections; i++) {
    const off = secStart + i * 40;
    if (off + 40 > hdrBuf.length) {
      break;
    }
    const rawName = hdrBuf.subarray(off, off + 8);
    const nullIdx = rawName.indexOf(0);
    const name = rawName
      .subarray(0, nullIdx === -1 ? 8 : nullIdx)
      .toString('utf8');
    sections.push({
      index: i,
      name,
      virtualSize: hdrBuf.readUInt32LE(off + 8),
      virtualAddress: hdrBuf.readUInt32LE(off + 12),
      sizeOfRawData: hdrBuf.readUInt32LE(off + 16),
      pointerToRawData: hdrBuf.readUInt32LE(off + 20),
      characteristics: hdrBuf.readUInt32LE(off + 36),
    });
  }

  // Load Config Directory (index 10) for GS SecurityCookie
  let hasLoadConfig = false;
  let securityCookie = 0n;
  const loadCfgDir = dataDirs[10];
  if (loadCfgDir && loadCfgDir.virtualAddress > 0 && loadCfgDir.size > 0) {
    const cfgOff = peRvaToOffset(
      sections,
      sizeOfHeaders,
      loadCfgDir.virtualAddress,
    );
    if (cfgOff !== null) {
      const cfgBuf = await readExactRange(fh, fileSize, cfgOff, 128);
      if (cfgBuf.length >= 4) {
        hasLoadConfig = true;
        const cfgSize = cfgBuf.readUInt32LE(0);
        if (is64 && cfgSize >= 96 && cfgBuf.length >= 96) {
          securityCookie = cfgBuf.readBigUInt64LE(88);
        } else if (!is64 && cfgSize >= 64 && cfgBuf.length >= 64) {
          securityCookie = BigInt(cfgBuf.readUInt32LE(60));
        }
      }
    }
  }

  const symbols: PeSymbol[] = [];
  const importedDlls: string[] = [];

  // Export Directory (index 0)
  const expDir = dataDirs[0];
  if (expDir && expDir.virtualAddress > 0 && expDir.size > 0) {
    const expOff = peRvaToOffset(
      sections,
      sizeOfHeaders,
      expDir.virtualAddress,
    );
    if (expOff !== null) {
      const expBuf = await readExactRange(fh, fileSize, expOff, 40);
      if (expBuf.length >= 40) {
        const nameRva = expBuf.readUInt32LE(12);
        const ordBase = expBuf.readUInt32LE(16);
        const numFuncs = Math.min(expBuf.readUInt32LE(20), MAX_PE_SYMBOLS);
        const numNames = Math.min(expBuf.readUInt32LE(24), MAX_PE_SYMBOLS);
        const addrFuncsRva = expBuf.readUInt32LE(28);
        const addrNamesRva = expBuf.readUInt32LE(32);
        const addrOrdsRva = expBuf.readUInt32LE(36);

        let dllName = 'SELF';
        const dllOff = peRvaToOffset(sections, sizeOfHeaders, nameRva);
        if (dllOff !== null) {
          const dBuf = await readExactRange(fh, fileSize, dllOff, 256);
          const s = readCString(dBuf, 0, 256);
          if (s) dllName = s;
        }

        const funcsOff = peRvaToOffset(sections, sizeOfHeaders, addrFuncsRva);
        const namesOff = peRvaToOffset(sections, sizeOfHeaders, addrNamesRva);
        const ordsOff = peRvaToOffset(sections, sizeOfHeaders, addrOrdsRva);

        if (funcsOff !== null) {
          const funcsBuf = await readExactRange(
            fh,
            fileSize,
            funcsOff,
            numFuncs * 4,
          );
          const namesBuf =
            namesOff !== null
              ? await readExactRange(fh, fileSize, namesOff, numNames * 4)
              : Buffer.alloc(0);
          const ordsBuf =
            ordsOff !== null
              ? await readExactRange(fh, fileSize, ordsOff, numNames * 2)
              : Buffer.alloc(0);

          const namedIndices = new Set<number>();
          const maxNamed = Math.min(
            numNames,
            Math.floor(namesBuf.length / 4),
            Math.floor(ordsBuf.length / 2),
          );
          for (let i = 0; i < maxNamed; i++) {
            const symNameRva = namesBuf.readUInt32LE(i * 4);
            const ordIdx = ordsBuf.readUInt16LE(i * 2);
            namedIndices.add(ordIdx);
            const symNameOff = peRvaToOffset(
              sections,
              sizeOfHeaders,
              symNameRva,
            );
            let symName = `#${ordBase + ordIdx}`;
            if (symNameOff !== null) {
              const sBuf = await readExactRange(fh, fileSize, symNameOff, 512);
              const parsed = readCString(sBuf, 0, 512);
              if (parsed) symName = parsed;
            }
            let addrStr = 'N/A';
            if (ordIdx * 4 + 4 <= funcsBuf.length) {
              const funcRva = funcsBuf.readUInt32LE(ordIdx * 4);
              if (
                funcRva >= expDir.virtualAddress &&
                funcRva < expDir.virtualAddress + expDir.size
              ) {
                const fwdOff = peRvaToOffset(sections, sizeOfHeaders, funcRva);
                if (fwdOff !== null) {
                  const fBuf = await readExactRange(fh, fileSize, fwdOff, 256);
                  addrStr = `FWD:${readCString(fBuf, 0, 256)}`;
                }
              } else if (funcRva > 0) {
                addrStr = formatHex(imageBase + BigInt(funcRva));
              }
            }
            symbols.push({
              kind: 'EXPORT',
              dll: dllName,
              name: symName,
              address: addrStr,
              ordinal: ordBase + ordIdx,
            });
          }

          const maxFuncs = Math.min(numFuncs, Math.floor(funcsBuf.length / 4));
          for (let idx = 0; idx < maxFuncs && symbols.length < MAX_PE_SYMBOLS; idx++) {
            if (namedIndices.has(idx)) {
              continue;
            }
            const funcRva = funcsBuf.readUInt32LE(idx * 4);
            if (funcRva === 0) {
              continue;
            }
            symbols.push({
              kind: 'EXPORT',
              dll: dllName,
              name: `Ordinal#${ordBase + idx}`,
              address: formatHex(imageBase + BigInt(funcRva)),
              ordinal: ordBase + idx,
            });
          }
        }
      }
    }
  }

  // Import Directory (index 1)
  const impDir = dataDirs[1];
  if (impDir && impDir.virtualAddress > 0 && impDir.size > 0) {
    const impOff = peRvaToOffset(
      sections,
      sizeOfHeaders,
      impDir.virtualAddress,
    );
    if (impOff !== null) {
      const impBuf = await readExactRange(
        fh,
        fileSize,
        impOff,
        Math.min(impDir.size, 4096 * 20),
      );
      const thunkSize = is64 ? 8 : 4;
      for (
        let off = 0;
        off + 20 <= impBuf.length && symbols.length < MAX_PE_SYMBOLS;
        off += 20
      ) {
        const origFirstThunk = impBuf.readUInt32LE(off);
        const nameRva = impBuf.readUInt32LE(off + 12);
        const firstThunk = impBuf.readUInt32LE(off + 16);
        if (origFirstThunk === 0 && nameRva === 0 && firstThunk === 0) {
          break;
        }
        let dllName = '<unknown>';
        const dllOff = peRvaToOffset(sections, sizeOfHeaders, nameRva);
        if (dllOff !== null) {
          const dBuf = await readExactRange(fh, fileSize, dllOff, 256);
          const s = readCString(dBuf, 0, 256);
          if (s) dllName = s;
        }
        importedDlls.push(dllName);

        const iltRva = origFirstThunk !== 0 ? origFirstThunk : firstThunk;
        const iltOff = peRvaToOffset(sections, sizeOfHeaders, iltRva);
        if (iltOff === null) {
          continue;
        }
        const iltBuf = await readExactRange(
          fh,
          fileSize,
          iltOff,
          4096 * thunkSize,
        );
        for (
          let tOff = 0, idx = 0;
          tOff + thunkSize <= iltBuf.length && symbols.length < MAX_PE_SYMBOLS;
          tOff += thunkSize, idx++
        ) {
          const iatAddr =
            firstThunk > 0
              ? formatHex(imageBase + BigInt(firstThunk + idx * thunkSize))
              : 'N/A';
          if (is64) {
            const val = iltBuf.readBigUInt64LE(tOff);
            if (val === 0n) break;
            if ((val & 0x8000000000000000n) !== 0n) {
              const ord = Number(val & 0xffffn);
              symbols.push({
                kind: 'IMPORT',
                dll: dllName,
                name: `Ordinal#${ord}`,
                address: iatAddr,
                ordinal: ord,
              });
            } else {
              const ibnRva = Number(val & 0x7fffffffn);
              const ibnOff = peRvaToOffset(sections, sizeOfHeaders, ibnRva);
              if (ibnOff !== null) {
                const iBuf = await readExactRange(fh, fileSize, ibnOff, 514);
                const symName =
                  iBuf.length > 2 ? readCString(iBuf, 2, 512) : '';
                if (symName) {
                  symbols.push({
                    kind: 'IMPORT',
                    dll: dllName,
                    name: symName,
                    address: iatAddr,
                  });
                }
              }
            }
          } else {
            const val = iltBuf.readUInt32LE(tOff);
            if (val === 0) break;
            if ((val & 0x80000000) !== 0) {
              const ord = val & 0xffff;
              symbols.push({
                kind: 'IMPORT',
                dll: dllName,
                name: `Ordinal#${ord}`,
                address: iatAddr,
                ordinal: ord,
              });
            } else {
              const ibnRva = val & 0x7fffffff;
              const ibnOff = peRvaToOffset(sections, sizeOfHeaders, ibnRva);
              if (ibnOff !== null) {
                const iBuf = await readExactRange(fh, fileSize, ibnOff, 514);
                const symName =
                  iBuf.length > 2 ? readCString(iBuf, 2, 512) : '';
                if (symName) {
                  symbols.push({
                    kind: 'IMPORT',
                    dll: dllName,
                    name: symName,
                    address: iatAddr,
                  });
                }
              }
            }
          }
        }
      }
    }
  }

  return {
    format: is64 ? 'PE32+' : 'PE32',
    is64,
    machineId,
    machine,
    isX86,
    timeDateStamp,
    characteristics,
    isDll,
    imageBase,
    entryPointRva,
    sizeOfHeaders,
    subsystem,
    subsystemName: getPeSubsystemName(subsystem),
    dllCharacteristics,
    sections,
    hasLoadConfig,
    securityCookie,
    importedDlls,
    symbols,
  };
}

interface PeMitigationReport {
  aslr: string;
  highEntropyVa: string;
  depNx: string;
  cfg: string;
  forceIntegrity: string;
  seh: string;
  gsCookie: string;
  rwxSections: string[];
}

function analyzePeMitigations(pe: PeInfo): PeMitigationReport {
  const dc = pe.dllCharacteristics;
  const aslr =
    (dc & 0x0040) !== 0
      ? 'Enabled (DYNAMIC_BASE)'
      : 'Disabled (no DYNAMIC_BASE)';
  const highEntropyVa = !pe.is64
    ? 'N/A (32-bit PE32)'
    : (dc & 0x0020) !== 0
      ? 'Enabled (HIGH_ENTROPY_VA)'
      : 'Disabled';
  const depNx =
    (dc & 0x0100) !== 0
      ? 'Enabled (NX_COMPAT)'
      : 'Disabled (no NX_COMPAT!)';
  const cfg =
    (dc & 0x4000) !== 0 ? 'Enabled (GUARD_CF)' : 'Disabled';
  const forceIntegrity =
    (dc & 0x0080) !== 0 ? 'Enabled (FORCE_INTEGRITY)' : 'Disabled';
  const seh =
    (dc & 0x0400) !== 0
      ? 'Disabled (NO_SEH set)'
      : 'SEH enabled (NO_SEH not set)';
  const gsCookie = !pe.hasLoadConfig
    ? 'Not found (no Load Config directory)'
    : pe.securityCookie !== 0n
      ? `Enabled (SecurityCookie=${formatHex(pe.securityCookie)})`
      : 'Not set (SecurityCookie=0)';

  const rwxSections = pe.sections
    .filter((s) => ((s.characteristics & 0xe0000000) >>> 0) === 0xe0000000)
    .map(
      (s) =>
        `${s.name || `[${s.index}]`} @ RVA ${formatHex(s.virtualAddress)} (size ${formatHex(s.virtualSize)})`,
    );

  return {
    aslr,
    highEntropyVa,
    depNx,
    cfg,
    forceIntegrity,
    seh,
    gsCookie,
    rwxSections,
  };
}

// --- Mach-O & Generic Format Detection ---

interface MachOSegment {
  name: string;
  vmaddr: bigint;
  vmsize: bigint;
  fileoff: bigint;
  filesize: bigint;
  initprot: number;
  maxprot: number;
}

interface MachOInfo {
  format: 'Mach-O 32' | 'Mach-O 64' | 'Mach-O Universal (Fat)';
  endianness: 'Little-Endian' | 'Big-Endian';
  arch: string;
  isX86: boolean;
  fileType: string;
  flags: number;
  pie: boolean;
  allowStackExec: boolean;
  noHeapExec: boolean;
  segments: MachOSegment[];
}

function getMachOCpuName(cputype: number): { name: string; isX86: boolean } {
  const masked = cputype | 0;
  switch (masked) {
    case 7:
      return { name: 'x86 (i386)', isX86: true };
    case 0x01000007:
      return { name: 'x86_64', isX86: true };
    case 12:
      return { name: 'ARM', isX86: false };
    case 0x0100000c:
      return { name: 'ARM64', isX86: false };
    case 0x0200000c:
      return { name: 'ARM64_32', isX86: false };
    case 18:
      return { name: 'PowerPC', isX86: false };
    case 0x01000012:
      return { name: 'PowerPC64', isX86: false };
    default:
      return { name: `CPU ${formatHex(cputype >>> 0)}`, isX86: false };
  }
}

function getMachOFileTypeName(ft: number): string {
  switch (ft) {
    case 1:
      return 'MH_OBJECT';
    case 2:
      return 'MH_EXECUTE';
    case 6:
      return 'MH_DYLIB';
    case 7:
      return 'MH_DYLINKER';
    case 8:
      return 'MH_BUNDLE';
    case 4:
      return 'MH_CORE';
    default:
      return `TYPE_${ft}`;
  }
}

async function parseMachO(
  fh: fsp.FileHandle,
  fileSize: number,
  head: Buffer,
): Promise<MachOInfo | null> {
  if (head.length < 16) {
    return null;
  }
  const magicBE = head.readUInt32BE(0);
  if (magicBE === 0xcafebabe || magicBE === 0xcafebabf) {
    // Distinguish Mach-O Fat binary from Java .class (Java class version >= 45 in u16be at +6)
    const count = head.readUInt32BE(4);
    const javaMajor = head.readUInt16BE(6);
    if (magicBE === 0xcafebabe && count > 20 && javaMajor >= 45) {
      return null;
    }
    const archs: string[] = [];
    const stride = magicBE === 0xcafebabf ? 32 : 20;
    const fatBuf = await readExactRange(
      fh,
      fileSize,
      8,
      Math.min(count, 16) * stride,
    );
    for (let i = 0; i < Math.min(count, 16); i++) {
      const off = i * stride;
      if (off + 4 > fatBuf.length) break;
      const cpu = fatBuf.readInt32BE(off);
      archs.push(getMachOCpuName(cpu).name);
    }
    return {
      format: 'Mach-O Universal (Fat)',
      endianness: 'Big-Endian',
      arch: archs.length > 0 ? archs.join(', ') : `${count} arch(s)`,
      isX86: archs.some((a) => a.startsWith('x86')),
      fileType: 'FAT',
      flags: 0,
      pie: false,
      allowStackExec: false,
      noHeapExec: false,
      segments: [],
    };
  }

  let is64 = false;
  let littleEndian = false;
  if (magicBE === 0xfeedface) {
    is64 = false;
    littleEndian = false;
  } else if (magicBE === 0xcefaedfe) {
    is64 = false;
    littleEndian = true;
  } else if (magicBE === 0xfeedfacf) {
    is64 = true;
    littleEndian = false;
  } else if (magicBE === 0xcffaedfe) {
    is64 = true;
    littleEndian = true;
  } else {
    return null;
  }

  const hdrSize = is64 ? 32 : 28;
  if (head.length < hdrSize) {
    return null;
  }
  const r = createReader(head, littleEndian);
  const cputype = r.u32(4);
  const filetype = r.u32(12);
  const ncmds = Math.min(r.u32(16), MAX_MACHO_CMDS);
  const sizeofcmds = Math.min(r.u32(20), MAX_TABLE_READ_BYTES);
  const flags = r.u32(24);
  const { name: arch, isX86 } = getMachOCpuName(cputype);

  const segments: MachOSegment[] = [];
  if (sizeofcmds > 0 && hdrSize < fileSize) {
    const cmdBuf = await readExactRange(fh, fileSize, hdrSize, sizeofcmds);
    const cr = createReader(cmdBuf, littleEndian);
    let off = 0;
    for (let i = 0; i < ncmds && off + 8 <= cmdBuf.length; i++) {
      const cmd = cr.u32(off);
      const cmdsize = cr.u32(off + 4);
      if (cmdsize < 8 || off + cmdsize > cmdBuf.length) {
        break;
      }
      if (cmd === 0x1 && cmdsize >= 56) {
        // LC_SEGMENT
        segments.push({
          name: readCString(cmdBuf, off + 8, 16),
          vmaddr: BigInt(cr.u32(off + 24)),
          vmsize: BigInt(cr.u32(off + 28)),
          fileoff: BigInt(cr.u32(off + 32)),
          filesize: BigInt(cr.u32(off + 36)),
          maxprot: cr.u32(off + 40),
          initprot: cr.u32(off + 44),
        });
      } else if (cmd === 0x19 && cmdsize >= 72) {
        // LC_SEGMENT_64
        segments.push({
          name: readCString(cmdBuf, off + 8, 16),
          vmaddr: cr.u64(off + 24),
          vmsize: cr.u64(off + 32),
          fileoff: cr.u64(off + 40),
          filesize: cr.u64(off + 48),
          maxprot: cr.u32(off + 56),
          initprot: cr.u32(off + 60),
        });
      }
      off += cmdsize;
    }
  }

  return {
    format: is64 ? 'Mach-O 64' : 'Mach-O 32',
    endianness: littleEndian ? 'Little-Endian' : 'Big-Endian',
    arch,
    isX86,
    fileType: getMachOFileTypeName(filetype),
    flags,
    pie: (flags & 0x200000) !== 0,
    allowStackExec: (flags & 0x20000) !== 0,
    noHeapExec: (flags & 0x1000000) !== 0,
    segments,
  };
}

function describeUnknownMagic(head: Buffer): string {
  if (head.length === 0) {
    return 'Empty file (0 bytes)';
  }
  if (head.length >= 4 && head[0] === 0x00 && head[1] === 0x61 && head[2] === 0x73 && head[3] === 0x6d) {
    const ver = head.length >= 8 ? head.readUInt32LE(4) : 0;
    return `WebAssembly binary (version ${ver})`;
  }
  if (head.length >= 8 && head.subarray(0, 8).toString('ascii') === '!<arch>\n') {
    return 'Static library archive (ar)';
  }
  if (head.length >= 4 && head[0] === 0x50 && head[1] === 0x4b && head[2] === 0x03 && head[3] === 0x04) {
    return 'ZIP / JAR / APK archive';
  }
  if (head.length >= 4 && head.readUInt32BE(0) === 0xcafebabe) {
    return 'Java .class bytecode';
  }
  if (head.length >= 2 && head[0] === 0x4d && head[1] === 0x5a) {
    return 'DOS / MZ executable (no valid PE header)';
  }
  if (head.length >= 2 && head[0] === 0x23 && head[1] === 0x21) {
    return 'Script (#! shebang)';
  }
  const sample = head.subarray(0, Math.min(16, head.length));
  const hex = Array.from(sample)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join(' ');
  const ascii = Array.from(sample)
    .map((b) => (b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.'))
    .join('');
  return `Unknown / Raw binary (magic: ${hex} | "${ascii}")`;
}

type ParsedBinary =
  | { kind: 'elf'; elf: ElfInfo }
  | { kind: 'pe'; pe: PeInfo }
  | { kind: 'macho'; macho: MachOInfo }
  | { kind: 'other'; description: string };

async function inspectBinaryHeaders(
  fh: fsp.FileHandle,
  fileSize: number,
): Promise<ParsedBinary> {
  const head = await readExactRange(fh, fileSize, 0, 128);
  if (
    head.length >= 4 &&
    head[0] === 0x7f &&
    head[1] === 0x45 &&
    head[2] === 0x4c &&
    head[3] === 0x46
  ) {
    const elf = await parseElf(fh, fileSize, head);
    if (elf) {
      return { kind: 'elf', elf };
    }
  }
  if (head.length >= 2 && head[0] === 0x4d && head[1] === 0x5a) {
    const pe = await parsePe(fh, fileSize, head);
    if (pe) {
      return { kind: 'pe', pe };
    }
  }
  const macho = await parseMachO(fh, fileSize, head);
  if (macho) {
    return { kind: 'macho', macho };
  }
  return { kind: 'other', description: describeUnknownMagic(head) };
}

// --- Mode Formatters & Runners ---

function formatElfMitigationLines(elf: ElfInfo): string[] {
  const mit = analyzeElfMitigations(elf);
  const lines = [
    `- RELRO: ${mit.relro}`,
    `- Stack Canary: ${mit.canary}`,
    `- NX (No-Execute): ${mit.nx}`,
    `- PIE: ${mit.pie}`,
    `- RWX Segments: ${mit.rwxSegments.length > 0 ? `FOUND (${mit.rwxSegments.join('; ')})` : 'None'}`,
    `- RWX Sections: ${mit.rwxSections.length > 0 ? `FOUND (${mit.rwxSections.join('; ')})` : 'None'}`,
    `- FORTIFY_SOURCE: ${mit.fortifySymbols.length > 0 ? `${mit.fortifySymbols.length} _chk symbol(s) (${mit.fortifySymbols.slice(0, 8).join(', ')}${mit.fortifySymbols.length > 8 ? ', ...' : ''})` : '0 _chk symbols found'}`,
    `- Symbols: ${mit.stripped}`,
    `- Debug Info: ${mit.debugInfo}`,
  ];
  if (mit.rpathEntries.length > 0) {
    const formatted = mit.rpathEntries
      .map(
        (e) =>
          `${e.kind}=${e.path}${e.suspicious ? ' [WARNING: relative/$ORIGIN/writable-looking]' : ''}`,
      )
      .join('; ');
    lines.push(`- RPATH / RUNPATH: ${formatted}`);
  } else {
    lines.push('- RPATH / RUNPATH: None');
  }
  return lines;
}

function formatPeMitigationLines(pe: PeInfo): string[] {
  const mit = analyzePeMitigations(pe);
  return [
    `- ASLR (DYNAMIC_BASE): ${mit.aslr}`,
    `- High Entropy VA (64-bit ASLR): ${mit.highEntropyVa}`,
    `- DEP / NX (NX_COMPAT): ${mit.depNx}`,
    `- Control Flow Guard (GUARD_CF): ${mit.cfg}`,
    `- Force Integrity (FORCE_INTEGRITY): ${mit.forceIntegrity}`,
    `- SEH (NO_SEH): ${mit.seh}`,
    `- GS Stack Cookie (Load Config): ${mit.gsCookie}`,
    `- RWX Sections: ${mit.rwxSections.length > 0 ? `FOUND (${mit.rwxSections.join('; ')})` : 'None'}`,
  ];
}

function runMitigationsMode(
  displayPath: string,
  parsed: ParsedBinary,
): { text: string; summary: string } {
  const lines: string[] = [`## Mitigations: \`${displayPath}\``, ''];
  if (parsed.kind === 'elf') {
    const { elf } = parsed;
    lines.push(
      `- Format: ${elf.format} (${elf.endianness})`,
      `- Arch / Type: ${elf.machine} | ${elf.type}`,
      `- Entry Point: ${formatHex(elf.entry)}`,
      ...(elf.interpreter ? [`- Interpreter: ${elf.interpreter}`] : []),
      '',
      ...formatElfMitigationLines(elf),
    );
    return { text: lines.join('\n'), summary: `${elf.format} ${elf.machine}` };
  }
  if (parsed.kind === 'pe') {
    const { pe } = parsed;
    lines.push(
      `- Format: ${pe.format} (${pe.isDll ? 'DLL' : 'Executable'})`,
      `- Arch / Subsystem: ${pe.machine} | ${pe.subsystemName}`,
      `- ImageBase / Entry RVA: ${formatHex(pe.imageBase)} | ${formatHex(pe.entryPointRva)} (VA ${formatHex(pe.imageBase + BigInt(pe.entryPointRva))})`,
      '',
      ...formatPeMitigationLines(pe),
    );
    return { text: lines.join('\n'), summary: `${pe.format} ${pe.machine}` };
  }
  if (parsed.kind === 'macho') {
    const { macho } = parsed;
    lines.push(
      `- Format: ${macho.format} (${macho.endianness})`,
      `- Arch / Type: ${macho.arch} | ${macho.fileType}`,
      `- PIE (MH_PIE): ${macho.pie ? 'Enabled' : 'Disabled / N/A'}`,
      `- Stack NX: ${macho.allowStackExec ? 'Disabled (MH_ALLOW_STACK_EXECUTION!)' : 'Enabled'}`,
      `- Heap NX: ${macho.noHeapExec ? 'Enabled (MH_NO_HEAP_EXECUTION)' : 'Not set'}`,
    );
    return {
      text: lines.join('\n'),
      summary: `${macho.format} ${macho.arch}`,
    };
  }
  lines.push(`- Format: ${parsed.description}`);
  lines.push('- Mitigations: Not applicable for this binary format.');
  return { text: lines.join('\n'), summary: parsed.description };
}

async function runSummaryMode(
  displayPath: string,
  resolvedPath: string,
  fileSize: number,
  parsed: ParsedBinary,
  abortSignal: AbortSignal,
): Promise<{ text: string; summary: string }> {
  const sha256 = await computeSha256(resolvedPath, fileSize, abortSignal);
  const lines: string[] = [
    `## Binary Summary: \`${displayPath}\``,
    '',
    `- Size: ${formatBytes(fileSize)}`,
    `- SHA-256: ${sha256}`,
  ];

  if (parsed.kind === 'elf') {
    const { elf } = parsed;
    lines.push(
      `- Format: ${elf.format} (${elf.endianness})`,
      `- Architecture: ${elf.machine}`,
      `- Type: ${elf.type}`,
      `- Entry Point: ${formatHex(elf.entry)}`,
      ...(elf.interpreter ? [`- Interpreter: ${elf.interpreter}`] : []),
      `- Counts: ${elf.phdrs.length} program headers, ${elf.shdrs.length} sections, ${elf.symbols.length} symbols`,
      `- Needed Libraries (${elf.dynamic.needed.length}): ${elf.dynamic.needed.length > 0 ? elf.dynamic.needed.join(', ') : 'None'}`,
      '',
      '### Security Mitigations',
      ...formatElfMitigationLines(elf),
    );
    return {
      text: lines.join('\n'),
      summary: `${elf.format} ${elf.machine} (${elf.shdrs.length} sections)`,
    };
  }

  if (parsed.kind === 'pe') {
    const { pe } = parsed;
    const exportsCount = pe.symbols.filter((s) => s.kind === 'EXPORT').length;
    const importsCount = pe.symbols.filter((s) => s.kind === 'IMPORT').length;
    lines.push(
      `- Format: ${pe.format} (${pe.isDll ? 'DLL' : 'Executable'})`,
      `- Architecture: ${pe.machine}`,
      `- Subsystem: ${pe.subsystemName}`,
      `- ImageBase: ${formatHex(pe.imageBase)}`,
      `- Entry Point: RVA ${formatHex(pe.entryPointRva)} (VA ${formatHex(pe.imageBase + BigInt(pe.entryPointRva))})`,
      `- Timestamp: ${pe.timeDateStamp > 0 ? new Date(pe.timeDateStamp * 1000).toISOString() : '0'}`,
      `- Counts: ${pe.sections.length} sections, ${exportsCount} exports, ${importsCount} imports`,
      `- Imported DLLs (${pe.importedDlls.length}): ${pe.importedDlls.length > 0 ? pe.importedDlls.slice(0, 25).join(', ') + (pe.importedDlls.length > 25 ? ', ...' : '') : 'None'}`,
      '',
      '### Security Mitigations',
      ...formatPeMitigationLines(pe),
    );
    return {
      text: lines.join('\n'),
      summary: `${pe.format} ${pe.machine} (${pe.sections.length} sections)`,
    };
  }

  if (parsed.kind === 'macho') {
    const { macho } = parsed;
    lines.push(
      `- Format: ${macho.format} (${macho.endianness})`,
      `- Architecture: ${macho.arch}`,
      `- Type: ${macho.fileType}`,
      `- PIE: ${macho.pie ? 'Enabled' : 'Disabled / N/A'}`,
      `- Segments: ${macho.segments.length}`,
    );
    return {
      text: lines.join('\n'),
      summary: `${macho.format} ${macho.arch}`,
    };
  }

  lines.push(`- Format: ${parsed.description}`);
  return { text: lines.join('\n'), summary: parsed.description };
}

function runSectionsMode(
  displayPath: string,
  parsed: ParsedBinary,
  filter?: string,
): { text: string; summary: string } {
  const matches = compileFilterMatcher(filter);
  const lines: string[] = [`## Sections: \`${displayPath}\``, ''];

  if (parsed.kind === 'elf') {
    const { elf } = parsed;
    const filteredPhdrs = elf.phdrs.filter(
      (p) => !filter || matches(`${p.typeName} ${formatElfPhdrFlags(p.flags)}`),
    );
    lines.push(`### Program Headers (${filteredPhdrs.length}/${elf.phdrs.length})`);
    if (filteredPhdrs.length === 0) {
      lines.push('No matching program headers.');
    } else {
      lines.push(
        '| Type | Flags | Offset | VirtAddr | FileSiz | MemSiz | Align |',
        '| --- | --- | --- | --- | --- | --- | --- |',
      );
      for (const p of filteredPhdrs) {
        lines.push(
          `| ${p.typeName} | ${formatElfPhdrFlags(p.flags)} | ${formatHex(p.offset)} | ${formatHex(p.vaddr)} | ${formatHex(p.filesz)} | ${formatHex(p.memsz)} | ${formatHex(p.align)} |`,
        );
      }
    }

    const filteredShdrs = elf.shdrs.filter(
      (s) => !filter || matches(`${s.name} ${s.typeName}`),
    );
    lines.push(
      '',
      `### Section Headers (${filteredShdrs.length}/${elf.shdrs.length})`,
    );
    if (filteredShdrs.length === 0) {
      lines.push('No matching section headers.');
    } else {
      lines.push(
        '| Idx | Name | Type | Address | Offset | Size | Flags | Align |',
        '| --- | --- | --- | --- | --- | --- | --- | --- |',
      );
      for (const s of filteredShdrs) {
        lines.push(
          `| ${s.index} | ${s.name || '(null)'} | ${s.typeName} | ${formatHex(s.addr)} | ${formatHex(s.offset)} | ${formatHex(s.size)} | ${formatElfShdrFlags(s.flags)} | ${formatHex(s.addralign)} |`,
        );
      }
    }
    return {
      text: lines.join('\n'),
      summary: `${filteredShdrs.length} sections, ${filteredPhdrs.length} segments`,
    };
  }

  if (parsed.kind === 'pe') {
    const { pe } = parsed;
    const filtered = pe.sections.filter(
      (s) => !filter || matches(`${s.name} ${formatPeSectionFlags(s.characteristics)}`),
    );
    lines.push(`### PE Sections (${filtered.length}/${pe.sections.length})`);
    if (filtered.length === 0) {
      lines.push('No matching sections.');
    } else {
      lines.push(
        '| Idx | Name | VirtAddr (RVA) | VirtSize | RawOffset | RawSize | Flags | Characteristics |',
        '| --- | --- | --- | --- | --- | --- | --- | --- |',
      );
      for (const s of filtered) {
        lines.push(
          `| ${s.index} | ${s.name || '(unnamed)'} | ${formatHex(s.virtualAddress)} | ${formatHex(s.virtualSize)} | ${formatHex(s.pointerToRawData)} | ${formatHex(s.sizeOfRawData)} | ${formatPeSectionFlags(s.characteristics)} | ${formatHex(s.characteristics >>> 0, 8)} |`,
        );
      }
    }
    return {
      text: lines.join('\n'),
      summary: `${filtered.length} PE sections`,
    };
  }

  if (parsed.kind === 'macho') {
    const { macho } = parsed;
    const filtered = macho.segments.filter((s) => !filter || matches(s.name));
    lines.push(`### Mach-O Segments (${filtered.length}/${macho.segments.length})`);
    if (filtered.length === 0) {
      lines.push('No segments found.');
    } else {
      lines.push(
        '| Name | VMAddr | VMSize | FileOff | FileSize | InitProt | MaxProt |',
        '| --- | --- | --- | --- | --- | --- | --- |',
      );
      const fmtProt = (p: number) =>
        (p & 1 ? 'R' : '-') + (p & 2 ? 'W' : '-') + (p & 4 ? 'X' : '-');
      for (const s of filtered) {
        lines.push(
          `| ${s.name} | ${formatHex(s.vmaddr)} | ${formatHex(s.vmsize)} | ${formatHex(s.fileoff)} | ${formatHex(s.filesize)} | ${fmtProt(s.initprot)} | ${fmtProt(s.maxprot)} |`,
        );
      }
    }
    return {
      text: lines.join('\n'),
      summary: `${filtered.length} Mach-O segments`,
    };
  }

  lines.push(`Format '${parsed.description}' does not define sections.`);
  return { text: lines.join('\n'), summary: 'No sections' };
}

async function tryDemangleNames(
  names: string[],
  abortSignal: AbortSignal,
): Promise<Map<string, string>> {
  const result = new Map<string, string>();
  const uniqueBases = new Set<string>();
  for (const fullName of names) {
    const base = fullName.split('@')[0];
    if (base.startsWith('_Z') || base.startsWith('_R')) {
      uniqueBases.add(base);
    }
    if (uniqueBases.size >= 200) {
      break;
    }
  }
  if (uniqueBases.size === 0) {
    return result;
  }

  const batch = Array.from(uniqueBases);
  try {
    const { stdout } = await execFileAsync('c++filt', ['--', ...batch], {
      timeout: EXEC_TIMEOUT_MS,
      maxBuffer: EXEC_MAX_BUFFER,
      signal: abortSignal,
    });
    const outLines = stdout.split(/\r?\n/);
    for (let i = 0; i < batch.length && i < outLines.length; i++) {
      const demangled = outLines[i].trim();
      if (demangled && demangled !== batch[i]) {
        result.set(batch[i], demangled);
      }
    }
  } catch {
    // Graceful fallback when c++filt is unavailable
  }
  return result;
}

async function runSymbolsMode(
  displayPath: string,
  resolvedPath: string,
  parsed: ParsedBinary,
  filter: string | undefined,
  rawLimit: number | undefined,
  abortSignal: AbortSignal,
): Promise<{ text: string; summary: string }> {
  const limit = Math.min(Math.max(1, rawLimit ?? DEFAULT_LIST_LIMIT), MAX_LIST_LIMIT);
  const matches = compileFilterMatcher(filter);
  const lines: string[] = [`## Symbols: \`${displayPath}\``, ''];

  if (parsed.kind === 'elf') {
    const all = parsed.elf.symbols;
    const filtered = filter
      ? all.filter((s) =>
          matches(`${s.name} ${s.type} ${s.bind} ${s.section}`),
        )
      : all;
    const shown = filtered.slice(0, limit);
    const demangledMap = await tryDemangleNames(
      shown.map((s) => s.name),
      abortSignal,
    );

    lines.push(
      `Showing ${shown.length} of ${filtered.length} matching symbol(s) (total parsed: ${all.length}, limit: ${limit}).`,
      '',
    );
    if (shown.length > 0) {
      lines.push(
        '| Address | Size | Bind | Type | Section | Table | Name |',
        '| --- | --- | --- | --- | --- | --- | --- |',
      );
      for (const s of shown) {
        const atIdx = s.name.indexOf('@');
        const base = atIdx === -1 ? s.name : s.name.slice(0, atIdx);
        const verSuffix = atIdx === -1 ? '' : s.name.slice(atIdx);
        const demangled = demangledMap.get(base);
        const displayName = demangled
          ? `${demangled}${verSuffix} (${s.name})`
          : s.name;
        lines.push(
          `| ${formatHex(s.value)} | ${s.size.toString()} | ${s.bind} | ${s.type} | ${s.section} | ${s.table} | ${displayName} |`,
        );
      }
    }
    return {
      text: lines.join('\n'),
      summary: `${shown.length}/${filtered.length} symbols`,
    };
  }

  if (parsed.kind === 'pe') {
    const all = parsed.pe.symbols;
    const filtered = filter
      ? all.filter((s) => matches(`${s.kind} ${s.dll} ${s.name}`))
      : all;
    const shown = filtered.slice(0, limit);
    lines.push(
      `Showing ${shown.length} of ${filtered.length} matching symbol(s) (total exports+imports: ${all.length}, limit: ${limit}).`,
      '',
    );
    if (shown.length > 0) {
      lines.push(
        '| Kind | DLL | Address | Ordinal | Name |',
        '| --- | --- | --- | --- | --- |',
      );
      for (const s of shown) {
        lines.push(
          `| ${s.kind} | ${s.dll} | ${s.address} | ${s.ordinal ?? '-'} | ${s.name} |`,
        );
      }
    }
    return {
      text: lines.join('\n'),
      summary: `${shown.length}/${filtered.length} PE symbols`,
    };
  }

  // Fallback to nm -C for Mach-O or other object files if binutils is present
  try {
    const { stdout } = await execFileAsync('nm', ['-C', resolvedPath], {
      timeout: EXEC_TIMEOUT_MS,
      maxBuffer: EXEC_MAX_BUFFER,
      signal: abortSignal,
    });
    const rawLines = stdout
      .split(/\r?\n/)
      .map((l) => l.trimEnd())
      .filter((l) => l.length > 0);
    const filtered = filter ? rawLines.filter((l) => matches(l)) : rawLines;
    const shown = filtered.slice(0, limit);
    lines.push(
      `Showing ${shown.length} of ${filtered.length} matching symbol(s) via \`nm -C\` (limit: ${limit}).`,
      '',
      '```',
      ...shown,
      '```',
    );
    return {
      text: lines.join('\n'),
      summary: `${shown.length}/${filtered.length} symbols`,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    lines.push(
      `Symbol parsing is not supported natively for '${parsed.kind === 'macho' ? parsed.macho.format : parsed.description}' and \`nm\` failed (${msg}).`,
    );
    return { text: lines.join('\n'), summary: 'No symbols' };
  }
}

function cleanObjdumpOutput(rawStdout: string): {
  lines: string[];
  hasInstructions: boolean;
} {
  const rawLines = rawStdout.split(/\r?\n/);
  const out: string[] = [];
  let pendingSectionHeader: string | null = null;
  let hasInstructions = false;

  for (const line of rawLines) {
    const trimmed = line.trim();
    if (!trimmed) {
      if (out.length > 0 && out[out.length - 1] !== '') {
        out.push('');
      }
      continue;
    }
    if (/^.+:\s+file format\s+/.test(trimmed)) {
      continue;
    }
    if (trimmed.startsWith('Disassembly of section ')) {
      pendingSectionHeader = trimmed;
      continue;
    }
    const isInsnOrLabel =
      /^[0-9a-fA-F]+\s+<[^>]+>:/.test(trimmed) ||
      /^[0-9a-fA-F]+:/.test(trimmed);
    if (isInsnOrLabel) {
      hasInstructions = true;
    }
    if (pendingSectionHeader) {
      if (out.length > 0 && out[out.length - 1] !== '') {
        out.push('');
      }
      out.push(pendingSectionHeader);
      pendingSectionHeader = null;
    }
    out.push(line);
  }

  while (out.length > 0 && out[out.length - 1] === '') {
    out.pop();
  }

  return { lines: out, hasInstructions };
}

function findNextDisasmAddress(droppedLines: string[]): string | null {
  for (const line of droppedLines) {
    const insnMatch = /^\s*([0-9a-fA-F]+):[^\t]*\t/.exec(line);
    if (insnMatch) {
      return `0x${insnMatch[1]}`;
    }
    const labelMatch = /^([0-9a-fA-F]+)\s+<[^>]+>:/.exec(line.trim());
    if (labelMatch) {
      return `0x${labelMatch[1]}`;
    }
  }
  for (const line of droppedLines) {
    const anyAddr = /^\s*([0-9a-fA-F]+):/.exec(line);
    if (anyAddr) {
      return `0x${anyAddr[1]}`;
    }
  }
  return null;
}

function resolveSymbolAddressRange(
  parsed: ParsedBinary,
  targetSymbol: string,
): {
  found: boolean;
  isUndefinedImport?: boolean;
  start?: bigint;
  stop?: bigint;
  matchedName?: string;
} {
  if (parsed.kind === 'elf') {
    const exactDefined = parsed.elf.symbols.find(
      (s) =>
        (s.name === targetSymbol || s.name.split('@')[0] === targetSymbol) &&
        s.value > 0n,
    );
    const fuzzyDefined =
      exactDefined ??
      parsed.elf.symbols.find(
        (s) =>
          s.value > 0n &&
          s.name.split('@')[0].toLowerCase() === targetSymbol.toLowerCase(),
      );
    if (fuzzyDefined) {
      const stop =
        fuzzyDefined.size > 0n
          ? fuzzyDefined.value + fuzzyDefined.size
          : fuzzyDefined.value + 0x400n;
      return {
        found: true,
        start: fuzzyDefined.value,
        stop,
        matchedName: fuzzyDefined.name,
      };
    }
    const undefMatch = parsed.elf.symbols.find(
      (s) => s.name === targetSymbol || s.name.split('@')[0] === targetSymbol,
    );
    if (undefMatch && undefMatch.value === 0n) {
      return {
        found: true,
        isUndefinedImport: true,
        matchedName: undefMatch.name,
      };
    }
  } else if (parsed.kind === 'pe') {
    const exp = parsed.pe.symbols.find(
      (s) =>
        s.kind === 'EXPORT' &&
        s.name.toLowerCase() === targetSymbol.toLowerCase() &&
        s.address.startsWith('0x'),
    );
    if (exp) {
      const addr = BigInt(exp.address);
      return {
        found: true,
        start: addr,
        stop: addr + 0x400n,
        matchedName: exp.name,
      };
    }
  }
  return { found: false };
}

async function execObjdump(
  baseFlags: string[],
  targetArgs: string[],
  resolvedPath: string,
  abortSignal: AbortSignal,
): Promise<{ ok: true; stdout: string } | { ok: false; error: string; enoent?: boolean }> {
  try {
    const { stdout } = await execFileAsync(
      'objdump',
      [...baseFlags, ...targetArgs, '--', resolvedPath],
      {
        timeout: EXEC_TIMEOUT_MS,
        maxBuffer: EXEC_MAX_BUFFER,
        signal: abortSignal,
      },
    );
    return { ok: true, stdout };
  } catch (err) {
    if (isNodeError(err) && err.code === 'ENOENT') {
      return {
        ok: false,
        enoent: true,
        error:
          'objdump is not installed or not found on PATH. Pure-TypeScript modes (summary, mitigations, sections, symbols, strings, hexdump) remain available.',
      };
    }
    const msg = err instanceof Error ? err.message : String(err);
    return { ok: false, error: msg };
  }
}

async function runDisasmMode(
  displayPath: string,
  resolvedPath: string,
  parsed: ParsedBinary,
  params: BinaryInspectParams,
  abortSignal: AbortSignal,
): Promise<{
  ok: boolean;
  text: string;
  summary: string;
  errorType?: ToolErrorType;
}> {
  const limit = Math.min(
    Math.max(1, params.limit ?? DEFAULT_DISASM_LIMIT),
    MAX_DISASM_LIMIT,
  );
  const isX86 =
    parsed.kind === 'elf'
      ? parsed.elf.isX86
      : parsed.kind === 'pe'
        ? parsed.pe.isX86
        : parsed.kind === 'macho'
          ? parsed.macho.isX86
          : false;

  const baseFlags = ['-d', '-C'];
  if (isX86) {
    baseFlags.push('-M', 'intel');
  }

  let cleaned: { lines: string[]; hasInstructions: boolean } | null = null;
  let rangeDesc = '';

  if (params.symbol) {
    const sym = params.symbol.trim();
    rangeDesc = `symbol \`${sym}\``;
    const directRes = await execObjdump(
      baseFlags,
      [`--disassemble=${sym}`],
      resolvedPath,
      abortSignal,
    );
    if (!directRes.ok && directRes.enoent) {
      return {
        ok: false,
        text: directRes.error,
        summary: 'objdump unavailable',
        errorType: ToolErrorType.EXECUTION_FAILED,
      };
    }
    if (directRes.ok) {
      const parsedOut = cleanObjdumpOutput(directRes.stdout);
      if (parsedOut.hasInstructions) {
        cleaned = parsedOut;
      }
    }

    // Fallback: resolve symbol address/size from pure-TS symbol tables
    if (!cleaned) {
      const resolvedSym = resolveSymbolAddressRange(parsed, sym);
      if (resolvedSym.isUndefinedImport) {
        return {
          ok: true,
          text: `Symbol \`${resolvedSym.matchedName ?? sym}\` is an undefined external import (UND, address 0x0) with no local function body to disassemble.`,
          summary: `UND symbol ${sym}`,
        };
      }
      if (resolvedSym.found && resolvedSym.start !== undefined && resolvedSym.stop !== undefined) {
        const startHex = formatHex(resolvedSym.start);
        const stopHex = formatHex(resolvedSym.stop);
        rangeDesc = `symbol \`${resolvedSym.matchedName ?? sym}\` (${startHex}..${stopHex})`;
        const rangeRes = await execObjdump(
          baseFlags,
          [`--start-address=${startHex}`, `--stop-address=${stopHex}`],
          resolvedPath,
          abortSignal,
        );
        if (!rangeRes.ok) {
          return {
            ok: false,
            text: `Disassembly failed for ${rangeDesc}: ${rangeRes.error}`,
            summary: 'Disasm failed',
            errorType: ToolErrorType.EXECUTION_FAILED,
          };
        }
        cleaned = cleanObjdumpOutput(rangeRes.stdout);
      }
    }

    if (!cleaned || !cleaned.hasInstructions) {
      return {
        ok: true,
        text: `No disassembly found for symbol \`${sym}\` in \`${displayPath}\`. Try \`mode: "symbols"\` to inspect available symbols or pass \`start_address\`.`,
        summary: `Symbol not found: ${sym}`,
      };
    }
  } else if (params.start_address) {
    const startParsed = parseAddress(params.start_address);
    if (!startParsed.ok) {
      return {
        ok: false,
        text: startParsed.error,
        summary: 'Invalid start_address',
        errorType: ToolErrorType.INVALID_TOOL_PARAMS,
      };
    }
    const startAddr = startParsed.value;
    let stopAddr: bigint;
    if (params.end_address) {
      const endParsed = parseAddress(params.end_address);
      if (!endParsed.ok) {
        return {
          ok: false,
          text: endParsed.error,
          summary: 'Invalid end_address',
          errorType: ToolErrorType.INVALID_TOOL_PARAMS,
        };
      }
      stopAddr = endParsed.value;
    } else {
      stopAddr = startAddr + BigInt(Math.max(0x1000, limit * 16));
    }
    const startHex = formatHex(startAddr);
    const stopHex = formatHex(stopAddr);
    rangeDesc = `${startHex}..${stopHex}`;
    const res = await execObjdump(
      baseFlags,
      [`--start-address=${startHex}`, `--stop-address=${stopHex}`],
      resolvedPath,
      abortSignal,
    );
    if (!res.ok) {
      return {
        ok: false,
        text: `Disassembly failed (${rangeDesc}): ${res.error}`,
        summary: 'Disasm failed',
        errorType: ToolErrorType.EXECUTION_FAILED,
      };
    }
    cleaned = cleanObjdumpOutput(res.stdout);
    if (!cleaned.hasInstructions) {
      return {
        ok: true,
        text: `No executable instructions decoded in range ${rangeDesc} for \`${displayPath}\`. Use \`mode: "sections"\` to check executable section addresses.`,
        summary: 'Empty range',
      };
    }
  } else {
    // Neither symbol nor start_address provided: disassemble entry point or list top functions
    let entryVa: bigint | null = null;
    if (parsed.kind === 'elf' && parsed.elf.entry > 0n) {
      entryVa = parsed.elf.entry;
    } else if (parsed.kind === 'pe' && parsed.pe.entryPointRva > 0) {
      entryVa = parsed.pe.imageBase + BigInt(parsed.pe.entryPointRva);
    }

    if (entryVa !== null) {
      const startHex = formatHex(entryVa);
      const stopHex = formatHex(entryVa + BigInt(Math.max(0x1000, limit * 16)));
      rangeDesc = `entry point ${startHex}`;
      const res = await execObjdump(
        baseFlags,
        [`--start-address=${startHex}`, `--stop-address=${stopHex}`],
        resolvedPath,
        abortSignal,
      );
      if (!res.ok && res.enoent) {
        return {
          ok: false,
          text: res.error,
          summary: 'objdump unavailable',
          errorType: ToolErrorType.EXECUTION_FAILED,
        };
      }
      if (res.ok) {
        const parsedOut = cleanObjdumpOutput(res.stdout);
        if (parsedOut.hasInstructions) {
          cleaned = parsedOut;
        }
      }
    }

    if (!cleaned || !cleaned.hasInstructions) {
      const funcHints =
        parsed.kind === 'elf'
          ? parsed.elf.symbols
              .filter((s) => s.type === 'FUNC' && s.value > 0n)
              .slice(0, 20)
              .map((s) => `${s.name} (${formatHex(s.value)})`)
          : parsed.kind === 'pe'
            ? parsed.pe.symbols
                .filter((s) => s.kind === 'EXPORT')
                .slice(0, 20)
                .map((s) => `${s.name} (${s.address})`)
            : [];
      const hintBody =
        funcHints.length > 0
          ? `Top symbols:\n- ${funcHints.join('\n- ')}`
          : 'Use `mode: "sections"` or `mode: "symbols"` to locate code addresses.';
      return {
        ok: true,
        text: `No entry point instructions found for \`${displayPath}\`. Specify \`symbol\` or \`start_address\` for \`mode: "disasm"\`.\n\n${hintBody}`,
        summary: 'Specify symbol or start_address',
      };
    }
  }

  const totalLines = cleaned.lines.length;
  const truncated = totalLines > limit;
  const kept = truncated ? cleaned.lines.slice(0, limit) : cleaned.lines;
  const nextAddr = truncated
    ? findNextDisasmAddress(cleaned.lines.slice(limit))
    : null;

  const outLines = [
    `## Disassembly: \`${displayPath}\` (${rangeDesc})`,
    '',
    '```asm',
    ...kept,
    '```',
  ];
  if (truncated) {
    outLines.push(
      '',
      `Truncated at ${limit} of ${totalLines} line(s).${nextAddr ? ` Continue with \`start_address: "${nextAddr}"\`.` : ''}`,
    );
  }
  return {
    ok: true,
    text: outLines.join('\n'),
    summary: `${kept.length} disasm lines${truncated ? ' (truncated)' : ''}`,
  };
}

// --- Streamed ASCII + UTF-16LE Strings Scanner ---

interface StringMatch {
  offset: number;
  encoding: 'ascii' | 'utf16le';
  text: string;
  truncatedItem: boolean;
}

interface ActiveRun {
  active: boolean;
  startOffset: number;
  codes: number[];
  totalLength: number;
}

function createActiveRun(): ActiveRun {
  return { active: false, startOffset: 0, codes: [], totalLength: 0 };
}

function flushActiveRun(
  run: ActiveRun,
  encoding: 'ascii' | 'utf16le',
  minLength: number,
  matcher: (s: string) => boolean,
  out: StringMatch[],
): void {
  if (!run.active) {
    return;
  }
  if (run.totalLength >= minLength) {
    const text = String.fromCharCode(...run.codes);
    if (matcher(text)) {
      out.push({
        offset: run.startOffset,
        encoding,
        text,
        truncatedItem: run.totalLength > MAX_STRING_DISPLAY_CHARS,
      });
    }
  }
  run.active = false;
  run.codes.length = 0;
  run.totalLength = 0;
}

function pushCharToRun(run: ActiveRun, startOffset: number, code: number): void {
  if (!run.active) {
    run.active = true;
    run.startOffset = startOffset;
    run.codes.length = 0;
    run.totalLength = 0;
  }
  if (run.codes.length < MAX_STRING_DISPLAY_CHARS) {
    run.codes.push(code);
  }
  run.totalLength++;
}

async function runStringsMode(
  displayPath: string,
  fh: fsp.FileHandle,
  fileSize: number,
  offset: number,
  rawMinLength: number | undefined,
  filter: string | undefined,
  rawLimit: number | undefined,
  abortSignal: AbortSignal,
): Promise<{ text: string; summary: string }> {
  const minLength = Math.min(
    Math.max(
      MIN_STRINGS_MIN_LENGTH,
      rawMinLength ?? DEFAULT_STRINGS_MIN_LENGTH,
    ),
    MAX_STRINGS_MIN_LENGTH,
  );
  const limit = Math.min(Math.max(1, rawLimit ?? DEFAULT_LIST_LIMIT), MAX_LIST_LIMIT);
  const matcher = compileFilterMatcher(filter);

  if (offset >= fileSize) {
    return {
      text: `## Strings: \`${displayPath}\`\n\nOffset ${formatHex(offset)} is at or beyond EOF (${formatBytes(fileSize)}).`,
      summary: '0 strings (at EOF)',
    };
  }

  const scanCapEnd = Math.min(fileSize, offset + MAX_STRINGS_SCAN_BYTES);
  const chunkBuf = Buffer.allocUnsafe(STRINGS_CHUNK_BYTES);
  const asciiRun = createActiveRun();
  const utf16EvenRun = createActiveRun();
  const utf16OddRun = createActiveRun();
  let pendingEvenByte: number | null = null;
  let pendingOddByte: number | null = null;

  const collected: StringMatch[] = [];
  let pos = offset;
  let hitScanCap = false;
  let stoppedAtLimit = false;

  while (pos < scanCapEnd) {
    if (abortSignal.aborted) {
      throw new Error('Aborted');
    }
    const toRead = Math.min(STRINGS_CHUNK_BYTES, scanCapEnd - pos);
    const { bytesRead } = await fh.read(chunkBuf, 0, toRead, pos);
    if (bytesRead === 0) {
      break;
    }

    for (let i = 0; i < bytesRead; i++) {
      const absOff = pos + i;
      const b = chunkBuf[i];

      // ASCII scanner
      if (b >= 0x20 && b <= 0x7e) {
        pushCharToRun(asciiRun, absOff, b);
      } else {
        flushActiveRun(asciiRun, 'ascii', minLength, matcher, collected);
      }

      // UTF-16LE scanners (even and odd byte alignments)
      if (absOff % 2 === 0) {
        pendingEvenByte = b;
        if (pendingOddByte !== null) {
          if (pendingOddByte >= 0x20 && pendingOddByte <= 0x7e && b === 0x00) {
            pushCharToRun(utf16OddRun, absOff - 1, pendingOddByte);
          } else {
            flushActiveRun(
              utf16OddRun,
              'utf16le',
              minLength,
              matcher,
              collected,
            );
          }
          pendingOddByte = null;
        }
      } else {
        pendingOddByte = b;
        if (pendingEvenByte !== null) {
          if (
            pendingEvenByte >= 0x20 &&
            pendingEvenByte <= 0x7e &&
            b === 0x00
          ) {
            pushCharToRun(utf16EvenRun, absOff - 1, pendingEvenByte);
          } else {
            flushActiveRun(
              utf16EvenRun,
              'utf16le',
              minLength,
              matcher,
              collected,
            );
          }
          pendingEvenByte = null;
        }
      }
    }

    pos += bytesRead;

    // Early stop once we have strictly > limit matches and no older open run
    if (collected.length > limit) {
      collected.sort((a, b) => a.offset - b.offset);
      const cutoffOffset = collected[limit - 1].offset;
      const hasOlderOpenRun =
        (asciiRun.active && asciiRun.startOffset <= cutoffOffset) ||
        (utf16EvenRun.active && utf16EvenRun.startOffset <= cutoffOffset) ||
        (utf16OddRun.active && utf16OddRun.startOffset <= cutoffOffset);
      if (!hasOlderOpenRun) {
        stoppedAtLimit = true;
        break;
      }
    }
  }

  if (!stoppedAtLimit) {
    flushActiveRun(asciiRun, 'ascii', minLength, matcher, collected);
    flushActiveRun(utf16EvenRun, 'utf16le', minLength, matcher, collected);
    flushActiveRun(utf16OddRun, 'utf16le', minLength, matcher, collected);
    if (pos >= scanCapEnd && scanCapEnd < fileSize) {
      hitScanCap = true;
    }
  }

  collected.sort((a, b) => a.offset - b.offset);
  const hasMore = collected.length > limit;
  const shown = collected.slice(0, limit);
  const nextOffset = hasMore
    ? collected[limit].offset
    : pos < fileSize
      ? pos
      : null;

  const lines: string[] = [
    `## Strings: \`${displayPath}\` (offset ${formatHex(offset)}, min_length=${minLength}${filter ? `, filter="${filter}"` : ''})`,
    '',
  ];
  if (shown.length === 0) {
    lines.push('No matching printable strings found.');
  } else {
    lines.push(
      '```',
      ...shown.map(
        (m) =>
          `${formatHex(m.offset, 8)}: [${m.encoding}] ${m.text}${m.truncatedItem ? '...' : ''}`,
      ),
      '```',
    );
  }

  const notices: string[] = [];
  if (hasMore) {
    notices.push(`Output capped at ${limit} string(s).`);
  }
  if (hitScanCap) {
    notices.push(
      `Scan capped at ${formatBytes(MAX_STRINGS_SCAN_BYTES)} from offset ${formatHex(offset)}.`,
    );
  }
  if ((hasMore || hitScanCap) && nextOffset !== null) {
    notices.push(`Continue with \`offset: "${formatHex(nextOffset)}"\`.`);
  }
  if (notices.length > 0) {
    lines.push('', notices.join(' '));
  }

  return {
    text: lines.join('\n'),
    summary: `${shown.length} string(s)${hasMore || hitScanCap ? ' (more available)' : ''}`,
  };
}

// --- Pure-TS Hexdump ---

async function runHexdumpMode(
  displayPath: string,
  fh: fsp.FileHandle,
  fileSize: number,
  offset: number,
  rawLength: number | undefined,
): Promise<{ text: string; summary: string }> {
  const length = Math.min(
    Math.max(1, rawLength ?? DEFAULT_HEXDUMP_LENGTH),
    MAX_HEXDUMP_LENGTH,
  );
  if (offset >= fileSize) {
    return {
      text: `## Hexdump: \`${displayPath}\`\n\nOffset ${formatHex(offset)} is at or beyond EOF (${formatBytes(fileSize)}).`,
      summary: '0 bytes (at EOF)',
    };
  }

  const buf = await readExactRange(fh, fileSize, offset, length, MAX_HEXDUMP_LENGTH);
  const addrWidth = Math.max(8, (offset + buf.length).toString(16).length);
  const dumpLines: string[] = [];

  for (let i = 0; i < buf.length; i += 16) {
    const lineAddr = (offset + i).toString(16).padStart(addrWidth, '0');
    const rowLen = Math.min(16, buf.length - i);
    const hexGroups: string[] = [];
    let ascii = '';

    for (let j = 0; j < 16; j += 2) {
      if (j < rowLen) {
        const b0 = buf[i + j].toString(16).padStart(2, '0');
        const b1 =
          j + 1 < rowLen ? buf[i + j + 1].toString(16).padStart(2, '0') : '  ';
        hexGroups.push(`${b0}${b1}`);
      } else {
        hexGroups.push('    ');
      }
    }
    for (let j = 0; j < rowLen; j++) {
      const b = buf[i + j];
      ascii += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.';
    }
    dumpLines.push(`${lineAddr}: ${hexGroups.join(' ')}  ${ascii}`);
  }

  const endOffset = offset + buf.length;
  const remaining = fileSize - endOffset;
  const out = [
    `## Hexdump: \`${displayPath}\` (offset ${formatHex(offset)}, ${buf.length} bytes of ${formatBytes(fileSize)})`,
    '',
    '```',
    ...dumpLines,
    '```',
  ];
  if (remaining > 0) {
    out.push(
      '',
      `${remaining} byte(s) remaining after ${formatHex(endOffset)}. Continue with \`offset: "${formatHex(endOffset)}"\`.`,
    );
  }
  return {
    text: out.join('\n'),
    summary: `${buf.length} bytes @ ${formatHex(offset)}`,
  };
}

// --- Tool Invocation & Declaration ---

class BinaryInspectInvocation extends BaseToolInvocation<
  BinaryInspectParams,
  ToolResult
> {
  private readonly resolvedPath: string;

  constructor(
    private readonly config: Config,
    params: BinaryInspectParams,
    messageBus: MessageBus,
    toolName?: string,
    toolDisplayName?: string,
  ) {
    super(params, messageBus, toolName, toolDisplayName);
    try {
      this.resolvedPath = resolveInspectPath(this.config, this.params.file_path);
    } catch {
      const targetDir = resolveActiveWorkspaceDir(
        this.config,
        this.params.file_path,
      );
      const sanitizedPath = resolveDefensiveToolPath(
        this.params.file_path,
        targetDir,
      );
      this.resolvedPath = path.resolve(targetDir, sanitizedPath);
    }
  }

  getDescription(): string {
    const targetDir = resolveActiveWorkspaceDir(
      this.config,
      this.params.file_path,
    );
    const relativePath = makeRelative(this.resolvedPath, targetDir);
    const mode = this.params.mode ?? 'summary';
    return `${mode}: ${shortenPath(relativePath)}`;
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

  async execute(options: ExecuteOptions): Promise<ToolResult> {
    if (options.abortSignal.aborted) {
      return {
        llmContent: 'Binary inspection aborted.',
        returnDisplay: 'Aborted',
        error: {
          message: 'Binary inspection aborted.',
          type: ToolErrorType.EXECUTION_FAILED,
        },
      };
    }

    let targetPath: string;
    try {
      targetPath = resolveInspectPath(this.config, this.params.file_path);
    } catch (err) {
      const msg = `Failed to resolve path: ${err instanceof Error ? err.message : String(err)}`;
      return {
        llmContent: msg,
        returnDisplay: 'Invalid path.',
        error: {
          message: msg,
          type: ToolErrorType.INVALID_TOOL_PARAMS,
        },
      };
    }

    const validationError = this.config.validatePathAccess(targetPath, 'read');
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

    let stat: fs.Stats;
    try {
      stat = await fsp.stat(targetPath);
    } catch (err) {
      if (isNodeError(err)) {
        if (err.code === 'ENOENT') {
          const msg = `File not found: ${targetPath}`;
          return {
            llmContent: msg,
            returnDisplay: 'File not found.',
            error: { message: msg, type: ToolErrorType.FILE_NOT_FOUND },
          };
        }
        if (err.code === 'EACCES' || err.code === 'EPERM') {
          const msg = `Permission denied: ${targetPath}`;
          return {
            llmContent: msg,
            returnDisplay: 'Permission denied.',
            error: { message: msg, type: ToolErrorType.PERMISSION_DENIED },
          };
        }
      }
      const msg = `Failed to stat file '${targetPath}': ${err instanceof Error ? err.message : String(err)}`;
      return {
        llmContent: msg,
        returnDisplay: 'Read failure.',
        error: { message: msg, type: ToolErrorType.READ_CONTENT_FAILURE },
      };
    }

    if (stat.isDirectory()) {
      const msg = `Target path '${targetPath}' is a directory, not a regular file.`;
      return {
        llmContent: msg,
        returnDisplay: 'Target is a directory.',
        error: { message: msg, type: ToolErrorType.TARGET_IS_DIRECTORY },
      };
    }

    if (!stat.isFile()) {
      const msg = `Target path '${targetPath}' is not a regular file.`;
      return {
        llmContent: msg,
        returnDisplay: 'Not a regular file.',
        error: { message: msg, type: ToolErrorType.READ_CONTENT_FAILURE },
      };
    }

    const targetDir = resolveActiveWorkspaceDir(
      this.config,
      this.params.file_path,
    );
    const displayPath = makeRelative(targetPath, targetDir);
    const mode: BinaryInspectMode = this.params.mode ?? 'summary';

    let fh: fsp.FileHandle | null = null;
    try {
      fh = await fsp.open(targetPath, 'r');
      const fdStat = await fh.stat();
      if (!fdStat.isFile()) {
        const msg = `Target path '${targetPath}' is not a regular file.`;
        return {
          llmContent: msg,
          returnDisplay: 'Not a regular file.',
          error: { message: msg, type: ToolErrorType.READ_CONTENT_FAILURE },
        };
      }
      const fileSize = fdStat.size;

      if (mode === 'hexdump') {
        const offParsed = parseByteOffset(this.params.offset);
        if (!offParsed.ok) {
          return {
            llmContent: offParsed.error,
            returnDisplay: 'Invalid offset.',
            error: {
              message: offParsed.error,
              type: ToolErrorType.INVALID_TOOL_PARAMS,
            },
          };
        }
        const res = await runHexdumpMode(
          displayPath,
          fh,
          fileSize,
          offParsed.value,
          this.params.length,
        );
        return this.okResult(res.text, res.summary);
      }

      if (mode === 'strings') {
        const offParsed = parseByteOffset(this.params.offset);
        if (!offParsed.ok) {
          return {
            llmContent: offParsed.error,
            returnDisplay: 'Invalid offset.',
            error: {
              message: offParsed.error,
              type: ToolErrorType.INVALID_TOOL_PARAMS,
            },
          };
        }
        const res = await runStringsMode(
          displayPath,
          fh,
          fileSize,
          offParsed.value,
          this.params.min_length,
          this.params.filter,
          this.params.limit,
          options.abortSignal,
        );
        return this.okResult(res.text, res.summary);
      }

      const parsed = await inspectBinaryHeaders(fh, fileSize);

      switch (mode) {
        case 'summary': {
          const res = await runSummaryMode(
            displayPath,
            targetPath,
            fileSize,
            parsed,
            options.abortSignal,
          );
          return this.okResult(res.text, res.summary);
        }
        case 'mitigations': {
          const res = runMitigationsMode(displayPath, parsed);
          return this.okResult(res.text, res.summary);
        }
        case 'sections': {
          const res = runSectionsMode(displayPath, parsed, this.params.filter);
          return this.okResult(res.text, res.summary);
        }
        case 'symbols': {
          const res = await runSymbolsMode(
            displayPath,
            targetPath,
            parsed,
            this.params.filter,
            this.params.limit,
            options.abortSignal,
          );
          return this.okResult(res.text, res.summary);
        }
        case 'disasm': {
          const res = await runDisasmMode(
            displayPath,
            targetPath,
            parsed,
            this.params,
            options.abortSignal,
          );
          if (!res.ok) {
            return {
              llmContent: res.text,
              returnDisplay: res.summary,
              error: {
                message: res.text,
                type: res.errorType ?? ToolErrorType.EXECUTION_FAILED,
              },
            };
          }
          return this.okResult(res.text, res.summary);
        }
        default: {
          const msg = `Unsupported mode '${String(mode)}'.`;
          return {
            llmContent: msg,
            returnDisplay: 'Invalid mode.',
            error: {
              message: msg,
              type: ToolErrorType.INVALID_TOOL_PARAMS,
            },
          };
        }
      }
    } catch (err) {
      const msg = `Binary inspection failed for '${targetPath}': ${err instanceof Error ? err.message : String(err)}`;
      return {
        llmContent: msg,
        returnDisplay: 'Inspection failed.',
        error: {
          message: msg,
          type: ToolErrorType.EXECUTION_FAILED,
        },
      };
    } finally {
      if (fh) {
        await fh.close().catch(() => {});
      }
    }
  }

  private okResult(text: string, summary: string): ToolResult {
    return {
      llmContent: text,
      display: {
        name: BINARY_INSPECT_DISPLAY_NAME,
        description: this.getDescription(),
        resultSummary: summary,
        result: { type: 'text', text },
      },
      returnDisplay: text,
    };
  }
}

/**
 * Read-only, bounded static binary analysis and reverse-engineering triage tool.
 */
export class BinaryInspectTool extends BaseDeclarativeTool<
  BinaryInspectParams,
  ToolResult
> {
  static readonly Name = BINARY_INSPECT_TOOL_NAME;

  constructor(
    private readonly config: Config,
    messageBus: MessageBus,
  ) {
    super(
      BinaryInspectTool.Name,
      BINARY_INSPECT_DISPLAY_NAME,
      BINARY_INSPECT_DESCRIPTION,
      Kind.Read,
      BINARY_INSPECT_SCHEMA,
      messageBus,
      true,
      false,
    );
  }

  override validateToolParams(params: BinaryInspectParams): string | null {
    const schemaParams =
      params &&
      typeof params === 'object' &&
      typeof params.offset === 'number' &&
      Number.isFinite(params.offset)
        ? { ...params, offset: String(params.offset) }
        : params;
    const schemaError = super.validateToolParams(schemaParams);
    if (schemaError) {
      return schemaError;
    }
    return this.validateToolParamValues(params);
  }

  protected override validateToolParamValues(
    params: BinaryInspectParams,
  ): string | null {
    if (params.file_path.trim() === '') {
      return "The 'file_path' parameter must be non-empty.";
    }

    let resolvedPath: string;
    try {
      resolvedPath = resolveInspectPath(this.config, params.file_path);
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

    if (params.mode !== undefined && !VALID_MODES.has(params.mode)) {
      return `Invalid mode '${String(params.mode)}'.`;
    }

    if (params.offset !== undefined) {
      const off = parseByteOffset(params.offset);
      if (!off.ok) {
        return off.error;
      }
    }

    let startAddr: bigint | null = null;
    if (params.start_address !== undefined) {
      const parsedStart = parseAddress(params.start_address);
      if (!parsedStart.ok) {
        return parsedStart.error;
      }
      startAddr = parsedStart.value;
    }

    if (params.end_address !== undefined) {
      const parsedEnd = parseAddress(params.end_address);
      if (!parsedEnd.ok) {
        return parsedEnd.error;
      }
      if (startAddr !== null && parsedEnd.value <= startAddr) {
        return "'end_address' must be greater than 'start_address'.";
      }
    }

    if (params.symbol !== undefined) {
      if (params.symbol.includes('\0')) {
        return "'symbol' contains invalid NUL bytes.";
      }
      if (params.symbol.trim() === '') {
        return "'symbol' must be non-empty when provided.";
      }
      if (params.symbol.length > 512) {
        return "'symbol' exceeds maximum length of 512 characters.";
      }
    }

    if (params.filter !== undefined && params.filter.includes('\0')) {
      return "'filter' contains invalid NUL bytes.";
    }

    return null;
  }

  protected createInvocation(
    params: BinaryInspectParams,
    messageBus: MessageBus,
    toolName?: string,
    toolDisplayName?: string,
  ): ToolInvocation<BinaryInspectParams, ToolResult> {
    return new BinaryInspectInvocation(
      this.config,
      params,
      messageBus,
      toolName,
      toolDisplayName,
    );
  }
}
