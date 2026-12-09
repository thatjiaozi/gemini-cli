/**
 * @license
 * Copyright 2026 Google LLC
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, it, expect } from 'vitest';
import {
  getToolFamily,
  isLocalToolFamilyModel,
} from './modelFamilyService.js';
import {
  DEFAULT_LEGACY_SET,
  GEMINI_3_SET,
  LOCAL_SET,
  getToolSet,
} from './coreTools.js';

interface JsonSchemaObject {
  type?: string;
  properties?: Record<string, JsonSchemaObject>;
  required?: string[];
  items?: JsonSchemaObject;
}

describe('local tool family & LOCAL_SET definitions', () => {
  it('routes local/open-weights models to local ToolFamily while preserving Gemini families', () => {
    expect(getToolFamily('qwen')).toBe('local');
    expect(getToolFamily('qwen3-coder')).toBe('local');
    expect(getToolFamily('  Qwen2.5-Coder-32B  ')).toBe('local');
    expect(getToolFamily('local-model')).toBe('local');
    expect(getToolFamily('llama-3.3-70b')).toBe('local');
    expect(getToolFamily('deepseek-r1')).toBe('local');
    expect(getToolFamily('mistral-small')).toBe('local');
    expect(getToolFamily('codestral-latest')).toBe('local');
    expect(getToolFamily('yi-coder-9b')).toBe('local');

    expect(isLocalToolFamilyModel('qwen3-coder')).toBe(true);
    expect(isLocalToolFamilyModel('gemini-2.5-pro')).toBe(false);
    expect(isLocalToolFamilyModel('')).toBe(false);
    expect(isLocalToolFamilyModel(undefined)).toBe(false);

    expect(getToolFamily('gemini-2.5-pro')).toBe('default-legacy');
    expect(getToolFamily('gemini-3-pro-preview')).toBe('gemini-3');
    expect(getToolFamily(undefined)).toBe('default-legacy');

    expect(getToolSet('qwen')).toBe(LOCAL_SET);
    expect(getToolSet('gemini-2.5-pro')).toBe(DEFAULT_LEGACY_SET);
    expect(getToolSet('gemini-3-pro-preview')).toBe(GEMINI_3_SET);
  });

  it('includes upgraded Track 3 parameters in LOCAL_SET schemas', () => {
    const replaceSchema = LOCAL_SET.replace
      .parametersJsonSchema as JsonSchemaObject;
    expect(replaceSchema.required).toEqual(['file_path']);
    expect(replaceSchema.properties).not.toHaveProperty('instruction');
    expect(replaceSchema.properties).toHaveProperty('edits');
    expect(replaceSchema.properties?.['edits']?.type).toBe('array');
    expect(replaceSchema.properties?.['edits']?.items?.required).toEqual([
      'old_string',
      'new_string',
    ]);
    expect(
      replaceSchema.properties?.['edits']?.items?.properties,
    ).toHaveProperty('allow_multiple');

    const readSchema = LOCAL_SET.read_file
      .parametersJsonSchema as JsonSchemaObject;
    expect(readSchema.properties).toHaveProperty('show_line_numbers');
    expect(readSchema.properties?.['show_line_numbers']?.type).toBe('boolean');

    const rgSchema = LOCAL_SET.grep_search_ripgrep
      .parametersJsonSchema as JsonSchemaObject;
    expect(rgSchema.properties).toHaveProperty('include_hidden');
    expect(rgSchema.properties?.['include_hidden']?.type).toBe('boolean');
    expect(rgSchema.properties).toHaveProperty('search_binary');
    expect(rgSchema.properties?.['search_binary']?.type).toBe('boolean');

    const shellDefault = LOCAL_SET.run_shell_command(false, true, false);
    const shellSchema = shellDefault.parametersJsonSchema as JsonSchemaObject;
    expect(shellSchema.properties).toHaveProperty('timeout_ms');
    expect(shellSchema.properties?.['timeout_ms']?.type).toBe('integer');
    expect(shellSchema.properties).not.toHaveProperty('additional_permissions');

    const shellSandboxed = LOCAL_SET.run_shell_command(false, true, true);
    const shellSandboxedSchema =
      shellSandboxed.parametersJsonSchema as JsonSchemaObject;
    expect(shellSandboxedSchema.properties).toHaveProperty(
      'additional_permissions',
    );

    const skillDecl = LOCAL_SET.activate_skill(['my-skill']);
    const skillSchema = skillDecl.parametersJsonSchema as JsonSchemaObject;
    expect(skillSchema.properties?.['name']).toHaveProperty('enum', [
      'my-skill',
    ]);

    const emptySkillDecl = LOCAL_SET.activate_skill([]);
    const emptySkillSchema =
      emptySkillDecl.parametersJsonSchema as JsonSchemaObject;
    expect(emptySkillSchema.properties?.['name']).not.toHaveProperty('enum');
  });

  it('reduces total JSON character length of core tools for qwen by at least 45% vs gemini-2.5-pro', () => {
    const qwenSet = getToolSet('qwen');
    const legacySet = getToolSet('gemini-2.5-pro');

    const serializeCoreTools = (set: typeof LOCAL_SET) =>
      JSON.stringify([
        set.read_file,
        set.write_file,
        set.replace,
        set.grep_search_ripgrep,
        set.glob,
        set.list_directory,
        set.run_shell_command(false, true, false),
      ]);

    const qwenLen = serializeCoreTools(qwenSet).length;
    const legacyLen = serializeCoreTools(legacySet).length;

    expect(qwenLen).toBeLessThanOrEqual(legacyLen * 0.55);
  });
});
