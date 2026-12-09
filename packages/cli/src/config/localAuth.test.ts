/**
 * @license
 * Copyright 2026 Google LLC
 * SPDX-License-Identifier: Apache-2.0
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act } from 'react';
import { renderHook } from '../test-utils/render.js';
import { useAuthCommand } from '../ui/auth/useAuth.js';
import { AuthState } from '../ui/types.js';
import {
  AuthType,
  DEFAULT_LOCAL_MODEL,
  DEFAULT_LOCAL_OPENAI_BASE_URL,
  ExitCodes,
  GEMINI_MODEL_ALIAS_AUTO,
  OutputFormat,
  coreEvents,
  debugLogger,
  makeFakeConfig,
} from '@google/gemini-cli-core';
import type { Config } from '@google/gemini-cli-core';
import {
  loadCliConfig,
  parseArguments,
  resolveLocalModeEnv,
} from './config.js';
import {
  createTestMergedSettings,
  type LoadedSettings,
} from './settings.js';
import { validateAuthMethod } from './auth.js';
import { validateNonInteractiveAuth } from '../validateNonInterActiveAuth.js';

vi.mock('@google/gemini-cli-core', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('@google/gemini-cli-core')>();
  return {
    ...actual,
    loadApiKey: vi.fn().mockResolvedValue(null),
  };
});

vi.mock('./settings.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./settings.js')>();
  return {
    ...actual,
    loadEnvironment: vi.fn(),
    loadSettings: vi.fn(() => ({
      merged: actual.createTestMergedSettings(),
    })),
  };
});

vi.mock('./sandboxConfig.js', () => ({
  loadSandboxConfig: vi.fn(async () => undefined),
}));

const LOCAL_AND_AUTH_ENV_KEYS = [
  'GEMINI_LOCAL',
  'GEMINI_LOCAL_URL',
  'GEMINI_OPENAI_BASE_URL',
  'OPENAI_BASE_URL',
  'GEMINI_LOCAL_MODEL',
  'GEMINI_MODEL',
  'GEMINI_API_KEY',
  'GOOGLE_API_KEY',
  'GOOGLE_CLOUD_PROJECT',
  'GOOGLE_CLOUD_PROJECT_ID',
  'GOOGLE_CLOUD_LOCATION',
  'GOOGLE_GENAI_USE_VERTEXAI',
  'GOOGLE_GENAI_USE_GCA',
  'GOOGLE_GEMINI_BASE_URL',
  'CLOUD_SHELL',
  'GEMINI_CLI_USE_COMPUTE_ADC',
] as const;

describe('localAuth', () => {
  let originalArgv: string[];
  let savedEnv: Record<string, string | undefined>;

  beforeEach(() => {
    originalArgv = process.argv;
    savedEnv = {};
    for (const key of LOCAL_AND_AUTH_ENV_KEYS) {
      savedEnv[key] = process.env[key];
      delete process.env[key];
    }
  });

  afterEach(() => {
    process.argv = originalArgv;
    for (const key of LOCAL_AND_AUTH_ENV_KEYS) {
      if (savedEnv[key] !== undefined) {
        process.env[key] = savedEnv[key];
      } else {
        delete process.env[key];
      }
    }
    vi.restoreAllMocks();
  });

  describe('parseArguments', () => {
    it('parses --local flag', async () => {
      process.argv = ['node', 'gemini', '--local'];
      const argv = await parseArguments(createTestMergedSettings());
      expect(argv.local).toBe(true);
      expect(argv.baseUrl).toBeUndefined();
    });

    it('parses --base-url flag', async () => {
      process.argv = [
        'node',
        'gemini',
        '--base-url',
        'http://127.0.0.1:8080',
        '-m',
        'qwen',
        '-p',
        'explain this file',
      ];
      const argv = await parseArguments(createTestMergedSettings());
      expect(argv.baseUrl).toBe('http://127.0.0.1:8080');
      expect(argv.model).toBe('qwen');
      expect(argv.prompt).toBe('explain this file');
    });

    it('leaves local and baseUrl undefined by default', async () => {
      process.argv = ['node', 'gemini'];
      const argv = await parseArguments(createTestMergedSettings());
      expect(argv.local).toBeUndefined();
      expect(argv.baseUrl).toBeUndefined();
    });
  });

  describe('resolveLocalModeEnv', () => {
    it('returns isLocal: false when no local flags, env vars, or qwen model are set', () => {
      expect(resolveLocalModeEnv({}, undefined, {})).toEqual({
        isLocal: false,
      });
      expect(resolveLocalModeEnv({}, 'gemini-2.5-pro', {})).toEqual({
        isLocal: false,
      });
    });

    it('enables local mode for --local with default base URL', () => {
      expect(resolveLocalModeEnv({ local: true }, undefined, {})).toEqual({
        isLocal: true,
        baseUrl: DEFAULT_LOCAL_OPENAI_BASE_URL,
      });
    });

    it('enables local mode for --base-url and prioritizes it over env vars', () => {
      expect(
        resolveLocalModeEnv(
          { baseUrl: '  http://127.0.0.1:9000  ' },
          undefined,
          { OPENAI_BASE_URL: 'http://127.0.0.1:8080' },
        ),
      ).toEqual({
        isLocal: true,
        baseUrl: 'http://127.0.0.1:9000',
      });
    });

    it('enables local mode for GEMINI_LOCAL=1', () => {
      expect(
        resolveLocalModeEnv({}, undefined, { GEMINI_LOCAL: '1' }),
      ).toEqual({
        isLocal: true,
        baseUrl: DEFAULT_LOCAL_OPENAI_BASE_URL,
      });
    });

    it('enables local mode for OPENAI_BASE_URL and GEMINI_LOCAL_URL', () => {
      expect(
        resolveLocalModeEnv({}, undefined, {
          OPENAI_BASE_URL: 'http://127.0.0.1:8080',
        }),
      ).toEqual({
        isLocal: true,
        baseUrl: 'http://127.0.0.1:8080',
      });

      expect(
        resolveLocalModeEnv({}, undefined, {
          GEMINI_LOCAL_URL: 'http://localhost:11434',
        }),
      ).toEqual({
        isLocal: true,
        baseUrl: 'http://localhost:11434',
      });
    });

    it('enables local mode when specified model matches qwen*', () => {
      expect(resolveLocalModeEnv({}, 'qwen', {})).toEqual({
        isLocal: true,
        baseUrl: DEFAULT_LOCAL_OPENAI_BASE_URL,
      });
      expect(resolveLocalModeEnv({}, 'Qwen2.5-Coder-7B', {})).toEqual({
        isLocal: true,
        baseUrl: DEFAULT_LOCAL_OPENAI_BASE_URL,
      });
    });
  });

  describe('loadCliConfig local mode resolution', () => {
    it('sets GEMINI_LOCAL/GEMINI_LOCAL_URL and defaults model to qwen when --local is passed', async () => {
      process.argv = ['node', 'gemini', '--local', '-p', 'explain'];
      const settings = createTestMergedSettings();
      const argv = await parseArguments(settings);
      const config = await loadCliConfig(settings, 'local-session', argv, {
        skipExtensions: true,
      });

      expect(process.env['GEMINI_LOCAL']).toBe('1');
      expect(process.env['GEMINI_LOCAL_URL']).toBe(
        DEFAULT_LOCAL_OPENAI_BASE_URL,
      );
      expect(config.getModel()).toBe(DEFAULT_LOCAL_MODEL);
    });

    it('overrides auto model with GEMINI_LOCAL_MODEL or qwen in local mode', async () => {
      process.argv = ['node', 'gemini', '--local', '-m', GEMINI_MODEL_ALIAS_AUTO];
      process.env['GEMINI_LOCAL_MODEL'] = 'qwen2.5-coder';
      const settings = createTestMergedSettings();
      const argv = await parseArguments(settings);
      const config = await loadCliConfig(settings, 'local-session', argv, {
        skipExtensions: true,
      });

      expect(config.getModel()).toBe('qwen2.5-coder');
    });

    it('sets local env vars for --base-url and -m qwen', async () => {
      process.argv = [
        'node',
        'gemini',
        '--base-url',
        'http://127.0.0.1:9999',
        '-m',
        'qwen',
        '-p',
        'hi',
      ];
      const settings = createTestMergedSettings();
      const argv = await parseArguments(settings);
      const config = await loadCliConfig(settings, 'local-session', argv, {
        skipExtensions: true,
      });

      expect(process.env['GEMINI_LOCAL']).toBe('1');
      expect(process.env['GEMINI_LOCAL_URL']).toBe('http://127.0.0.1:9999');
      expect(config.getModel()).toBe('qwen');
    });
  });

  describe('validateAuthMethod', () => {
    it('returns null for AuthType.LOCAL_OPENAI without any API key', async () => {
      expect(await validateAuthMethod(AuthType.LOCAL_OPENAI)).toBeNull();
    });
  });

  describe('validateNonInteractiveAuth', () => {
    function createMockSettings(enforcedType?: AuthType): LoadedSettings {
      return {
        system: { path: '', settings: {} },
        systemDefaults: { path: '', settings: {} },
        user: { path: '', settings: {} },
        workspace: { path: '', settings: {} },
        errors: [],
        setValue: vi.fn(),
        merged: {
          security: {
            auth: {
              enforcedType,
            },
          },
        },
        isTrusted: true,
        migratedInMemoryScopes: new Set(),
        forScope: vi.fn(),
        computeMergedSettings: vi.fn(),
      } as unknown as LoadedSettings;
    }

    function createMockConfig(
      outputFormat: OutputFormat = OutputFormat.TEXT,
    ): Config {
      const config = makeFakeConfig();
      config.getOutputFormat = vi.fn().mockReturnValue(outputFormat);
      return config;
    }

    it('uses LOCAL_OPENAI when GEMINI_LOCAL_URL is set and no auth is configured', async () => {
      process.env['GEMINI_LOCAL_URL'] = 'http://127.0.0.1:8080';
      const result = await validateNonInteractiveAuth(
        undefined,
        undefined,
        createMockConfig(),
        createMockSettings(),
      );

      expect(result).toBe(AuthType.LOCAL_OPENAI);
    });

    it('overrides stale oauth-personal auth to LOCAL_OPENAI when GEMINI_LOCAL_URL is set', async () => {
      process.env['GEMINI_LOCAL_URL'] = 'http://127.0.0.1:8080';
      const result = await validateNonInteractiveAuth(
        AuthType.LOGIN_WITH_GOOGLE,
        undefined,
        createMockConfig(),
        createMockSettings(),
      );

      expect(result).toBe(AuthType.LOCAL_OPENAI);
    });

    it('still honors enforcedType when GEMINI_LOCAL_URL is set', async () => {
      process.env['GEMINI_LOCAL_URL'] = 'http://127.0.0.1:8080';
      const debugLoggerErrorSpy = vi
        .spyOn(debugLogger, 'error')
        .mockImplementation(() => {});
      vi.spyOn(coreEvents, 'emitFeedback').mockImplementation(() => {});
      const processExitSpy = vi
        .spyOn(process, 'exit')
        .mockImplementation((code?: string | number | null | undefined) => {
          throw new Error(`process.exit(${code}) called`);
        });

      await expect(
        validateNonInteractiveAuth(
          AuthType.LOGIN_WITH_GOOGLE,
          undefined,
          createMockConfig(),
          createMockSettings(AuthType.LOGIN_WITH_GOOGLE),
        ),
      ).rejects.toThrow(
        `process.exit(${ExitCodes.FATAL_AUTHENTICATION_ERROR}) called`,
      );

      expect(debugLoggerErrorSpy).toHaveBeenCalledWith(
        expect.stringContaining(
          "The enforced authentication type is 'oauth-personal', but the current type is 'local-openai'",
        ),
      );
      expect(processExitSpy).toHaveBeenCalledWith(
        ExitCodes.FATAL_AUTHENTICATION_ERROR,
      );
    });

    it('mentions --local and GEMINI_LOCAL_URL in missing-auth error message', async () => {
      const debugLoggerErrorSpy = vi
        .spyOn(debugLogger, 'error')
        .mockImplementation(() => {});
      vi.spyOn(process, 'exit').mockImplementation(
        (code?: string | number | null | undefined) => {
          throw new Error(`process.exit(${code}) called`);
        },
      );

      await expect(
        validateNonInteractiveAuth(
          undefined,
          undefined,
          createMockConfig(),
          createMockSettings(),
        ),
      ).rejects.toThrow(
        `process.exit(${ExitCodes.FATAL_AUTHENTICATION_ERROR}) called`,
      );

      expect(debugLoggerErrorSpy).toHaveBeenCalledWith(
        expect.stringContaining('--local'),
      );
      expect(debugLoggerErrorSpy).toHaveBeenCalledWith(
        expect.stringContaining('GEMINI_LOCAL_URL'),
      );
    });
  });

  describe('useAuthCommand local mode', () => {
    it('authenticates immediately as LOCAL_OPENAI when GEMINI_LOCAL=1 even if selectedType is oauth-personal', async () => {
      process.env['GEMINI_LOCAL'] = '1';
      let resolveRefreshAuth!: () => void;
      const refreshAuth = vi.fn(
        () =>
          new Promise<void>((resolve) => {
            resolveRefreshAuth = resolve;
          }),
      );
      const mockConfig = {
        refreshAuth,
      } as unknown as Config;
      const settings = {
        merged: {
          security: {
            auth: {
              selectedType: AuthType.LOGIN_WITH_GOOGLE,
            },
          },
        },
      } as unknown as LoadedSettings;

      const { result, unmount } = await renderHook(() =>
        useAuthCommand(settings, mockConfig),
      );
      await vi.waitFor(() => {
        expect(refreshAuth).toHaveBeenCalledWith(AuthType.LOCAL_OPENAI);
      });
      await act(async () => {
        resolveRefreshAuth();
      });

      expect(result.current.authError).toBeNull();
      expect(result.current.authState).toBe(AuthState.Authenticated);
      unmount();
    });

    it('authenticates immediately as LOCAL_OPENAI when GEMINI_LOCAL_URL is set and selectedType is undefined', async () => {
      process.env['GEMINI_LOCAL_URL'] = 'http://127.0.0.1:8080';
      let resolveRefreshAuth!: () => void;
      const refreshAuth = vi.fn(
        () =>
          new Promise<void>((resolve) => {
            resolveRefreshAuth = resolve;
          }),
      );
      const mockConfig = {
        refreshAuth,
      } as unknown as Config;
      const settings = {
        merged: {
          security: {
            auth: {
              selectedType: undefined,
            },
          },
        },
      } as unknown as LoadedSettings;

      const { result, unmount } = await renderHook(() =>
        useAuthCommand(settings, mockConfig),
      );
      await vi.waitFor(() => {
        expect(refreshAuth).toHaveBeenCalledWith(AuthType.LOCAL_OPENAI);
      });
      await act(async () => {
        resolveRefreshAuth();
      });

      expect(result.current.authError).toBeNull();
      expect(result.current.authState).toBe(AuthState.Authenticated);
      unmount();
    });
  });
});
