/**
 * @license
 * Copyright 2026 Google LLC
 * SPDX-License-Identifier: Apache-2.0
 */

import type { FunctionDeclaration } from '@google/genai';
import type { CoreToolSet } from '../types.js';
import {
  GLOB_TOOL_NAME,
  GREP_TOOL_NAME,
  LS_TOOL_NAME,
  READ_FILE_TOOL_NAME,
  SHELL_TOOL_NAME,
  WRITE_FILE_TOOL_NAME,
  EDIT_TOOL_NAME,
  WEB_SEARCH_TOOL_NAME,
  WRITE_TODOS_TOOL_NAME,
  WEB_FETCH_TOOL_NAME,
  READ_MANY_FILES_TOOL_NAME,
  GET_INTERNAL_DOCS_TOOL_NAME,
  ACTIVATE_SKILL_TOOL_NAME,
  ASK_USER_TOOL_NAME,
  EXIT_PLAN_MODE_TOOL_NAME,
  ENTER_PLAN_MODE_TOOL_NAME,
  UPDATE_TOPIC_TOOL_NAME,
  READ_MCP_RESOURCE_TOOL_NAME,
  LIST_MCP_RESOURCES_TOOL_NAME,
  PARAM_FILE_PATH,
  PARAM_DIR_PATH,
  PARAM_PATTERN,
  PARAM_CASE_SENSITIVE,
  PARAM_RESPECT_GIT_IGNORE,
  PARAM_RESPECT_GEMINI_IGNORE,
  PARAM_FILE_FILTERING_OPTIONS,
  PARAM_DESCRIPTION,
  PARAM_ADDITIONAL_PERMISSIONS,
  READ_FILE_PARAM_START_LINE,
  READ_FILE_PARAM_END_LINE,
  READ_FILE_PARAM_SHOW_LINE_NUMBERS,
  WRITE_FILE_PARAM_CONTENT,
  GREP_PARAM_INCLUDE_PATTERN,
  GREP_PARAM_EXCLUDE_PATTERN,
  GREP_PARAM_NAMES_ONLY,
  GREP_PARAM_MAX_MATCHES_PER_FILE,
  GREP_PARAM_TOTAL_MAX_MATCHES,
  GREP_PARAM_FIXED_STRINGS,
  GREP_PARAM_CONTEXT,
  GREP_PARAM_AFTER,
  GREP_PARAM_BEFORE,
  GREP_PARAM_NO_IGNORE,
  GREP_PARAM_INCLUDE_HIDDEN,
  GREP_PARAM_SEARCH_BINARY,
  EDIT_PARAM_OLD_STRING,
  EDIT_PARAM_NEW_STRING,
  EDIT_PARAM_ALLOW_MULTIPLE,
  EDIT_PARAM_EDITS,
  LS_PARAM_IGNORE,
  SHELL_PARAM_COMMAND,
  SHELL_PARAM_IS_BACKGROUND,
  SHELL_PARAM_TIMEOUT_MS,
  SHELL_PARAM_DELAY_MS,
  WEB_SEARCH_PARAM_QUERY,
  WEB_FETCH_PARAM_PROMPT,
  READ_MANY_PARAM_INCLUDE,
  READ_MANY_PARAM_EXCLUDE,
  READ_MANY_PARAM_RECURSIVE,
  READ_MANY_PARAM_USE_DEFAULT_EXCLUDES,
  TODOS_PARAM_TODOS,
  TODOS_ITEM_PARAM_DESCRIPTION,
  TODOS_ITEM_PARAM_STATUS,
  DOCS_PARAM_PATH,
  ASK_USER_PARAM_QUESTIONS,
  ASK_USER_QUESTION_PARAM_QUESTION,
  ASK_USER_QUESTION_PARAM_HEADER,
  ASK_USER_QUESTION_PARAM_TYPE,
  ASK_USER_QUESTION_PARAM_OPTIONS,
  ASK_USER_QUESTION_PARAM_MULTI_SELECT,
  ASK_USER_QUESTION_PARAM_PLACEHOLDER,
  ASK_USER_OPTION_PARAM_LABEL,
  ASK_USER_OPTION_PARAM_DESCRIPTION,
  PLAN_MODE_PARAM_REASON,
  EXIT_PLAN_PARAM_PLAN_FILENAME,
  SKILL_PARAM_NAME,
  TOPIC_PARAM_TITLE,
  TOPIC_PARAM_SUMMARY,
  TOPIC_PARAM_STRATEGIC_INTENT,
} from '../base-declarations.js';

function getLocalShellDeclaration(
  enableInteractiveShell: boolean,
  enableEfficiency: boolean,
  enableToolSandboxing: boolean,
): FunctionDeclaration {
  const isWindows = process.platform === 'win32';
  const shellRunner = isWindows ? 'PowerShell' : '`bash -c <command>`';
  const interactiveNote = enableInteractiveShell
    ? ' Supports interactive input if needed.'
    : '';
  const efficiencyNote = enableEfficiency
    ? ' Prefer quiet/targeted output.'
    : '';

  return {
    name: SHELL_TOOL_NAME,
    description: `Execute a command via ${shellRunner} in its own process group. Use non-interactive/no-pager flags; set \`${SHELL_PARAM_IS_BACKGROUND}: true\` for daemons instead of \`&\`. Returns stdout/stderr, non-zero exit code, and signal.${interactiveNote}${efficiencyNote}`,
    parametersJsonSchema: {
      type: 'object',
      properties: {
        [SHELL_PARAM_COMMAND]: {
          type: 'string',
          description: isWindows
            ? 'Exact PowerShell command to execute.'
            : 'Exact bash command to execute.',
        },
        [PARAM_DESCRIPTION]: {
          type: 'string',
          description: 'Concise 1-sentence summary of the command.',
        },
        [PARAM_DIR_PATH]: {
          type: 'string',
          description:
            'Optional workspace directory to run in (defaults to project root).',
        },
        [SHELL_PARAM_TIMEOUT_MS]: {
          type: 'integer',
          minimum: 100,
          description:
            'Optional wall-clock timeout in milliseconds (e.g. 5000-30000 for repros/probes; defaults to 300000 inactivity timeout).',
        },
        [SHELL_PARAM_IS_BACKGROUND]: {
          type: 'boolean',
          description: 'Run command in the background (for servers/watchers).',
        },
        [SHELL_PARAM_DELAY_MS]: {
          type: 'integer',
          description:
            'Optional milliseconds to wait after starting in background.',
        },
        ...(enableToolSandboxing
          ? {
              [PARAM_ADDITIONAL_PERMISSIONS]: {
                type: 'object',
                description:
                  'Extra sandbox filesystem or network permissions after "Operation not permitted".',
                properties: {
                  network: {
                    type: 'boolean',
                    description: 'Enable network access.',
                  },
                  fileSystem: {
                    type: 'object',
                    properties: {
                      read: {
                        type: 'array',
                        items: { type: 'string' },
                        description: 'Extra readable absolute paths.',
                      },
                      write: {
                        type: 'array',
                        items: { type: 'string' },
                        description: 'Extra writable absolute paths.',
                      },
                    },
                  },
                },
              },
            }
          : {}),
      },
      required: [SHELL_PARAM_COMMAND],
    },
  };
}

function getLocalExitPlanModeDeclaration(): FunctionDeclaration {
  return {
    name: EXIT_PLAN_MODE_TOOL_NAME,
    description:
      'Submit the finalized plan file for user approval and exit plan mode.',
    parametersJsonSchema: {
      type: 'object',
      required: [EXIT_PLAN_PARAM_PLAN_FILENAME],
      properties: {
        [EXIT_PLAN_PARAM_PLAN_FILENAME]: {
          type: 'string',
          description:
            "Filename of the finalized plan in the plans directory (e.g. 'plan.md').",
        },
      },
    },
  };
}

function getLocalActivateSkillDeclaration(
  skillNames: string[],
): FunctionDeclaration {
  const hasSkills = skillNames.length > 0;
  return {
    name: ACTIVATE_SKILL_TOOL_NAME,
    description:
      'Activate an available agent skill by exact name to load its instructions.',
    parametersJsonSchema: {
      type: 'object',
      properties: {
        [SKILL_PARAM_NAME]: hasSkills
          ? {
              type: 'string',
              enum: skillNames,
              description: 'Exact skill name to activate.',
            }
          : {
              type: 'string',
              description: 'No skills are currently available.',
            },
      },
      required: [SKILL_PARAM_NAME],
      additionalProperties: false,
      $schema: 'http://json-schema.org/draft-07/schema#',
    },
  };
}

/**
 * Token-efficient tool declarations for local and open-weights models.
 */
export const LOCAL_SET: CoreToolSet = {
  read_file: {
    name: READ_FILE_TOOL_NAME,
    description:
      'Read a file (text, image, PDF, audio, video). Use 1-based inclusive `start_line` and `end_line` for targeted reads; long outputs are truncated automatically.',
    parametersJsonSchema: {
      type: 'object',
      properties: {
        [PARAM_FILE_PATH]: {
          type: 'string',
          description: 'Path to the file to read.',
        },
        [READ_FILE_PARAM_START_LINE]: {
          type: 'integer',
          minimum: 1,
          description: 'Optional 1-based start line (inclusive).',
        },
        [READ_FILE_PARAM_END_LINE]: {
          type: 'integer',
          minimum: 1,
          description: 'Optional 1-based end line (inclusive).',
        },
        [READ_FILE_PARAM_SHOW_LINE_NUMBERS]: {
          type: 'boolean',
          description:
            "Prefix each line with its 1-based line number (e.g. '12 | code').",
        },
      },
      required: [PARAM_FILE_PATH],
    },
  },

  write_file: {
    name: WRITE_FILE_TOOL_NAME,
    description: `Write complete content to \`${PARAM_FILE_PATH}\`, creating parent directories and overwriting existing files. Prefer \`${EDIT_TOOL_NAME}\` for edits to existing large files.`,
    parametersJsonSchema: {
      type: 'object',
      properties: {
        [PARAM_FILE_PATH]: {
          type: 'string',
          description: 'Path to the file to write.',
        },
        [WRITE_FILE_PARAM_CONTENT]: {
          type: 'string',
          description: 'Complete literal file content (no placeholders).',
        },
      },
      required: [PARAM_FILE_PATH, WRITE_FILE_PARAM_CONTENT],
    },
  },

  replace: {
    name: EDIT_TOOL_NAME,
    description:
      'Exact search-and-replace in `file_path`. Supports either a single replacement (`old_string` -> `new_string`, or `old_string: ""` to create a new file) OR atomic multi-hunk replacements via `edits`. Include 2-3 lines of surrounding context in `old_string` so each match is unique.',
    parametersJsonSchema: {
      type: 'object',
      properties: {
        [PARAM_FILE_PATH]: {
          type: 'string',
          description: 'Path to the file to modify.',
        },
        [EDIT_PARAM_OLD_STRING]: {
          type: 'string',
          description:
            'Exact literal text to replace (empty string only when creating a new file). Omit when using edits.',
        },
        [EDIT_PARAM_NEW_STRING]: {
          type: 'string',
          description: 'Exact replacement text. Omit when using edits.',
        },
        [EDIT_PARAM_ALLOW_MULTIPLE]: {
          type: 'boolean',
          description:
            'Replace all occurrences of old_string instead of requiring a unique match.',
        },
        [EDIT_PARAM_EDITS]: {
          type: 'array',
          description:
            'Atomic batch of sequential replacements in this file.',
          items: {
            type: 'object',
            properties: {
              [EDIT_PARAM_OLD_STRING]: {
                type: 'string',
                description: 'Exact literal text to replace.',
              },
              [EDIT_PARAM_NEW_STRING]: {
                type: 'string',
                description: 'Exact replacement text.',
              },
              [EDIT_PARAM_ALLOW_MULTIPLE]: {
                type: 'boolean',
                description: 'Replace all occurrences of old_string.',
              },
            },
            required: [EDIT_PARAM_OLD_STRING, EDIT_PARAM_NEW_STRING],
          },
        },
      },
      required: [PARAM_FILE_PATH],
    },
  },

  grep_search: {
    name: GREP_TOOL_NAME,
    description:
      'Search file contents with a regular expression (default max 100 matches).',
    parametersJsonSchema: {
      type: 'object',
      properties: {
        [PARAM_PATTERN]: {
          type: 'string',
          description: 'Regex pattern to search for.',
        },
        [PARAM_DIR_PATH]: {
          type: 'string',
          description: 'Directory to search (defaults to cwd).',
        },
        [GREP_PARAM_INCLUDE_PATTERN]: {
          type: 'string',
          description: "File glob filter (e.g. '*.ts', 'src/**').",
        },
        [GREP_PARAM_EXCLUDE_PATTERN]: {
          type: 'string',
          description: 'Regex pattern of lines to exclude.',
        },
        [GREP_PARAM_NAMES_ONLY]: {
          type: 'boolean',
          description: 'Return only matching file paths.',
        },
        [GREP_PARAM_MAX_MATCHES_PER_FILE]: {
          type: 'integer',
          minimum: 1,
          description: 'Max matches per file.',
        },
        [GREP_PARAM_TOTAL_MAX_MATCHES]: {
          type: 'integer',
          minimum: 1,
          description: 'Max total matches (default 100).',
        },
      },
      required: [PARAM_PATTERN],
    },
  },

  grep_search_ripgrep: {
    name: GREP_TOOL_NAME,
    description:
      'Fast regex/literal search across file contents via ripgrep (default max 100 matches).',
    parametersJsonSchema: {
      type: 'object',
      properties: {
        [PARAM_PATTERN]: {
          type: 'string',
          description: 'Regex (or literal if fixed_strings=true) pattern.',
        },
        [PARAM_DIR_PATH]: {
          type: 'string',
          description: "Directory or file to search (defaults to '.').",
        },
        [GREP_PARAM_INCLUDE_PATTERN]: {
          type: 'string',
          description: "File glob filter (e.g. '*.ts', 'src/**').",
        },
        [GREP_PARAM_EXCLUDE_PATTERN]: {
          type: 'string',
          description: 'Regex pattern of lines to exclude.',
        },
        [GREP_PARAM_NAMES_ONLY]: {
          type: 'boolean',
          description: 'Return only matching file paths.',
        },
        [PARAM_CASE_SENSITIVE]: {
          type: 'boolean',
          description: 'Case-sensitive search (default false).',
        },
        [GREP_PARAM_FIXED_STRINGS]: {
          type: 'boolean',
          description: 'Treat pattern as literal string (default false).',
        },
        [GREP_PARAM_CONTEXT]: {
          type: 'integer',
          minimum: 0,
          description: 'Context lines around each match (-C).',
        },
        [GREP_PARAM_BEFORE]: {
          type: 'integer',
          minimum: 0,
          description: 'Context lines before each match (-B).',
        },
        [GREP_PARAM_AFTER]: {
          type: 'integer',
          minimum: 0,
          description: 'Context lines after each match (-A).',
        },
        [GREP_PARAM_NO_IGNORE]: {
          type: 'boolean',
          description: 'Include ignored/.gitignore files (default false).',
        },
        [GREP_PARAM_INCLUDE_HIDDEN]: {
          type: 'boolean',
          description:
            'Search dotfiles and hidden directories (excluding .git).',
        },
        [GREP_PARAM_SEARCH_BINARY]: {
          type: 'boolean',
          description: 'Search binary files as text (-a).',
        },
        [GREP_PARAM_MAX_MATCHES_PER_FILE]: {
          type: 'integer',
          minimum: 1,
          description: 'Max matches per file.',
        },
        [GREP_PARAM_TOTAL_MAX_MATCHES]: {
          type: 'integer',
          minimum: 1,
          description: 'Max total matches (default 100).',
        },
      },
      required: [PARAM_PATTERN],
    },
  },

  glob: {
    name: GLOB_TOOL_NAME,
    description:
      'Find files matching a glob pattern, sorted by newest modification time.',
    parametersJsonSchema: {
      type: 'object',
      properties: {
        [PARAM_PATTERN]: {
          type: 'string',
          description: "Glob pattern (e.g. '**/*.ts', 'docs/*.md').",
        },
        [PARAM_DIR_PATH]: {
          type: 'string',
          description: 'Directory to search (defaults to root).',
        },
        [PARAM_CASE_SENSITIVE]: {
          type: 'boolean',
          description: 'Case-sensitive match (default false).',
        },
        [PARAM_RESPECT_GIT_IGNORE]: {
          type: 'boolean',
          description: 'Respect .gitignore (default true).',
        },
        [PARAM_RESPECT_GEMINI_IGNORE]: {
          type: 'boolean',
          description: 'Respect .geminiignore (default true).',
        },
      },
      required: [PARAM_PATTERN],
    },
  },

  list_directory: {
    name: LS_TOOL_NAME,
    description:
      'List file and subdirectory names directly inside a directory.',
    parametersJsonSchema: {
      type: 'object',
      properties: {
        [PARAM_DIR_PATH]: {
          type: 'string',
          description: 'Directory path to list.',
        },
        [LS_PARAM_IGNORE]: {
          type: 'array',
          items: { type: 'string' },
          description: 'Glob patterns to exclude.',
        },
        [PARAM_FILE_FILTERING_OPTIONS]: {
          type: 'object',
          description: 'Ignore-file filtering options.',
          properties: {
            [PARAM_RESPECT_GIT_IGNORE]: {
              type: 'boolean',
              description: 'Respect .gitignore (default true).',
            },
            [PARAM_RESPECT_GEMINI_IGNORE]: {
              type: 'boolean',
              description: 'Respect .geminiignore (default true).',
            },
          },
        },
      },
      required: [PARAM_DIR_PATH],
    },
  },

  run_shell_command: getLocalShellDeclaration,

  google_web_search: {
    name: WEB_SEARCH_TOOL_NAME,
    description: 'Search the web and return summarized results with citations.',
    parametersJsonSchema: {
      type: 'object',
      properties: {
        [WEB_SEARCH_PARAM_QUERY]: {
          type: 'string',
          description: 'Web search query.',
        },
      },
      required: [WEB_SEARCH_PARAM_QUERY],
    },
  },

  web_fetch: {
    name: WEB_FETCH_TOOL_NAME,
    description: 'Fetch and process content from http(s) URLs.',
    parametersJsonSchema: {
      type: 'object',
      properties: {
        [WEB_FETCH_PARAM_PROMPT]: {
          type: 'string',
          description:
            'Prompt with up to 20 http:// or https:// URLs and extraction instructions.',
        },
      },
      required: [WEB_FETCH_PARAM_PROMPT],
    },
  },

  read_many_files: {
    name: READ_MANY_FILES_TOOL_NAME,
    description:
      'Read and concatenate multiple files matching paths or glob patterns.',
    parametersJsonSchema: {
      type: 'object',
      properties: {
        [READ_MANY_PARAM_INCLUDE]: {
          type: 'array',
          items: { type: 'string', minLength: 1 },
          minItems: 1,
          description: "Paths or glob patterns to read (e.g. ['src/**/*.ts']).",
        },
        [READ_MANY_PARAM_EXCLUDE]: {
          type: 'array',
          items: { type: 'string', minLength: 1 },
          default: [],
          description: 'Glob patterns to exclude.',
        },
        [READ_MANY_PARAM_RECURSIVE]: {
          type: 'boolean',
          default: true,
          description: 'Search recursively (default true).',
        },
        [READ_MANY_PARAM_USE_DEFAULT_EXCLUDES]: {
          type: 'boolean',
          default: true,
          description:
            'Apply default excludes like node_modules/.git (default true).',
        },
        [PARAM_FILE_FILTERING_OPTIONS]: {
          type: 'object',
          description: 'Ignore-file filtering options.',
          properties: {
            [PARAM_RESPECT_GIT_IGNORE]: {
              type: 'boolean',
              description: 'Respect .gitignore (default true).',
            },
            [PARAM_RESPECT_GEMINI_IGNORE]: {
              type: 'boolean',
              description: 'Respect .geminiignore (default true).',
            },
          },
        },
      },
      required: [READ_MANY_PARAM_INCLUDE],
    },
  },

  write_todos: {
    name: WRITE_TODOS_TOOL_NAME,
    description:
      'Replace the task checklist for multi-step work; keep at most one item `in_progress`.',
    parametersJsonSchema: {
      type: 'object',
      properties: {
        [TODOS_PARAM_TODOS]: {
          type: 'array',
          description: 'Complete replacement list of todo items.',
          items: {
            type: 'object',
            properties: {
              [TODOS_ITEM_PARAM_DESCRIPTION]: {
                type: 'string',
                description: 'Task description.',
              },
              [TODOS_ITEM_PARAM_STATUS]: {
                type: 'string',
                enum: [
                  'pending',
                  'in_progress',
                  'completed',
                  'cancelled',
                  'blocked',
                ],
                description: 'Task status.',
              },
            },
            required: [TODOS_ITEM_PARAM_DESCRIPTION, TODOS_ITEM_PARAM_STATUS],
            additionalProperties: false,
          },
        },
      },
      required: [TODOS_PARAM_TODOS],
      additionalProperties: false,
    },
  },

  get_internal_docs: {
    name: GET_INTERNAL_DOCS_TOOL_NAME,
    description:
      'Read internal CLI documentation by relative path, or omit `path` to list docs.',
    parametersJsonSchema: {
      type: 'object',
      properties: {
        [DOCS_PARAM_PATH]: {
          type: 'string',
          description: "Relative doc path (e.g. 'cli/commands.md').",
        },
      },
    },
  },

  ask_user: {
    name: ASK_USER_TOOL_NAME,
    description: 'Ask the user clarifying questions or request a decision.',
    parametersJsonSchema: {
      type: 'object',
      required: [ASK_USER_PARAM_QUESTIONS],
      properties: {
        [ASK_USER_PARAM_QUESTIONS]: {
          type: 'array',
          minItems: 1,
          maxItems: 4,
          items: {
            type: 'object',
            required: [
              ASK_USER_QUESTION_PARAM_QUESTION,
              ASK_USER_QUESTION_PARAM_HEADER,
              ASK_USER_QUESTION_PARAM_TYPE,
            ],
            properties: {
              [ASK_USER_QUESTION_PARAM_QUESTION]: {
                type: 'string',
                description: 'Specific question ending with a question mark.',
              },
              [ASK_USER_QUESTION_PARAM_HEADER]: {
                type: 'string',
                description: "Short chip label (e.g. 'Auth', 'Approach').",
              },
              [ASK_USER_QUESTION_PARAM_TYPE]: {
                type: 'string',
                enum: ['choice', 'text', 'yesno'],
                default: 'choice',
                description: "Question type: 'choice', 'text', or 'yesno'.",
              },
              [ASK_USER_QUESTION_PARAM_OPTIONS]: {
                type: 'array',
                description: "2-4 options when type='choice'.",
                items: {
                  type: 'object',
                  required: [
                    ASK_USER_OPTION_PARAM_LABEL,
                    ASK_USER_OPTION_PARAM_DESCRIPTION,
                  ],
                  properties: {
                    [ASK_USER_OPTION_PARAM_LABEL]: {
                      type: 'string',
                      description: 'Option label (1-5 words).',
                    },
                    [ASK_USER_OPTION_PARAM_DESCRIPTION]: {
                      type: 'string',
                      description: 'Brief explanation.',
                    },
                  },
                },
              },
              [ASK_USER_QUESTION_PARAM_MULTI_SELECT]: {
                type: 'boolean',
                description: "Allow multiple choices when type='choice'.",
              },
              [ASK_USER_QUESTION_PARAM_PLACEHOLDER]: {
                type: 'string',
                description: 'Input placeholder hint.',
              },
            },
          },
        },
      },
    },
  },

  enter_plan_mode: {
    name: ENTER_PLAN_MODE_TOOL_NAME,
    description:
      'Enter read-only plan mode to investigate and design a plan before editing.',
    parametersJsonSchema: {
      type: 'object',
      properties: {
        [PLAN_MODE_PARAM_REASON]: {
          type: 'string',
          description: 'Brief reason for entering plan mode.',
        },
      },
    },
  },

  exit_plan_mode: getLocalExitPlanModeDeclaration,

  activate_skill: getLocalActivateSkillDeclaration,

  read_mcp_resource: {
    name: READ_MCP_RESOURCE_TOOL_NAME,
    description: 'Read a resource from an MCP server by URI.',
    parametersJsonSchema: {
      type: 'object',
      properties: {
        uri: {
          type: 'string',
          description: 'MCP resource URI.',
        },
      },
      required: ['uri'],
    },
  },

  list_mcp_resources: {
    name: LIST_MCP_RESOURCES_TOOL_NAME,
    description: 'List available MCP server resources.',
    parametersJsonSchema: {
      type: 'object',
      properties: {
        serverName: {
          type: 'string',
          description: 'Optional MCP server name filter.',
        },
      },
      required: [],
    },
  },

  update_topic: {
    name: UPDATE_TOPIC_TOOL_NAME,
    description:
      'Update current topic/chapter context when shifting strategic intent.',
    parametersJsonSchema: {
      type: 'object',
      properties: {
        [TOPIC_PARAM_TITLE]: {
          type: 'string',
          description: 'New topic or chapter title.',
        },
        [TOPIC_PARAM_SUMMARY]: {
          type: 'string',
          description: 'Optional summary of completed work and new intent.',
        },
        [TOPIC_PARAM_STRATEGIC_INTENT]: {
          type: 'string',
          description: 'One-sentence immediate intent.',
        },
      },
      required: [TOPIC_PARAM_STRATEGIC_INTENT],
    },
  },
};
