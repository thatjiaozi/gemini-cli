/**
 * @license
 * Copyright 2026 Google LLC
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Single source of truth for mapping model IDs to tool families.
 */

import { isGemini3Model } from '../../config/models.js';
import { type ToolFamily } from './types.js';

const LOCAL_TOOL_FAMILY_MODEL_PATTERN =
  /^(qwen|local|llama|deepseek|mistral|codestral|yi)/i;

/**
 * Returns true if the given model ID should use the compact 'local' tool family.
 */
export function isLocalToolFamilyModel(modelId?: string): boolean {
  if (!modelId) {
    return false;
  }
  return LOCAL_TOOL_FAMILY_MODEL_PATTERN.test(modelId.trim());
}

/**
 * Resolves the ToolFamily for a given model ID.
 * Defaults to 'default-legacy' if the model is not recognized or not provided.
 *
 * @param modelId The model identifier (e.g., 'gemini-2.5-pro', 'gemini-3-flash-preview')
 * @returns The resolved ToolFamily
 */
export function getToolFamily(modelId?: string): ToolFamily {
  if (!modelId) {
    return 'default-legacy';
  }

  // Explicit mapping for Gemini 3 family
  if (isGemini3Model(modelId)) {
    return 'gemini-3';
  }

  // Local / open-weights models
  if (isLocalToolFamilyModel(modelId)) {
    return 'local';
  }

  // Fallback for all other models
  return 'default-legacy';
}
