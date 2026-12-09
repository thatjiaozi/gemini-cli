/**
 * @license
 * Copyright 2025 Google LLC
 * SPDX-License-Identifier: Apache-2.0
 */

//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

import { execSync, spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = join(__dirname, '..');

// npm install if node_modules was removed (e.g. via npm run clean or scripts/clean.js)
if (!existsSync(join(root, 'node_modules'))) {
  execSync('npm install', { stdio: 'inherit', cwd: root });
}

// build all workspaces/packages
execSync('npm run generate', { stdio: 'inherit', cwd: root });

function runWorkspaceBuild(workspaceName) {
  return new Promise((resolve, reject) => {
    const child = spawn('npm', ['run', 'build', '-w', workspaceName], {
      stdio: 'inherit',
      cwd: root,
      shell: process.platform === 'win32',
    });
    child.on('error', reject);
    child.on('close', (code) => {
      if (code === 0) {
        resolve();
      } else {
        reject(new Error(`Build failed for ${workspaceName} (exit ${code})`));
      }
    });
  });
}

if (process.env.CI) {
  console.log('CI environment detected. Building workspaces sequentially...');
  execSync('npm run build -w @google/gemini-cli-core', {
    stdio: 'inherit',
    cwd: root,
  });
  execSync('npm run build -w @google/gemini-cli-devtools', {
    stdio: 'inherit',
    cwd: root,
  });
  execSync('npm run build --workspaces', { stdio: 'inherit', cwd: root });
} else {
  // Stage 1: Build core + leaf workspaces depended on by cli/tests
  console.log('Building @google/gemini-cli-core and shared dependencies...');
  await Promise.all([
    runWorkspaceBuild('@google/gemini-cli-core'),
    runWorkspaceBuild('@google/gemini-cli-devtools'),
  ]);

  // Stage 2: Build remaining workspaces in parallel (avoids npm-run-all EUNKNOWNCONFIG on npm 12+)
  console.log('Building dependent workspaces in parallel...');
  const workspaceInfo = JSON.parse(
    execSync('npm query .workspace --json', { cwd: root, encoding: 'utf-8' }),
  );
  const builtStage1 = new Set([
    '@google/gemini-cli-core',
    '@google/gemini-cli-devtools',
  ]);
  const parallelWorkspaces = workspaceInfo
    .map((w) => w.name)
    .filter((name) => !builtStage1.has(name));

  await Promise.all(parallelWorkspaces.map((w) => runWorkspaceBuild(w)));
}

// also build container image if sandboxing is enabled
// skip (-s) npm install + build since we did that above
try {
  execSync('node scripts/sandbox_command.js -q', {
    stdio: 'inherit',
    cwd: root,
  });
  if (
    process.env.BUILD_SANDBOX === '1' ||
    process.env.BUILD_SANDBOX === 'true'
  ) {
    execSync('node scripts/build_sandbox.js -s', {
      stdio: 'inherit',
      cwd: root,
    });
  }
} catch {
  // ignore
}
