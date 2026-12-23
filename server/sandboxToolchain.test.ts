import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import type { ToolRecommendation } from '../src/types/audit.ts';
import {
  isSafePackageName,
  normalizeToolEcosystem,
  provisionSandboxTools,
  sanitizeArgsForSandbox,
  systemInstallArgs,
} from './sandboxToolchain.ts';

test('systemInstallArgs produces non-interactive commands per package manager', () => {
  assert.deepEqual(systemInstallArgs('dnf', 'afl'), ['-n', 'dnf', 'install', '-y', 'afl']);
  assert.deepEqual(systemInstallArgs('apt-get', 'gdb'), [
    '-n',
    'apt-get',
    'install',
    '-y',
    'gdb',
  ]);
  assert.deepEqual(systemInstallArgs('pacman', 'gdb'), ['-n', 'pacman', '-S', '--noconfirm', 'gdb']);
  assert.deepEqual(systemInstallArgs('zypper', 'gdb'), [
    '-n',
    'zypper',
    '--non-interactive',
    'install',
    'gdb',
  ]);
});

test('provisionSandboxTools detects present binaries and respects the install switch', async () => {
  const toolsDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-tools-'));
  try {
    const recommendations: ToolRecommendation[] = [
      { name: 'sh', ecosystem: 'system', packageName: 'sh', purpose: 'shell présent' },
      {
        name: 'jedi-outil-inexistant',
        ecosystem: 'system',
        packageName: 'jedi-outil-inexistant',
        purpose: 'test',
      },
    ];
    const results = await provisionSandboxTools({
      toolsDir,
      recommendations,
      allowNetworkInstall: false,
    });
    assert.equal(results[0].installStatus, 'already_available');
    assert.equal(results[1].installStatus, 'skipped');
    assert.match(results[1].installDetail ?? '', /installation désactivée/);
  } finally {
    await fs.rm(toolsDir, { recursive: true, force: true });
  }
});

test('normalizeToolEcosystem accepts the aliases LLMs commonly emit', () => {
  for (const raw of ['pip', 'pip3', 'pypi', 'python', 'python3', 'Py']) {
    assert.equal(normalizeToolEcosystem(raw), 'pip', raw);
  }
  for (const raw of ['npm', 'node', 'nodejs', 'yarn', 'pnpm']) {
    assert.equal(normalizeToolEcosystem(raw), 'npm', raw);
  }
  for (const raw of ['system', 'apt', 'dnf', 'binary', '', undefined]) {
    assert.equal(normalizeToolEcosystem(raw), 'system', String(raw));
  }
});

test('isSafePackageName rejects dot segments and flags while accepting valid packages', () => {
  assert.equal(isSafePackageName('lodash'), true);
  assert.equal(isSafePackageName('@types/node'), true);
  assert.equal(isSafePackageName('.'), false);
  assert.equal(isSafePackageName('..'), false);
  assert.equal(isSafePackageName('@scope/.'), false);
  assert.equal(isSafePackageName('@scope/..'), false);
  assert.equal(isSafePackageName('--ignore-scripts'), false);
});

test('sanitizeArgsForSandbox blocks --opt=/host traversal while permitting range literals', () => {
  const runDir = path.join(os.tmpdir(), 'jedi-arg-test');
  assert.deepEqual(sanitizeArgsForSandbox(['--range=0..10', 'target.bin'], runDir, 'target.bin', false), [
    '--range=0..10',
    'target.bin',
  ]);
  assert.throws(() => sanitizeArgsForSandbox(['--file=/etc/passwd'], runDir, 'target.bin', false));
  assert.throws(() => sanitizeArgsForSandbox(['../secret'], runDir, 'target.bin', false));
  assert.throws(() => sanitizeArgsForSandbox(['--file=/lib/../etc/passwd'], runDir, 'target.bin', true));
});
