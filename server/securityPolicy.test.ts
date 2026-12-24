import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  MAX_BINARY_EMULATE_STEPS,
  NATIVE_PWN_JOB_KINDS,
  assertPwnNativeExecutionAllowed,
  assertRemoteTargetAllowed,
  clampEmulateSteps,
  getAllowedRemoteHosts,
  getMaxArtifactBytes,
  getSecurityPolicySnapshot,
  isPwnNativeExecutionEnabled,
  isRemoteTargetAllowed,
  isWinePeEnabled,
} from './securityPolicy.ts';
import { parseRemoteTarget, runRemoteSession } from './remoteTarget.ts';

test('isPwnNativeExecutionEnabled is false by default and accepts explicit opt-in values', () => {
  assert.equal(isPwnNativeExecutionEnabled({}), false);
  assert.equal(isPwnNativeExecutionEnabled({ JEDI_PWN_NATIVE_EXEC: '' }), false);
  assert.equal(isPwnNativeExecutionEnabled({ JEDI_PWN_NATIVE_EXEC: 'false' }), false);
  assert.equal(isPwnNativeExecutionEnabled({ JEDI_PWN_NATIVE_EXEC: '0' }), false);
  assert.equal(isPwnNativeExecutionEnabled({ JEDI_PWN_NATIVE_EXEC: 'true' }), true);
  assert.equal(isPwnNativeExecutionEnabled({ JEDI_PWN_NATIVE_EXEC: 'TRUE' }), true);
  assert.equal(isPwnNativeExecutionEnabled({ JEDI_PWN_NATIVE_EXEC: '1' }), true);
  assert.equal(isPwnNativeExecutionEnabled({ JEDI_PWN_NATIVE_EXEC: 'yes' }), true);
});

test('assertPwnNativeExecutionAllowed gates offensive native jobs while allowing non-native jobs', () => {
  for (const kind of NATIVE_PWN_JOB_KINDS) {
    assert.throws(
      () => assertPwnNativeExecutionAllowed(kind, {}),
      kind === 'wine_pe' ? /wine_pe.*désactivée/i : /Exécution native isolée désactivée/,
    );
    assert.doesNotThrow(() =>
      assertPwnNativeExecutionAllowed(kind, { JEDI_PWN_NATIVE_EXEC: 'true' }),
    );
  }

  for (const safeKind of ['ghidra_decompile', 'toolchain_test', 'playwright_crawl', 'pe_extract'] as const) {
    assert.doesNotThrow(() => assertPwnNativeExecutionAllowed(safeKind, {}));
  }
});

test('isWinePeEnabled: JEDI_WINE_PE_EXEC prioritaire, repli JEDI_PWN_NATIVE_EXEC', () => {
  assert.equal(isWinePeEnabled({}), false);
  assert.equal(isWinePeEnabled({ JEDI_WINE_PE_EXEC: 'true' }), true);
  assert.equal(isWinePeEnabled({ JEDI_PWN_NATIVE_EXEC: 'true' }), true);
  assert.equal(isWinePeEnabled({ JEDI_WINE_PE_EXEC: 'false', JEDI_PWN_NATIVE_EXEC: 'true' }), false);
  assert.equal(isWinePeEnabled({ JEDI_WINE_PE_EXEC: '1' }), true);
  // wine_pe seul peut être activé sans débloquer les autres jobs natifs.
  assert.doesNotThrow(() => assertPwnNativeExecutionAllowed('wine_pe', { JEDI_WINE_PE_EXEC: 'true' }));
  assert.throws(
    () => assertPwnNativeExecutionAllowed('pwn_analysis', { JEDI_WINE_PE_EXEC: 'true' }),
    /Exécution native isolée désactivée/,
  );
});

test('getMaxArtifactBytes unifies limits via JEDI_MAX_ARTIFACT_MB then JEDI_MAX_UPLOAD_MB', () => {
  const mib = 1024 * 1024;
  assert.equal(getMaxArtifactBytes({}), 1024 * mib);
  assert.equal(getMaxArtifactBytes({ JEDI_MAX_UPLOAD_MB: '2048' }), 2048 * mib);
  assert.equal(getMaxArtifactBytes({ JEDI_MAX_ARTIFACT_MB: '171', JEDI_MAX_UPLOAD_MB: '2048' }), 171 * mib);
  assert.equal(getMaxArtifactBytes({ JEDI_MAX_ARTIFACT_MB: 'not-a-number' }), 1024 * mib);
  assert.equal(getMaxArtifactBytes({ JEDI_MAX_ARTIFACT_MB: '0' }), 1024 * mib);
  assert.equal(getMaxArtifactBytes({ JEDI_MAX_ARTIFACT_MB: '999999' }), 16_384 * mib);
  const snapshot = getSecurityPolicySnapshot({ JEDI_WINE_PE_EXEC: 'true', JEDI_MAX_ARTIFACT_MB: '512' });
  assert.equal(snapshot.winePeEnabled, true);
  assert.equal(snapshot.pwnNativeExecEnabled, false);
  assert.equal(snapshot.maxArtifactBytes, 512 * mib);
});

test('isRemoteTargetAllowed always blocks metadata/link-local hosts even when allowlisted', () => {
  const env = { JEDI_ALLOWED_REMOTE_HOSTS: '169.254.169.254,metadata.google.internal,fe80::1' };
  for (const host of ['169.254.169.254', 'metadata.google.internal', 'fe80::1', '[fe80::1]']) {
    const result = isRemoteTargetAllowed(host, env);
    assert.equal(result.allowed, false, `Expected ${host} to be blocked`);
    assert.match(result.reason ?? '', /metadata\/link-local/i);
  }
});

test('isRemoteTargetAllowed defaults to loopback-only and honors exact and wildcard allowlists', () => {
  assert.equal(isRemoteTargetAllowed('127.0.0.1', {}).allowed, true);
  assert.equal(isRemoteTargetAllowed('127.0.0.42', {}).allowed, true);
  assert.equal(isRemoteTargetAllowed('localhost', {}).allowed, true);
  assert.equal(isRemoteTargetAllowed('::1', {}).allowed, true);
  assert.equal(isRemoteTargetAllowed('[::1]', {}).allowed, true);

  assert.equal(isRemoteTargetAllowed('example.com', {}).allowed, false);
  assert.equal(isRemoteTargetAllowed('10.0.0.5', {}).allowed, false);
  assert.equal(isRemoteTargetAllowed('', {}).allowed, false);

  const allowEnv = { JEDI_ALLOWED_REMOTE_HOSTS: 'ctf.lab.local, *.arena.internal' };
  assert.deepEqual(getAllowedRemoteHosts(allowEnv), ['ctf.lab.local', '*.arena.internal']);
  assert.equal(isRemoteTargetAllowed('ctf.lab.local', allowEnv).allowed, true);
  assert.equal(isRemoteTargetAllowed('box1.arena.internal', allowEnv).allowed, true);
  assert.equal(isRemoteTargetAllowed('sub.box1.arena.internal', allowEnv).allowed, true);
  assert.equal(isRemoteTargetAllowed('arena.internal', allowEnv).allowed, false);
  assert.equal(isRemoteTargetAllowed('evil.com', allowEnv).allowed, false);
  assert.equal(isRemoteTargetAllowed('127.0.0.1', allowEnv).allowed, false);
  assert.throws(() => assertRemoteTargetAllowed('evil.com', allowEnv), /allowlist/i);
});

test('clampEmulateSteps enforces bounded range and safe defaults', () => {
  assert.equal(clampEmulateSteps(undefined), 10_000);
  assert.equal(clampEmulateSteps('not-a-number'), 10_000);
  assert.equal(clampEmulateSteps(0), 10_000);
  assert.equal(clampEmulateSteps(-50), 10_000);
  assert.equal(clampEmulateSteps(1), 1);
  assert.equal(clampEmulateSteps(42.9), 42);
  assert.equal(clampEmulateSteps(MAX_BINARY_EMULATE_STEPS + 500_000), MAX_BINARY_EMULATE_STEPS);
});

test('getSecurityPolicySnapshot exposes safe policy flags without secrets', () => {
  const snapshot = getSecurityPolicySnapshot({
    JEDI_PWN_NATIVE_EXEC: 'true',
    JEDI_API_TOKEN: 'super-secret-value',
    JEDI_ALLOWED_REMOTE_HOSTS: 'lab.internal,*.ctf.internal',
  });
  assert.equal(snapshot.pwnNativeExecEnabled, true);
  assert.equal(snapshot.remoteReplayMode, 'allowlist');
  assert.equal(snapshot.allowedRemoteHostsCount, 2);
  assert.equal(snapshot.apiTokenRequired, true);
  assert.equal(JSON.stringify(snapshot).includes('super-secret-value'), false);
});

test('runRemoteSession rejects non-allowlisted external host before opening socket', async () => {
  const savedAllowlist = process.env.JEDI_ALLOWED_REMOTE_HOSTS;
  delete process.env.JEDI_ALLOWED_REMOTE_HOSTS;
  try {
    const target = parseRemoteTarget('example.com:1337');
    await assert.rejects(
      () => runRemoteSession({ target, payload: 'ping\n', timeoutMs: 250 }),
      /loopback uniquement/i,
    );
  } finally {
    if (savedAllowlist === undefined) delete process.env.JEDI_ALLOWED_REMOTE_HOSTS;
    else process.env.JEDI_ALLOWED_REMOTE_HOSTS = savedAllowlist;
  }
});
