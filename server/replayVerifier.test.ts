import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import type { EvidenceManifest } from '../src/types/audit.ts';
import {
  assignEvidenceLevel,
  buildEvidenceManifest,
  compareManifests,
  sha256Hex,
} from './replayVerifier.ts';
import { JediStore } from './storage.ts';

function makeManifest(overrides: Partial<EvidenceManifest> = {}): EvidenceManifest {
  const base = buildEvidenceManifest({
    tool: 'jedi_run_binary',
    targetPath: '/tmp/target.bin',
    targetSha256: sha256Hex('target-binary-v1'),
    targetArtifactId: 'art-1',
    targetOrigin: 'cas',
    argv: ['/tmp/target.bin', '--flag', 'value'],
    stdinSha256: sha256Hex('stdin-data'),
    envKeys: ['PATH', 'HOME'],
    exitCode: 1,
    signal: null,
    stdout: 'stdout-data',
    stderr: 'stderr-data',
    durationMs: 1234,
    sandboxMode: 'unshare_prlimit',
    sandboxNamespaces: ['user', 'pid', 'ipc', 'mount', 'net'],
    networkPolicy: 'isolated',
    networkIsolated: true,
    workerId: null,
    workerName: null,
    dockerImage: null,
    dockerImageDigest: null,
    recordedAt: '2026-01-01T00:00:00.000Z',
  });
  return { ...base, ...overrides };
}

test('replayVerifier: compareManifests returns match when sealed fields are identical (duration tolerated)', () => {
  const recorded = makeManifest({ durationMs: 1000 });
  const replayed = makeManifest({ durationMs: 4321 });
  const result = compareManifests(recorded, replayed);
  assert.deepEqual(result, { match: true, divergences: [] });
});

test('replayVerifier: compareManifests reports target sha256 divergence', () => {
  const recorded = makeManifest();
  const replayed = makeManifest({
    target: { ...recorded.target, sha256: sha256Hex('target-binary-v2') },
  });
  const result = compareManifests(recorded, replayed);
  assert.equal(result.match, false);
  assert.ok(result.divergences.some((d) => d.startsWith('target.sha256:')));
});

test('replayVerifier: compareManifests reports argv divergence', () => {
  const recorded = makeManifest();
  const replayed = makeManifest({ argv: ['/tmp/target.bin', '--other'] });
  const result = compareManifests(recorded, replayed);
  assert.equal(result.match, false);
  assert.ok(result.divergences.some((d) => d.startsWith('argv:')));
});

test('replayVerifier: compareManifests reports stdin sha256 divergence', () => {
  const recorded = makeManifest();
  const replayed = makeManifest({ stdinSha256: sha256Hex('other-stdin') });
  const result = compareManifests(recorded, replayed);
  assert.equal(result.match, false);
  assert.ok(result.divergences.some((d) => d.startsWith('stdin.sha256:')));
});

test('replayVerifier: compareManifests reports stdout sha256 divergence', () => {
  const recorded = makeManifest();
  const replayed = makeManifest({ stdoutSha256: sha256Hex('other-stdout') });
  const result = compareManifests(recorded, replayed);
  assert.equal(result.match, false);
  assert.ok(result.divergences.some((d) => d.startsWith('stdout.sha256:')));
});

test('replayVerifier: compareManifests reports exit code and signal divergences', () => {
  const recorded = makeManifest();
  const replayed = makeManifest({ exitCode: 0, signal: 'SIGSEGV' });
  const result = compareManifests(recorded, replayed);
  assert.equal(result.match, false);
  assert.ok(result.divergences.some((d) => d.startsWith('exitCode:')));
  assert.ok(result.divergences.some((d) => d.startsWith('signal:')));
});

test('replayVerifier: compareManifests treats missing recorded/replayed fields as divergences (no fabrication)', () => {
  const recorded = makeManifest({ target: { path: null, sha256: null, artifactId: null, origin: 'unavailable' } });
  const replayed = makeManifest({ argv: null });
  const result = compareManifests(recorded, replayed);
  assert.equal(result.match, false);
  assert.ok(result.divergences.some((d) => d.startsWith('target.sha256:')));
  assert.ok(result.divergences.some((d) => d.startsWith('argv:')));
});

test('replayVerifier: assignEvidenceLevel maps E0–E4 and refuses elevation without justification', () => {
  assert.equal(assignEvidenceLevel({ hasReplay: false, replayMatch: false }), 'E0');
  assert.equal(assignEvidenceLevel({ hasReplay: true, replayMatch: false }), 'E1');
  assert.equal(assignEvidenceLevel({ hasReplay: true, replayMatch: true }), 'E2');
  assert.equal(
    assignEvidenceLevel({
      hasReplay: true,
      replayMatch: true,
      primitiveDemonstrated: true,
      justification: 'RIP contrôlé à 0x41414141 via offset cyclique.',
    }),
    'E3',
  );
  assert.equal(
    assignEvidenceLevel({
      hasReplay: true,
      replayMatch: true,
      fixVerified: true,
      justification: 'Crash sur v1, plus de crash sur v2, régression verte.',
    }),
    'E4',
  );
});

test('replayVerifier: assignEvidenceLevel refuses E3/E4 when justification is empty or whitespace', () => {
  assert.equal(
    assignEvidenceLevel({
      hasReplay: true,
      replayMatch: true,
      primitiveDemonstrated: true,
      justification: '',
    }),
    'E2',
  );
  assert.equal(
    assignEvidenceLevel({
      hasReplay: true,
      replayMatch: true,
      primitiveDemonstrated: true,
      justification: '   ',
    }),
    'E2',
  );
  assert.equal(
    assignEvidenceLevel({
      hasReplay: true,
      replayMatch: true,
      fixVerified: true,
      justification: ' \n\t ',
    }),
    'E2',
  );
  assert.equal(
    assignEvidenceLevel({
      hasReplay: false,
      replayMatch: true,
      fixVerified: true,
      justification: 'assertion sans rejeu',
    }),
    'E0',
  );
});

test('replayVerifier: buildEvidenceManifest records nulls with short reasons for unavailable fields', () => {
  const manifest = buildEvidenceManifest({
    tool: 'jedi_fuzz:source_greybox',
    targetPath: '/tmp/target.c',
    targetSha256: sha256Hex('source'),
    targetOrigin: 'path',
    argv: null,
    stdinSha256: sha256Hex(''),
    envKeys: ['PATH'],
    exitCode: 0,
    signal: null,
    stdout: 'ok',
    stderr: '',
    durationMs: 12,
    sandboxMode: 'in_process',
    sandboxNamespaces: [],
    networkPolicy: 'isolated',
    networkIsolated: false,
    workerId: null,
    workerName: null,
    dockerImage: null,
    dockerImageDigest: null,
  });
  assert.equal(manifest.schemaVersion, 1);
  assert.equal(manifest.argv, null);
  assert.equal(manifest.target.artifactId, null);
  assert.equal(manifest.docker.image, null);
  assert.ok(manifest.unavailableReasons.argv);
  assert.ok(manifest.unavailableReasons['docker.image']);
  assert.match(manifest.runtime.nodeVersion, /^v\d+/);
  assert.ok(manifest.runtime.kernelRelease.length > 0);
});

test('storage: mcp_evidence legacy table is migrated safely and exposes level/replayStatus', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-evidence-migration-'));
  const dbPath = path.join(tmpDir, 'jedi.sqlite');
  try {
    const legacy = new DatabaseSync(dbPath);
    legacy.exec(`
      CREATE TABLE mcp_evidence (
        id TEXT PRIMARY KEY,
        tool TEXT NOT NULL,
        command TEXT NOT NULL,
        exit_code INTEGER,
        signal TEXT,
        timed_out INTEGER NOT NULL DEFAULT 0,
        network_isolated INTEGER NOT NULL DEFAULT 0,
        output_sha256 TEXT NOT NULL,
        normalized_output TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      INSERT INTO mcp_evidence (
        id, tool, command, exit_code, signal, timed_out,
        network_isolated, output_sha256, normalized_output, created_at
      ) VALUES (
        'ev-legacy', 'jedi_run_binary', 'target.bin', 1, NULL, 0,
        1, 'abc', 'legacy output', '2026-01-01T00:00:00.000Z'
      );
    `);
    legacy.close();

    const store = new JediStore(tmpDir);
    try {
      const loaded = store.getMcpEvidence('ev-legacy');
      assert.ok(loaded);
      assert.equal(loaded.level, 'E1');
      assert.equal(loaded.replayStatus, 'not_replayed');
      assert.equal(loaded.manifest, null);
      assert.equal(loaded.replaySpec, null);

      const manifest = makeManifest();
      store.saveMcpEvidence({
        ...loaded,
        level: 'E2',
        replayStatus: 'matched',
        manifest,
        replaySpec: {
          kind: 'run_binary',
          binaryPath: '/tmp/target.bin',
          mode: 'argv',
          stdinBase64: '',
          argv: ['--flag', 'value'],
          timeoutMs: 5000,
        },
        replayJustification: 'rejeu identique',
        replayedAt: '2026-01-02T00:00:00.000Z',
      });

      const updated = store.getMcpEvidence('ev-legacy');
      assert.ok(updated);
      assert.equal(updated.level, 'E2');
      assert.equal(updated.replayStatus, 'matched');
      assert.deepEqual(updated.manifest, manifest);
      assert.equal(updated.replaySpec?.kind, 'run_binary');

      const listed = store.listMcpEvidence(10);
      const summary = listed.find((row) => row.id === 'ev-legacy');
      assert.ok(summary);
      assert.equal(summary.level, 'E2');
      assert.equal(summary.replayStatus, 'matched');
      assert.deepEqual(summary.manifest, manifest);
    } finally {
      store.close();
    }
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});
