import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import express from 'express';
import { dispatchSubagents } from './subagentDispatcher.ts';

test('dispatchSubagents enforces offlineOnly and bounded AST fallback', async () => {
  const longSource =
    'export const config = { mode: "raw" };\n' +
    'const filler = "' +
    'A'.repeat(15_000) +
    '";\n';

  const res = await dispatchSubagents({
    runId: 'lot1-offline-test',
    language: 'typescript',
    sourceCode: longSource,
    fullArchitecture: { rawInput: '', nodes: [], edges: [] },
    targetFunction: 'definitelyMissingTargetFn',
    suspicionNotes: 'offline fallback verification',
    subagentProviderId: 'google',
    subagentModelId: 'gemini-2.5-flash',
    offlineOnly: true,
    allowToolInstall: true,
  });

  const sub1 = res.subagentTasks.find((t) => t.id === 'SUB-01');
  const sub2 = res.subagentTasks.find((t) => t.id === 'SUB-02');
  assert.ok(sub1, 'SUB-01 should be present');
  assert.ok(sub2, 'SUB-02 should be present');

  assert.equal(sub1.status, 'fallback_local');
  assert.ok(res.llmSliceCode.length <= 4000, `Expected <= 4000 chars, got ${res.llmSliceCode.length}`);
  assert.match(sub1.summary, /Repli borné/);

  assert.equal(sub2.status, 'fallback_local');
  assert.equal(res.toolResearch.usedWebSearch, false);

  // Ensure no duplicate subagent IDs inside dispatcher output
  const ids = res.subagentTasks.map((t) => t.id);
  assert.equal(new Set(ids).size, ids.length);
});

test('atlasRoutes rejects malformed URI encodings with 400 and oversized unpack with 413', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-lot1-routes-'));
  const prevStoreDir = process.env.JEDI_STORE_DIR;
  const prevMaxUnpackMb = process.env.JEDI_MAX_UNPACK_MB;
  process.env.JEDI_STORE_DIR = tmpDir;
  process.env.JEDI_MAX_UNPACK_MB = '1';

  const { registerAtlasAndResearchRoutes } = await import('./atlasRoutes.ts');
  const { getJediStore } = await import('./storage.ts');

  const app = express();
  app.use(express.json({ limit: '1mb' }));
  registerAtlasAndResearchRoutes(app);

  const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });

  const port = (server.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const badNodeRes = await fetch(`${baseUrl}/api/atlas/projects/p1/code/%E0%A4%A`);
    assert.equal(badNodeRes.status, 400);

    const badLegacyNodeRes = await fetch(`${baseUrl}/api/storage/projects/p1/node/%E0%A4%A/code`);
    assert.equal(badLegacyNodeRes.status, 400);

    const badUploadHeaderRes = await fetch(`${baseUrl}/api/atlas/upload-binary`, {
      method: 'POST',
      headers: {
        'x-jedi-filename': 'sample.bin',
        'x-jedi-project': '%E0%A4%A',
        'content-type': 'application/octet-stream',
      },
      body: Buffer.from('test'),
    });
    assert.equal(badUploadHeaderRes.status, 400);

    const badUnpackHeaderRes = await fetch(`${baseUrl}/api/atlas/unpack`, {
      method: 'POST',
      headers: {
        'x-jedi-filename': 'packed.bin',
        'x-jedi-project': '%E0%A4%A',
        'content-type': 'application/octet-stream',
      },
      body: Buffer.from('test'),
    });
    assert.equal(badUnpackHeaderRes.status, 400);

    const oversizedPayload = Buffer.alloc(1024 * 1024 + 16, 0x41);
    const oversizedUnpackRes = await fetch(`${baseUrl}/api/atlas/unpack`, {
      method: 'POST',
      headers: {
        'x-jedi-filename': 'huge.bin',
        'content-type': 'application/octet-stream',
      },
      body: oversizedPayload,
    });
    assert.equal(oversizedUnpackRes.status, 413);

    const missingProjRenameRes = await fetch(`${baseUrl}/api/atlas/projects/does-not-exist/renames`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ renames: [] }),
    });
    assert.equal(missingProjRenameRes.status, 404);

    const badDiagramsRes = await fetch(`${baseUrl}/api/audit/diagrams`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ audit: { bogus: true } }),
    });
    assert.equal(badDiagramsRes.status, 400);
  } finally {
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections?.();
    });
    getJediStore().close();
    if (prevStoreDir === undefined) delete process.env.JEDI_STORE_DIR;
    else process.env.JEDI_STORE_DIR = prevStoreDir;
    if (prevMaxUnpackMb === undefined) delete process.env.JEDI_MAX_UNPACK_MB;
    else process.env.JEDI_MAX_UNPACK_MB = prevMaxUnpackMb;
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});
