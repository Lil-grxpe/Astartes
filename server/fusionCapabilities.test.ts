import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import type { SoftwareProject } from '../src/types/architecture.ts';
import { JediStore } from './storage.ts';

test('JediStore persists Atlas projects/node codes/renames across instances', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-fusion-store-'));
  const store1 = new JediStore(tmpDir);
  try {
    const project: SoftwareProject = {
      id: 'atlas-test-1',
      name: 'Binary Firmware',
      language: 'ELF',
      description: 'Test persistence',
      strata: [{ id: 's1', label: 'Core', order: 0, description: 'Core text' }],
      nodes: [
        {
          id: 'n1',
          name: 'parse_frame',
          path: 'bin#text',
          stratumId: 's1',
          kind: 'service',
          loc: 20,
          exports: ['parse_frame'],
          summary: 'Parses frame',
          hasFullCode: true,
          codeLanguage: 'c',
        },
      ],
      edges: [],
      createdAt: new Date().toISOString(),
    };
    store1.saveAtlasProject(project, { n1: 'int parse_frame(void) { return 0; }' });
    store1.saveAtlasAiRenames(project.id, [
      {
        nodeId: 'n1',
        suggestedName: 'parse_frame_safe',
        confidence: 'haute',
        rationale: 'Validates header frame length',
        roleTag: 'parser',
      },
    ]);
    store1.close();

    const store2 = new JediStore(tmpDir);
    const loaded = store2.getAtlasProject(project.id);
    assert.ok(loaded);
    assert.equal(loaded.name, 'Binary Firmware');
    assert.equal(store2.getAtlasNodeCode(project.id, 'n1'), 'int parse_frame(void) { return 0; }');
    assert.equal(store2.getAtlasAiRenames(project.id).n1.suggestedName, 'parse_frame_safe');
    store2.close();
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});
