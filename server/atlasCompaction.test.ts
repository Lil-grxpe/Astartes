import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import type { ArchEdge, ArchNode, SoftwareProject } from '../src/types/architecture.ts';
import {
  ATLAS_COMPACT_EDGE_LIMIT,
  ATLAS_COMPACT_NODE_LIMIT,
  buildCompactAtlasProject,
} from './atlasCompaction.ts';
import { JediStore } from './storage.ts';

function makeNode(index: number): ArchNode {
  const id = `n-${index}`;
  return {
    id,
    name: `fn_${index}`,
    path: `0x${(0x401000 + index * 16).toString(16)}`,
    stratumId: 'carte-internal',
    kind: 'domain',
    loc: 12,
    exports: Array.from({ length: 100 }, (_, i) => `export_${index}_${i}`),
    summary: `Résumé ${index} ` + 'détail '.repeat(500),
    hasFullCode: true,
    codeLanguage: 'x86asm',
    carteMeta: {
      debut: `0x${(0x401000 + index * 16).toString(16)}`,
      fin: `0x${(0x401000 + index * 16 + 15).toString(16)}`,
      taille: 16,
      fnType: 'interne',
      confiance: 'analyse',
      fragmentePossible: false,
      moteurs: ['ghidra'],
      referencesDonnees: Array.from({ length: 100 }, (_, i) => `0x${0x500000 + index * 100 + i}`),
      indirectSites: Array.from({ length: 200 }, (_, site) => ({
        depuis: `0x${0x401000 + index * 16 + site}`,
        genre: site % 2 === 0 ? ('appel' as const) : ('saut' as const),
        resolution: 'non_resolu' as const,
        confiance: site % 3 === 0 ? ('nulle' as const) : ('basse' as const),
        cibles: Array.from(
          { length: 100 },
          (_, target) => `0x${0x600000 + site * 100 + target}`,
        ),
      })),
      referencedStrings: Array.from({ length: 100 }, (_, i) => `chaine_${index}_${i}`),
      dynamicResolution: {
        resolvedStrings: Array.from({ length: 60 }, (_, i) => `dyn_${i}`),
        resolvedApis: Array.from({ length: 60 }, (_, i) => ({
          hash: `hash_${i}`,
          apiName: `Api${i}`,
          dll: 'kernel32.dll',
        })),
        lastEmulatedAt: '2026-12-21T00:00:00.000Z',
        stepsExecuted: 42,
      },
    },
  };
}

function makeLargeProject(): SoftwareProject {
  const nodes = Array.from({ length: 250 }, (_, index) => makeNode(index));
  const edges: ArchEdge[] = [];
  for (let i = 0; i < 250; i++) {
    edges.push({
      id: `ring-${i}`,
      source: `n-${i}`,
      target: `n-${(i + 1) % 250}`,
      kind: 'rpc',
      weight: 1,
    });
  }
  for (let i = 0; i < 500; i++) {
    edges.push({
      id: `extra-${i}`,
      source: `n-${i % 200}`,
      target: `n-${(i * 7) % 200}`,
      kind: 'event',
      weight: 2,
      callBindings: Array.from({ length: 12 }, (_, b) => ({
        fromFn: `n-${i % 200}`,
        toFn: `fn_${b}`,
      })),
      carteMeta: { callType: 'direct', confiance: 'confirme' },
    });
  }
  return {
    id: 'compact-test-project',
    name: 'Compact Test',
    language: 'x86asm',
    description: 'Projet de test volumineux',
    strata: [],
    nodes,
    edges,
    createdAt: '2026-12-21T00:00:00.000Z',
  };
}

test('buildCompactAtlasProject borne les nœuds, arêtes et métadonnées massives', () => {
  const project = makeLargeProject();
  const compact = buildCompactAtlasProject(project);

  assert.equal(compact.nodes.length, ATLAS_COMPACT_NODE_LIMIT);
  assert.equal(compact.edges.length, ATLAS_COMPACT_EDGE_LIMIT);

  const keptIds = new Set(compact.nodes.map((node) => node.id));
  assert.ok(keptIds.has('n-0'));
  assert.ok(!keptIds.has('n-249'));
  for (const edge of compact.edges) {
    assert.ok(keptIds.has(edge.source), `source absente: ${edge.source}`);
    assert.ok(keptIds.has(edge.target), `cible absente: ${edge.target}`);
    assert.ok((edge.callBindings?.length ?? 0) <= 8);
  }
  for (const edge of compact.edges.filter((e) => e.id.startsWith('extra-'))) {
    assert.equal(edge.callBindings?.length, 8);
  }

  const node = compact.nodes[0];
  assert.equal(node.summary.length, 800);
  assert.equal(node.exports.length, 32);
  const meta = node.carteMeta as NonNullable<ArchNode['carteMeta']> & {
    indirectSiteCount?: number;
  };
  assert.equal(meta.indirectSites?.length, 16);
  assert.equal(meta.indirectSiteCount, 200);
  assert.ok(meta.indirectSites?.every((site) => site.cibles.length === 16));
  assert.equal(meta.referencesDonnees?.length, 16);
  assert.equal(meta.referencedStrings?.length, 16);
  assert.equal(meta.dynamicResolution?.resolvedStrings.length, 40);
  assert.equal(meta.dynamicResolution?.resolvedApis.length, 40);

  assert.ok(JSON.stringify(compact).length < 3_000_000);
  assert.ok(JSON.stringify(project).length > 20_000_000);
});

test('JediStore.saveAtlasProject ne persiste que la vue compacte', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-atlas-compact-'));
  const store = new JediStore(tmpDir);
  try {
    const project = makeLargeProject();
    const saved = store.saveAtlasProject(project, { 'n-0': 'mov eax, 1' });
    assert.equal(saved.nodes.length, ATLAS_COMPACT_NODE_LIMIT);
    assert.equal(saved.edges.length, ATLAS_COMPACT_EDGE_LIMIT);
    assert.equal(store.getAtlasNodeCode(saved.id, 'n-0'), 'mov eax, 1');

    // Un second enregistrement doit mettre à jour la ligne sans la supprimer :
    // avec INSERT OR REPLACE, la cascade de clé étrangère effaçait tout le code.
    store.saveAtlasProject({ ...project, name: 'Compact Test v2' });
    assert.equal(store.getAtlasNodeCode(saved.id, 'n-0'), 'mov eax, 1');

    const summaries = store.listAtlasProjectSummaries();
    assert.equal(summaries.length, 1);
    assert.equal(summaries[0].id, 'compact-test-project');
    assert.equal(summaries[0].name, 'Compact Test v2');

    const loaded = store.getAtlasProject('compact-test-project');
    assert.ok(loaded);
    assert.equal(loaded.nodes.length, ATLAS_COMPACT_NODE_LIMIT);
    assert.equal(loaded.edges.length, ATLAS_COMPACT_EDGE_LIMIT);
    assert.ok(JSON.stringify(loaded).length < 3_000_000);
  } finally {
    store.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});
