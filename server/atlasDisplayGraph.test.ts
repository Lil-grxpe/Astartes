import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import type { SoftwareProject } from '../src/types/architecture.ts';
import { buildDisplayGraph, pageDisplayGraph } from './atlasDisplayGraph.ts';
import { JediStore } from './storage.ts';

function makeProject(): SoftwareProject {
  const nodes = Array.from({ length: 25 }, (_, i) => ({
    id: `n-${i}`,
    name: `fn_${i}`,
    path: `0x${(0x401000 + i * 16).toString(16)}`,
    stratumId: i % 3 === 0 ? 'entries' : 'internal',
    kind: 'domain' as const,
    loc: 10,
    exports: [`export_${i}_a`, `export_${i}_b`],
    summary: `Résumé ${i} ` + 'x'.repeat(400),
    hasFullCode: true,
    codeLanguage: 'x86asm',
    aiRename:
      i === 0
        ? { suggestedName: 'entry_clean', confidence: 'haute' as const, rationale: 'test' }
        : undefined,
    carteMeta: {
      debut: `0x${(0x401000 + i * 16).toString(16)}`,
      fin: `0x${(0x401000 + i * 16 + 15).toString(16)}`,
      taille: 16,
      fnType: 'interne' as const,
      confiance: i % 5 === 0 ? ('basse' as const) : ('analyse' as const),
      fragmentePossible: i === 4,
      moteurs: ['ghidra', 'retdec'],
      indirectSites: [
        { depuis: '0x1', genre: 'appel' as const, resolution: 'non_resolu' as const, confiance: 'nulle' as const, cibles: [] },
        { depuis: '0x2', genre: 'saut' as const, resolution: 'non_resolu' as const, confiance: 'basse' as const, cibles: [] },
      ],
    },
  }));

  const edges = Array.from({ length: 40 }, (_, i) => ({
    id: `e-${i}`,
    source: `n-${i % 25}`,
    target: `n-${(i * 7 + 1) % 25}`,
    kind: 'rpc' as const,
    weight: 1,
    carteMeta: { callType: 'direct' as const, confiance: 'confirme' as const },
  }));

  return {
    id: 'p-display',
    name: 'Display Test',
    language: 'x86asm',
    description: 'test',
    strata: [
      { id: 'internal', label: 'Interne', order: 1, description: '' },
      { id: 'entries', label: 'Entrées', order: 0, description: '' },
    ],
    nodes,
    edges,
    createdAt: '2026-12-21T00:00:00.000Z',
  };
}

test('buildDisplayGraph conserve tous les nœuds mais borne leurs métadonnées', () => {
  const project = makeProject();
  const graph = buildDisplayGraph(project);

  assert.equal(graph.totalNodes, project.nodes.length);
  assert.equal(graph.nodes.length, project.nodes.length);
  assert.equal(graph.totalEdges, project.edges.length);
  assert.equal(graph.strata[0].id, 'entries');

  const first = graph.nodes[0];
  assert.equal(first.exports.length, 1);
  assert.equal(first.summary.length, 140);
  assert.equal(first.path, '');
  assert.equal(first.aiRename?.suggestedName, 'entry_clean');
  const meta = first.carteMeta as NonNullable<typeof first.carteMeta> & { indirectSiteCount?: number };
  assert.equal(meta.indirectSiteCount, 2);
  assert.equal(meta.indirectSites, undefined);
  assert.equal(meta.moteurs.length, 2);

  const entries = graph.clusters.find((c) => c.stratumId === 'entries');
  const internal = graph.clusters.find((c) => c.stratumId === 'internal');
  assert.ok(entries && internal);
  assert.equal(entries.count + internal.count, project.nodes.length);
  assert.equal(entries.order, 0);
  assert.ok(entries.riskyCount > 0);
  assert.ok(
    entries.outgoing.internal !== undefined || entries.internalEdges >= 0,
    'les agrégats inter-strates sont calculés',
  );
});

test('pageDisplayGraph livre chaque nœud et chaque arête exactement une fois', () => {
  const graph = buildDisplayGraph(makeProject());
  const limit = 7;
  const seenNodes: string[] = [];
  const seenEdges: string[] = [];
  let offset: number | null = 0;
  let pages = 0;
  while (offset !== null) {
    const page = pageDisplayGraph(graph, offset, limit);
    assert.equal(page.offset, offset);
    assert.ok(page.nodes.length <= limit);
    seenNodes.push(...page.nodes.map((n) => n.id));
    seenEdges.push(...page.edges.map((e) => e.id));
    offset = page.nextOffset;
    pages++;
    assert.ok(pages < 20);
  }
  assert.equal(seenNodes.length, graph.totalNodes);
  assert.equal(new Set(seenNodes).size, graph.totalNodes);
  assert.equal(seenEdges.length, graph.edges.length);
  assert.equal(new Set(seenEdges).size, graph.edges.length);
});

test('JediStore persiste et recharge le graphe d’affichage', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-display-graph-'));
  const store = new JediStore(tmpDir);
  try {
    const project = makeProject();
    store.saveAtlasProject(project);

    const cached = store.getAtlasDisplayGraph(project.id);
    assert.ok(cached);
    assert.equal(cached.totalNodes, project.nodes.length);
    assert.equal(cached.nodes.length, project.nodes.length);

    // La vue compacte reste bornée indépendamment du graphe d'affichage.
    const compact = store.getAtlasProject(project.id);
    assert.ok(compact);
    assert.ok(compact.nodes.length <= project.nodes.length);

    store.deleteAtlasProject(project.id);
    assert.equal(store.getAtlasDisplayGraph(project.id), null);
  } finally {
    store.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});
