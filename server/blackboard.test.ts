import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  Blackboard,
  type BlackboardEdgeInput,
  type BlackboardNodeInput,
} from './blackboard.ts';

const PROJECT = 'proj-blackboard';

interface CleanupSink {
  after(fn: () => void): void;
}

function makeBoard(t: CleanupSink): Blackboard {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'jedi-blackboard-'));
  const board = new Blackboard(path.join(dir, 'jedi.sqlite'));
  t.after(() => {
    board.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return board;
}

function nodeInput(overrides: Partial<BlackboardNodeInput> = {}): BlackboardNodeInput {
  return {
    projectId: PROJECT,
    kind: 'Function',
    name: 'parse_packet',
    provenance: { agent: 'jedi-test', model: 'test-model', tool: 'unit-test' },
    ...overrides,
  };
}

function edgeInput(
  from: string,
  to: string,
  overrides: Partial<BlackboardEdgeInput> = {},
): BlackboardEdgeInput {
  return {
    projectId: PROJECT,
    from,
    to,
    kind: 'CALLS',
    provenance: { agent: 'jedi-test' },
    ...overrides,
  };
}

test('blackboard: création, getNode, listage, filtre kind et recherche', (t) => {
  const board = makeBoard(t);
  const fn = board.upsertNode(nodeInput());
  const evidence = board.upsertNode(
    nodeInput({ kind: 'Evidence', name: 'trace-1', evidenceLevel: 'E2' }),
  );
  const finding = board.upsertNode(
    nodeInput({ kind: 'Finding', name: 'heap-overflow', attributes: { severity: 'high', cvss: 8.1 } }),
  );
  const otherProject = board.upsertNode(nodeInput({ projectId: 'proj-other' }));

  assert.match(fn.id, /^node-[0-9a-f]{16}$/);
  assert.notEqual(fn.id, otherProject.id, 'même kind+name mais projet différent => id distinct');
  assert.equal(fn.provenance.agent, 'jedi-test');
  assert.ok(fn.provenance.timestamp, 'timestamp de provenance généré');
  assert.equal(evidence.evidenceLevel, 'E2');
  assert.deepEqual(finding.attributes, { severity: 'high', cvss: 8.1 });

  assert.deepEqual(board.getNode(fn.id), fn);
  assert.equal(board.getNode(fn.id, PROJECT)?.name, 'parse_packet');
  assert.equal(board.getNode(fn.id, 'proj-other'), null, 'getNode filtre le projet');
  assert.equal(board.getNode('node-absent'), null);

  assert.equal(board.listNodes({ projectId: PROJECT }).length, 3);
  assert.deepEqual(
    board.listNodes({ projectId: PROJECT, kind: 'Function' }).map((n) => n.id),
    [fn.id],
  );
  assert.deepEqual(
    board.listNodes({ projectId: PROJECT, query: 'HEAP' }).map((n) => n.name),
    ['heap-overflow'],
    'recherche insensible à la casse',
  );
  assert.equal(board.listNodes({ projectId: PROJECT, limit: 2 }).length, 2);
  assert.equal(board.listNodes({ projectId: 'proj-vide' }).length, 0);
});

test('blackboard: upsert dédupliqué (nœuds et arêtes)', (t) => {
  const board = makeBoard(t);
  const first = board.upsertNode(
    nodeInput({ address: '0x1000', attributes: { note: 'v1' } }),
  );
  const second = board.upsertNode(
    nodeInput({
      address: '0x1040',
      attributes: { note: 'v2', verified: true },
      provenance: { agent: 'jedi-agent-2', timestamp: '2026-01-02T03:04:05.000Z' },
    }),
  );
  assert.equal(second.id, first.id, 'même (projectId, kind, name) => même id');
  assert.equal(board.listNodes({ projectId: PROJECT }).length, 1, 'aucun doublon de nœud');
  assert.equal(second.address, '0x1040');
  assert.deepEqual(second.attributes, { note: 'v2', verified: true });
  assert.equal(second.provenance.agent, 'jedi-agent-2');
  assert.equal(second.provenance.timestamp, '2026-01-02T03:04:05.000Z');

  const target = board.upsertNode(nodeInput({ kind: 'EntryPoint', name: 'main' }));
  const edgeA = board.addEdge(edgeInput(first.id, target.id, { kind: 'EXPOSES' }));
  const edgeB = board.addEdge(edgeInput(first.id, target.id, { kind: 'EXPOSES' }));
  assert.equal(edgeB.id, edgeA.id, 'même (from, to, kind) => même arête');
  assert.equal(board.exportProject(PROJECT).edges.length, 1, 'aucun doublon d\'arête');
});

test("blackboard: arête invalide (extrémité absente, mauvais projet, kind inconnu)", (t) => {
  const board = makeBoard(t);
  const a = board.upsertNode(nodeInput({ name: 'a' }));
  const b = board.upsertNode(nodeInput({ name: 'b' }));
  const foreign = board.upsertNode(nodeInput({ projectId: 'proj-other', name: 'foreign' }));

  assert.throws(
    () => board.addEdge(edgeInput(a.id, 'node-manquant')),
    /extrémité to introuvable/,
  );
  assert.throws(
    () => board.addEdge(edgeInput('node-manquant', b.id)),
    /extrémité from introuvable/,
  );
  assert.throws(
    () => board.addEdge(edgeInput(a.id, foreign.id)),
    /hors du projet/,
  );
  assert.throws(
    () => board.addEdge(edgeInput(a.id, b.id, { kind: 'INVALID' as never })),
    /kind d'arête inconnu/,
  );
  assert.throws(
    () => board.addEdge(edgeInput(a.id, b.id, { provenance: {} as never })),
    /provenance.agent obligatoire/,
  );
});

test('blackboard: bornes de validation (kind, nom, attributs, provenance, options)', (t) => {
  const board = makeBoard(t);

  assert.throws(() => board.upsertNode(nodeInput({ kind: 'Widget' as never })), /kind de nœud inconnu/);
  assert.throws(() => board.upsertNode(nodeInput({ name: '' })), /name ne peut pas être vide/);
  assert.throws(() => board.upsertNode(nodeInput({ name: '   ' })), /name ne peut pas être vide/);
  assert.throws(
    () => board.upsertNode(nodeInput({ name: 'x'.repeat(201) })),
    /name dépasse 200 caractères/,
  );
  assert.doesNotThrow(() => board.upsertNode(nodeInput({ name: 'x'.repeat(200) })));

  const tooManyKeys = Object.fromEntries(
    Array.from({ length: 65 }, (_, i) => [`k${i}`, i]),
  );
  assert.throws(
    () => board.upsertNode(nodeInput({ name: 'attrs-65', attributes: tooManyKeys })),
    /attributes dépasse 64 clés/,
  );
  assert.doesNotThrow(() =>
    board.upsertNode(nodeInput({ name: 'attrs-64', attributes: Object.fromEntries(Array.from({ length: 64 }, (_, i) => [`k${i}`, i])) })),
  );
  assert.throws(
    () => board.upsertNode(nodeInput({ name: 'attr-long', attributes: { blob: 'x'.repeat(1001) } })),
    /dépasse 1000 caractères/,
  );
  assert.doesNotThrow(() =>
    board.upsertNode(nodeInput({ name: 'attr-max', attributes: { blob: 'x'.repeat(1000) } })),
  );
  assert.throws(
    () => board.upsertNode(nodeInput({ name: 'attr-object', attributes: { bad: {} as never } })),
    /string\|number\|boolean/,
  );
  assert.throws(
    () => board.upsertNode(nodeInput({ name: 'prov', provenance: { timestamp: '2026-01-01T00:00:00.000Z' } as never })),
    /provenance.agent obligatoire/,
  );
  assert.throws(
    () => board.upsertNode(nodeInput({ name: 'prov-ts', provenance: { agent: 'a', timestamp: 'pas-une-date' } })),
    /provenance.timestamp invalide/,
  );
  assert.throws(
    () => board.upsertNode(nodeInput({ name: 'ev', evidenceLevel: 'E9' as never })),
    /evidenceLevel inconnu/,
  );
  assert.throws(() => board.listNodes({ projectId: PROJECT, limit: 0 }), /limit doit être un entier positif/);
  assert.throws(
    () => board.listNodes({ projectId: PROJECT, limit: 2.5 }),
    /limit doit être un entier positif/,
  );
  assert.throws(() => board.neighbors('x', { depth: 4 }), /depth doit être un entier entre 1 et 3/);
  assert.throws(() => board.neighbors('x', { depth: 0 }), /depth doit être un entier entre 1 et 3/);
  assert.throws(() => board.neighbors('node-manquant'), /nœud introuvable/);
});

test('blackboard: voisinage depth 1 et 2 avec filtre edgeKinds et direction', (t) => {
  const board = makeBoard(t);
  const a = board.upsertNode(nodeInput({ name: 'a' }));
  const b = board.upsertNode(nodeInput({ name: 'b' }));
  const c = board.upsertNode(nodeInput({ name: 'c' }));
  const d = board.upsertNode(nodeInput({ kind: 'Evidence', name: 'd' }));
  board.addEdge(edgeInput(a.id, b.id, { kind: 'CALLS' }));
  board.addEdge(edgeInput(b.id, c.id, { kind: 'CALLS' }));
  board.addEdge(edgeInput(a.id, d.id, { kind: 'SUPPORTS' }));

  const depth1 = board.neighbors(a.id, { depth: 1 });
  assert.deepEqual(
    new Set(depth1.nodes.map((n) => n.id)),
    new Set([a.id, b.id, d.id]),
  );
  assert.equal(depth1.nodes.find((n) => n.id === a.id)?.distance, 0);
  assert.equal(depth1.nodes.find((n) => n.id === b.id)?.distance, 1);
  assert.equal(depth1.edges.length, 2);

  const depth2 = board.neighbors(a.id, { depth: 2 });
  assert.deepEqual(
    new Set(depth2.nodes.map((n) => n.id)),
    new Set([a.id, b.id, c.id, d.id]),
    'depth 2 atteint c via b',
  );
  assert.equal(depth2.nodes.find((n) => n.id === c.id)?.distance, 2);
  assert.equal(depth2.edges.length, 3);

  const callsOnly = board.neighbors(a.id, { depth: 2, edgeKinds: ['CALLS'] });
  assert.deepEqual(
    new Set(callsOnly.nodes.map((n) => n.id)),
    new Set([a.id, b.id, c.id]),
  );
  assert.ok(callsOnly.edges.every((e) => e.kind === 'CALLS'));

  const outOnly = board.neighbors(b.id, { depth: 2, direction: 'out' });
  assert.deepEqual(
    new Set(outOnly.nodes.map((n) => n.id)),
    new Set([b.id, c.id]),
  );
  const inOnly = board.neighbors(c.id, { depth: 2, direction: 'in' });
  assert.deepEqual(
    new Set(inOnly.nodes.map((n) => n.id)),
    new Set([a.id, b.id, c.id]),
  );

  const noKinds = board.neighbors(a.id, { depth: 2, edgeKinds: [] });
  assert.deepEqual(noKinds.nodes.map((n) => n.id), [a.id]);
  assert.equal(noKinds.edges.length, 0);
});

test('blackboard: export/import aller-retour et import replace', (t) => {
  const board = makeBoard(t);
  const fn = board.upsertNode(
    nodeInput({ address: '0x401000', attributes: { arch: 'x86-64', score: 3 }, evidenceLevel: 'E3' }),
  );
  const finding = board.upsertNode(
    nodeInput({ kind: 'Finding', name: 'use-after-free', attributes: { severity: 'critical' } }),
  );
  board.addEdge(edgeInput(fn.id, finding.id, { kind: 'EXPOSES' }));
  board.addEdge(edgeInput(finding.id, fn.id, { kind: 'SUPPORTS' }));

  const exported = board.exportProject(PROJECT);
  assert.equal(exported.nodes.length, 2);
  assert.equal(exported.edges.length, 2);

  const removed = board.removeProject(PROJECT);
  assert.equal(removed.removedNodes, 2);
  assert.equal(removed.removedEdges, 2);
  assert.equal(board.listNodes({ projectId: PROJECT }).length, 0);

  const result = board.importProject(exported);
  assert.deepEqual(result, { projectId: PROJECT, nodes: 2, edges: 2 });
  assert.deepEqual(board.exportProject(PROJECT), exported, 'export => import => export identique');

  const second = board.importProject(exported, { replace: true });
  assert.deepEqual(second, { projectId: PROJECT, nodes: 2, edges: 2 });
  assert.deepEqual(board.exportProject(PROJECT), exported, 'import replace reste idempotent');

  assert.throws(
    () => board.importProject(JSON.stringify(exported), { projectId: 'proj-other' }),
    /diffère du projet cible/,
  );
  assert.throws(() => board.importProject('{ pas du json'), /JSON invalide/);
  assert.throws(
    () => board.importProject({ nodes: 'nope', edges: [] }),
    /nodes doit être un tableau/,
  );
});

test('blackboard: résumé par kind et suppression du projet', (t) => {
  const board = makeBoard(t);
  const a = board.upsertNode(nodeInput({ name: 'a' }));
  const b = board.upsertNode(nodeInput({ name: 'b' }));
  board.upsertNode(nodeInput({ kind: 'Finding', name: 'f1' }));
  board.upsertNode(nodeInput({ kind: 'Finding', name: 'f2' }));
  board.upsertNode(nodeInput({ kind: 'Evidence', name: 'e1', evidenceLevel: 'E1' }));
  board.upsertNode(nodeInput({ projectId: 'proj-other', name: 'ailleurs' }));
  board.addEdge(edgeInput(a.id, b.id, { kind: 'CALLS' }));

  const summary = board.summarizeProject(PROJECT);
  assert.equal(summary.projectId, PROJECT);
  assert.equal(summary.nodes.total, 5);
  assert.equal(summary.nodes.byKind.Function, 2);
  assert.equal(summary.nodes.byKind.Finding, 2);
  assert.equal(summary.nodes.byKind.Evidence, 1);
  assert.equal(summary.nodes.byKind.Binary, 0);
  assert.equal(summary.edges.total, 1);
  assert.equal(summary.edges.byKind.CALLS, 1);
  assert.equal(summary.edges.byKind.EXPOSES, 0);

  const removed = board.removeProject(PROJECT);
  assert.deepEqual(removed, { projectId: PROJECT, removedNodes: 5, removedEdges: 1 });
  assert.equal(board.summarizeProject(PROJECT).nodes.total, 0);
  assert.equal(board.listNodes({ projectId: 'proj-other' }).length, 1, 'les autres projets sont intacts');
  assert.deepEqual(board.removeProject(PROJECT), { projectId: PROJECT, removedNodes: 0, removedEdges: 0 });
});

test('blackboard: persistance sur disque entre deux instances', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'jedi-blackboard-persist-'));
  const dbPath = path.join(dir, 'jedi.sqlite');
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  const first = new Blackboard(dbPath);
  const node = first.upsertNode(nodeInput({ attributes: { kept: true } }));
  first.close();

  const second = new Blackboard(dbPath);
  try {
    assert.deepEqual(second.getNode(node.id), node);
    assert.equal(second.listNodes({ projectId: PROJECT }).length, 1);
  } finally {
    second.close();
  }
});

test('blackboard: chemin par défaut JEDI_STORE_DIR/jedi.sqlite', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'jedi-blackboard-store-'));
  const previous = process.env.JEDI_STORE_DIR;
  process.env.JEDI_STORE_DIR = dir;
  t.after(() => {
    if (previous === undefined) delete process.env.JEDI_STORE_DIR;
    else process.env.JEDI_STORE_DIR = previous;
    fs.rmSync(dir, { recursive: true, force: true });
  });

  const board = new Blackboard();
  try {
    assert.equal(board.dbPath, path.join(dir, 'jedi.sqlite'));
    board.upsertNode(nodeInput());
  } finally {
    board.close();
  }
  assert.ok(fs.existsSync(path.join(dir, 'jedi.sqlite')));
});
