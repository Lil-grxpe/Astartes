import assert from 'node:assert/strict';
import test from 'node:test';
import { diffFunctionSets, toSecurityFunctionSummary, type DiffFunctionSummary } from './binaryDiffer.ts';
import {
  classifySecurityCheck,
  computeSecurityCheckDelta,
  type SecurityFunctionSummary,
} from './structuralDiff.ts';

test('structuralDiff: delta de contrôles ajoutés/retirés par familles, branches et pile', () => {
  const oldFn: SecurityFunctionSummary = {
    name: 'parse_packet',
    blocks: [
      { address: '0x1000', calls: ['strcpy', 'check_len', 'free'], branches: 2, stackSize: 64 },
      { address: '0x1040', calls: ['validate_input'], branches: 2, stackSize: 32 },
    ],
  };
  const newFn: SecurityFunctionSummary = {
    name: 'parse_packet',
    blocks: [
      { address: '0x2000', calls: ['strcmp', 'bounds_check', 'strlen@plt'], branches: 3, stackSize: 96 },
      { address: '0x2040', calls: ['mutex_lock', 'atomic_load', 'memset'], branches: 3, stackSize: 48 },
    ],
  };

  const delta = computeSecurityCheckDelta(oldFn, newFn);
  assert.deepEqual(delta.addedChecks, ['bounds_check', 'strlen', 'mutex_lock', 'atomic_load', 'memset']);
  assert.deepEqual(delta.removedChecks, ['check_len', 'free', 'validate_input']);
  assert.deepEqual(delta.addedByFamily.borne_longueur, ['bounds_check', 'strlen']);
  assert.deepEqual(delta.addedByFamily.synchronisation, ['mutex_lock', 'atomic_load']);
  assert.deepEqual(delta.addedByFamily.memoire, ['memset']);
  assert.deepEqual(delta.removedByFamily.borne_longueur, ['check_len']);
  assert.deepEqual(delta.removedByFamily.memoire, ['free']);
  assert.deepEqual(delta.removedByFamily.validation, ['validate_input']);
  assert.equal(delta.branchDelta, 2);
  assert.equal(delta.stackDelta, 32);
  assert.equal(delta.risk, 'diminué');
  assert.ok(delta.reasons.some((r) => r.includes('Contrôles ajoutés (5)')));
  assert.ok(delta.reasons.some((r) => r.includes('Contrôles retirés (3)')));
  assert.ok(delta.reasons.some((r) => r.includes('Branches : +2')));
  assert.ok(delta.reasons.some((r) => r.includes('Pile (max bloc) : +32')));
  assert.ok(delta.reasons.some((r) => r.includes('Risque de vulnérabilité diminué')));
});

test('structuralDiff: retrait de contrôles => risque augmenté, reconnaissance de toutes les familles', () => {
  const oldFn: SecurityFunctionSummary = {
    name: 'legacy_fn',
    blocks: [
      {
        address: '0x1000',
        calls: [
          'strlen',
          'validate_user',
          'pthread_mutex_lock',
          'calloc',
          'setup_io',
          'memcpy_s',
          'memchr',
          'strtol',
          'isdigit',
          'verify_token',
          'mutex',
          'init_ctx',
        ],
        branches: 5,
        stackSize: 128,
      },
    ],
  };
  const newFn: SecurityFunctionSummary = {
    name: 'legacy_fn',
    blocks: [{ address: '0x2000', calls: ['strcmp'], branches: 1, stackSize: 16 }],
  };

  const delta = computeSecurityCheckDelta(oldFn, newFn);
  assert.deepEqual(delta.addedChecks, []);
  assert.equal(delta.removedChecks.length, 12);
  for (const expected of [
    'strlen',
    'memchr',
    'validate_user',
    'strtol',
    'isdigit',
    'verify_token',
    'pthread_mutex_lock',
    'mutex',
    'calloc',
    'memcpy_s',
    'setup_io',
    'init_ctx',
  ]) {
    assert.ok(delta.removedChecks.includes(expected), `${expected} doit être reconnu comme contrôle`);
  }
  assert.equal(delta.removedByFamily.borne_longueur?.length, 2);
  assert.equal(delta.removedByFamily.validation?.length, 4);
  assert.equal(delta.removedByFamily.synchronisation?.length, 2);
  assert.equal(delta.removedByFamily.memoire?.length, 2);
  assert.equal(delta.removedByFamily.initialisation?.length, 2);
  assert.equal(delta.branchDelta, -4);
  assert.equal(delta.stackDelta, -112);
  assert.equal(delta.risk, 'augmenté');
  assert.ok(delta.reasons.some((r) => r.includes('Risque de vulnérabilité augmenté')));
  assert.ok(delta.reasons.some((r) => r.includes('heuristique')));
});

test('structuralDiff: fonction identique => inchangé, et classification exposée', () => {
  const fn: SecurityFunctionSummary = {
    name: 'same',
    blocks: [{ address: '0x1000', calls: ['strlen@plt', 'validate_input'], branches: 3, stackSize: 48 }],
  };
  const delta = computeSecurityCheckDelta(fn, fn);
  assert.deepEqual(delta.addedChecks, []);
  assert.deepEqual(delta.removedChecks, []);
  assert.equal(delta.branchDelta, 0);
  assert.equal(delta.stackDelta, 0);
  assert.equal(delta.risk, 'inchangé');
  assert.ok(delta.reasons.some((r) => r.includes('Aucun changement de contrôle de sécurité')));

  assert.equal(classifySecurityCheck('strlen@plt')?.family, 'borne_longueur');
  assert.equal(classifySecurityCheck('bounds_check')?.family, 'borne_longueur');
  assert.equal(classifySecurityCheck('strtol')?.family, 'validation');
  assert.equal(classifySecurityCheck('verify_token')?.family, 'validation');
  assert.equal(classifySecurityCheck('atomic_store')?.family, 'synchronisation');
  assert.equal(classifySecurityCheck('free')?.family, 'memoire');
  assert.equal(classifySecurityCheck('memcpy_s')?.family, 'memoire');
  assert.equal(classifySecurityCheck('setup_ctx')?.family, 'initialisation');
  assert.equal(classifySecurityCheck('strcmp'), null);
});

test('binaryDiffer: enrichit les entrées de diff avec structuralDelta sans casser la sortie', () => {
  const oldFns: DiffFunctionSummary[] = [
    {
      name: 'parse_hdr',
      size: 30,
      bodyText: 'mov eax, edi\ncall strlen\ncall validate_input\nret',
      callees: ['strlen', 'validate_input'],
      strings: [],
      riskyCalls: [],
    },
    {
      name: 'sub_401000',
      size: 20,
      bodyText: 'mov eax, 1\ncall free\nret',
      callees: ['free'],
      strings: [],
      riskyCalls: [],
    },
  ];
  const newFns: DiffFunctionSummary[] = [
    {
      name: 'parse_hdr',
      size: 24,
      bodyText: 'mov eax, edi\ncall validate_input\nret',
      callees: ['validate_input'],
      strings: [],
      riskyCalls: [],
    },
    {
      name: 'sub_401000',
      size: 24,
      bodyText: 'mov eax, 1\ncall free\ncall memset\nret',
      callees: ['free', 'memset'],
      strings: [],
      riskyCalls: [],
    },
    {
      name: 'new_guard',
      size: 32,
      bodyText: 'sub rsp, 0x20\ncall validate_new\ncall setup_guard\nadd rsp, 0x20\nret',
      callees: ['validate_new', 'setup_guard'],
      strings: [],
      riskyCalls: [],
    },
  ];

  const diff = diffFunctionSets(oldFns, newFns);
  // Champs historiques toujours présents
  assert.equal(diff.stats.modified, 2);
  assert.equal(diff.stats.added, 1);
  assert.equal(diff.stats.removed, 0);
  assert.ok(diff.topAuditTargets.length > 0);

  const parseEntry = diff.modifiedFunctions.find((e) => e.name === 'parse_hdr')!;
  assert.ok(parseEntry);
  assert.equal(parseEntry.structuralDelta?.risk, 'augmenté');
  assert.deepEqual(parseEntry.structuralDelta?.removedChecks, ['strlen']);
  assert.deepEqual(parseEntry.structuralDelta?.addedChecks, []);
  assert.ok(parseEntry.reasons.some((r) => r.includes('Contrôles de sécurité retirés : strlen')));
  assert.equal(typeof parseEntry.priorityScore, 'number');

  const addedEntry = diff.addedFunctions.find((e) => e.name === 'new_guard')!;
  assert.ok(addedEntry);
  assert.deepEqual(addedEntry.structuralDelta?.addedChecks, ['validate_new', 'setup_guard']);
  assert.equal(addedEntry.structuralDelta?.risk, 'diminué');
  assert.equal(addedEntry.structuralDelta?.stackDelta, 32);

  // Désactivation optionnelle : le champ enrichi disparaît, le reste intact.
  const without = diffFunctionSets(oldFns, newFns, { includeStructuralDelta: false });
  assert.equal(without.modifiedFunctions[0].structuralDelta, undefined);
  assert.equal(without.addedFunctions[0].structuralDelta, undefined);

  const summary = toSecurityFunctionSummary(oldFns[0]);
  assert.equal(summary.blocks[0].stackSize, 0);
  const withStack = toSecurityFunctionSummary(newFns[2]);
  assert.equal(withStack.blocks[0].stackSize, 32);
  assert.ok(withStack.blocks[0].calls.includes('validate_new'));
  assert.ok(withStack.blocks[0].calls.includes('setup_guard'));
});
