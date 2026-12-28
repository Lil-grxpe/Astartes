import assert from 'node:assert/strict';
import test from 'node:test';
import { EvidenceViewStore } from './evidenceViewStore.ts';
import {
  JEDI_LIMIT_INVENTORY,
  JEDI_REA_SCHEMA_VERSION,
  buildReaEnvelope,
  buildReaError,
  buildScopedDoctorReport,
  resolveActiveLimits,
} from './reaContract.ts';

test('reaContract builds unified envelope, error contract, and resolves clamped limits', () => {
  const env = buildReaEnvelope({
    tool: 'jedi_inspect_dotnet',
    platform: 'windows',
    target: { format: 'DOTNET_CIL', sizeBytes: 1024, sha256: 'abc' },
    evidence: [{ evidenceId: 'ev_1', level: 'E1', kind: 'static_parse', summary: 'CLR header found', reproducible: true }],
    limitations: [],
    unknowns: ['native import unresolved'],
    data: { types: 2 },
  });
  assert.equal(env.schemaVersion, JEDI_REA_SCHEMA_VERSION);
  assert.equal(env.platform, 'windows');
  assert.deepEqual(env.unknowns, ['native import unresolved']);

  const err = buildReaError({
    code: 'capability_unavailable',
    category: 'unavailable',
    message: 'jadx not installed',
    remediation: 'Enable jadx in jedi-heavy-worker',
  });
  assert.equal(err.code, 'capability_unavailable');
  assert.equal(err.retryable, false);
  assert.equal(err.retry_class, 'change_first');

  assert.ok(JEDI_LIMIT_INVENTORY.length >= 10);
  const clamped = resolveActiveLimits({ JEDI_MCP_MAX_OUTPUT_BYTES: '999' });
  const mcpLimit = clamped.find((l) => l.key === 'delivery.mcp_max_output_bytes');
  assert.equal(mcpLimit?.activeValue, 4_096);
});

test('buildScopedDoctorReport only flags checks matching the requested scope', () => {
  const report = buildScopedDoctorReport('android', {
    wine: { scopes: ['windows'], ready: false, detail: 'missing' },
    apkStatic: { scopes: ['android'], ready: true, detail: 'built-in ok' },
  });
  assert.equal(report.ready, true);
  assert.deepEqual(report.skippedOutsideScope, ['wine']);
});

test('EvidenceViewStore pages text and rows accurately with deterministic IDs and filtering', () => {
  const store = new EvidenceViewStore({ maxEntries: 4, maxBytes: 128 * 1024 });
  const longText = '0123456789'.repeat(20); // 200 chars
  const rows = Array.from({ length: 12 }, (_, i) => ({ name: i % 2 === 0 ? `auth_${i}` : `util_${i}` }));

  const rec = store.retain('test_tool', { manifest: longText, classes: rows });
  assert.match(rec.evidenceId, /^ev_[0-9a-f]{24}$/);

  const p1 = store.page({ evidenceId: rec.evidenceId, facet: 'manifest', offset: 0, limit: 100 });
  assert.equal(p1.kind, 'text');
  assert.equal(p1.nextOffset, 100);
  assert.equal((p1.slice as string).length, 100);

  const p2 = store.page({ evidenceId: rec.evidenceId, facet: 'manifest', offset: 100, limit: 100 });
  assert.equal(p2.nextOffset, null);

  const filtered = store.page({ evidenceId: rec.evidenceId, facet: 'classes', filter: 'auth_', offset: 0, limit: 2 });
  assert.equal(filtered.kind, 'rows');
  assert.equal(filtered.total, 6);
  assert.equal(filtered.nextOffset, 2);
});
