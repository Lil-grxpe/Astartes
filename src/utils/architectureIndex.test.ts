import test from 'node:test';
import assert from 'node:assert/strict';
import { parseArchitectureContext } from './auditLogic';
import {
  buildArchitectureIndex,
  findArchitecturePaths,
  getKHopNeighborhood,
  searchSymbols,
} from './architectureIndex';

const SAMPLE_LARGE_JSON = JSON.stringify({
  summary: 'Firmware & telemetry pipeline',
  nodes: [
    { id: 'rx_irq', name: 'rx_irq', kind: 'module', address: '0x1100', section: '.text' },
    { id: 'decode_frame', name: 'decode_frame', kind: 'function', address: '0x1240', sizeBytes: 128, section: '.text', riskNote: 'Décodage réseau' },
    { id: 'parse_packet_header', name: 'parse_packet_header', kind: 'function', address: '0x1320', sizeBytes: 184, section: '.text', riskNote: 'Zone suspecte overflow' },
    { id: 'validate_crc', name: 'validate_crc', kind: 'function', address: '0x1450', sizeBytes: 64, section: '.text' },
    { id: 'dma_ring', name: 'dma_ring', kind: 'datastore', riskNote: 'Buffer DMA' },
    { id: 'ui_telemetry', name: 'ui_telemetry', kind: 'external' },
    { id: 'unrelated_a', name: 'unrelated_a', kind: 'module' },
    { id: 'unrelated_b', name: 'unrelated_b', kind: 'module' },
  ],
  edges: [
    { from: 'rx_irq', to: 'decode_frame', relation: 'transmet octet brut' },
    { from: 'decode_frame', to: 'parse_packet_header', relation: 'passe en-tête', critical: true },
    { from: 'parse_packet_header', to: 'validate_crc', relation: 'vérifie somme contrôle' },
    { from: 'parse_packet_header', to: 'dma_ring', relation: 'copie payload', critical: true },
    { from: 'unrelated_a', to: 'unrelated_b', relation: 'log interne' },
  ],
});

test('searchSymbols locates obfuscated addresses and symbol names punctually', () => {
  const ctx = parseArchitectureContext(SAMPLE_LARGE_JSON, 'parse_packet_header');
  const idx = buildArchitectureIndex(ctx);

  const byAddr = searchSymbols(idx, '0x1320');
  assert.equal(byAddr.length, 1);
  assert.equal(byAddr[0].node.id, 'parse_packet_header');

  const byRisk = searchSymbols(idx, 'overflow');
  assert.equal(byRisk[0].node.id, 'parse_packet_header');
});

test('getKHopNeighborhood extracts bounded k-hop ego graph and binary targets', () => {
  const ctx = parseArchitectureContext(SAMPLE_LARGE_JSON, 'parse_packet_header');
  const idx = buildArchitectureIndex(ctx);

  const k1 = getKHopNeighborhood(idx, 'parse_packet_header', 1);
  const ids = new Set(k1.nodes.map((n) => n.id));
  assert.ok(ids.has('decode_frame'));
  assert.ok(ids.has('validate_crc'));
  assert.ok(ids.has('dma_ring'));
  assert.ok(!ids.has('unrelated_a'));
  assert.ok(k1.binaryTargets.some((b) => b.name === 'parse_packet_header' && b.address === '0x1320'));
});

test('findArchitecturePaths traces source-to-sink paths toward critical datastores', () => {
  const ctx = parseArchitectureContext(SAMPLE_LARGE_JSON, 'rx_irq');
  const idx = buildArchitectureIndex(ctx);

  const pathRes = findArchitecturePaths(idx, 'rx_irq');
  assert.ok(pathRes.paths.length >= 1);
  assert.deepEqual(pathRes.paths[0].nodeIds, ['rx_irq', 'decode_frame', 'parse_packet_header', 'dma_ring']);
  assert.equal(pathRes.paths[0].criticalCount, 2);
});
