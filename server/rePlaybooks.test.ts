import assert from 'node:assert/strict';
import test from 'node:test';
import { formatCompactToolSchemas } from './rePlaybooks.ts';

test('formatCompactToolSchemas renders nested argument types', () => {
  const out = formatCompactToolSchemas([
    {
      name: 'install_sandbox_tools',
      description: 'Installe des outils',
      parameters: {
        properties: {
          tools: {
            type: 'ARRAY',
            items: {
              type: 'OBJECT',
              properties: {
                name: { type: 'STRING' },
                ecosystem: { type: 'STRING', enum: ['system', 'npm', 'pip'] },
                packageName: { type: 'STRING' },
                purpose: { type: 'STRING' },
              },
              required: ['name', 'ecosystem', 'packageName', 'purpose'],
            },
          },
        },
        required: ['tools'],
      },
    },
  ]);

  assert.match(out, /install_sandbox_tools\(tools\*: array</);
  assert.match(out, /name: string/);
  assert.match(out, /ecosystem: system\|npm\|pip/);
  assert.match(out, /packageName: string/);
  assert.match(out, /purpose: string/);
});

test('formatCompactToolSchemas lists MCP tools', () => {
  const out = formatCompactToolSchemas(
    [{ name: 'call_mcp_tool', description: 'Appelle un outil MCP' }],
    [{ name: 'demo', tools: [{ name: 'ping', description: 'Ping server' }] }],
  );
  assert.match(out, /call_mcp_tool\(\): Appelle un outil MCP/);
  assert.match(out, /MCP demo: ping \(Ping server\)/);
});
