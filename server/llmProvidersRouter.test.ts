import assert from 'node:assert/strict';
import test from 'node:test';
import { extractJsonObject } from './llmProvidersRouter.ts';

test('extractJsonObject ignores trailing commentary and markdown fences', () => {
  assert.equal(
    extractJsonObject('{"action":"final","reply":"ok"}\n\nTOOL_RESULT: du bruit'),
    '{"action":"final","reply":"ok"}',
  );
  assert.equal(
    extractJsonObject('Voici le résultat :\n```json\n{"action":"tool","toolArgs":{"x":"a}b"}}\n```\nfin'),
    '{"action":"tool","toolArgs":{"x":"a}b"}}',
  );
  assert.equal(extractJsonObject('pas de json'), 'pas de json');
});
