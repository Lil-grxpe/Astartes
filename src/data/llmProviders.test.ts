import test from 'node:test';
import assert from 'node:assert/strict';
import { LLM_PROVIDERS, findProviderAndModel } from './llmProviders';

test('LLM_PROVIDERS defines distinct ranked providers with models', () => {
  assert.equal(LLM_PROVIDERS.length, 22);
  const ids = new Set(LLM_PROVIDERS.map((p) => p.id));
  assert.equal(ids.size, 22);

  for (const provider of LLM_PROVIDERS) {
    assert.ok(provider.models.length >= 1, `Provider ${provider.id} must have >= 1 model`);
    assert.ok(provider.envVar.length > 0, `Provider ${provider.id} must declare an envVar`);
  }
});

test('SubQ and OpenCode are registered as OpenAI-compatible providers', () => {
  const subq = findProviderAndModel('subq', 'subq-savant-1.4');
  assert.equal(subq.provider.envVar, 'SUBQ_API_KEY');
  assert.equal(subq.provider.baseUrl, 'https://api.subq.ai/v1');
  assert.equal(subq.model.contextWindow, 4194304);

  const opencode = findProviderAndModel('opencode', 'gpt-6.3-astra');
  assert.equal(opencode.provider.envVar, 'OPENCODE_API_KEY');
  assert.equal(opencode.provider.baseUrl, 'https://opencode.ai/inference/openai/v1');
  assert.equal(opencode.model.id, 'gpt-6.3-astra');
});

test('findProviderAndModel returns requested provider/model and falls back cleanly', () => {
  const { provider, model } = findProviderAndModel('deepseek', 'deepseek-v4.1-flash');
  assert.equal(provider.id, 'deepseek');
  assert.equal(model.id, 'deepseek-v4.1-flash');

  const fallback = findProviderAndModel('nonexistent', 'nonexistent');
  assert.equal(fallback.provider.id, 'google');
  assert.equal(fallback.model.id, 'gemini-4-hydrogen');
});
