import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { getJediPreferences, resetJediPreferences, saveJediPreferences } from './settingsManager.ts';
import { JediStore } from './storage.ts';

test('settingsManager saves, validates, clamps, and resets Jedi runtime preferences', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'jedi-settings-test-'));
  const store = new JediStore(tmpDir);

  try {
    const initial = getJediPreferences(store);
    assert.equal(initial.sandbox.blockNetwork, true);
    assert.equal(initial.sandbox.fuzzBudgetMs, 2200);
    assert.equal(initial.worker.defaultWorkerName, 'jedi-heavy-worker-docker');

    const updated = saveJediPreferences(
      {
        ollamaBaseUrl: 'http://127.0.0.1:11434/',
        sandbox: {
          blockNetwork: false,
          isolationRing: 2,
          fuzzBudgetMs: 999_999, // clamped to 15000
          maxCpuSec: 1, // clamped to 2
          offlineOnly: true,
        },
        worker: {
          controlUrlHint: 'https://jedi.internal:3000/',
          defaultStagingUrl: 'https://staging.example.com/',
        },
      },
      store,
    );

    assert.equal(updated.ollamaBaseUrl, 'http://127.0.0.1:11434');
    assert.equal(updated.sandbox.blockNetwork, false);
    assert.equal(updated.sandbox.isolationRing, 2);
    assert.equal(updated.sandbox.fuzzBudgetMs, 15000);
    assert.equal(updated.sandbox.maxCpuSec, 2);
    assert.equal(updated.sandbox.offlineOnly, true);
    assert.equal(updated.worker.controlUrlHint, 'https://jedi.internal:3000');
    assert.equal(updated.worker.defaultStagingUrl, 'https://staging.example.com');

    assert.throws(() => {
      saveJediPreferences({ ollamaBaseUrl: 'file:///etc/passwd' }, store);
    });

    const reset = resetJediPreferences(store);
    assert.equal(reset.sandbox.blockNetwork, true);
    assert.equal(reset.sandbox.isolationRing, 0);
    assert.equal(reset.sandbox.offlineOnly, false);
  } finally {
    store.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
