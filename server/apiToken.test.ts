import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { API_TOKEN_FILENAME, ensureApiTokenFile, resolveApiToken } from './apiToken.ts';

async function makeTempStore(): Promise<string> {
  return fs.mkdtemp(path.join(os.tmpdir(), 'jedi-api-token-'));
}

test('ensureApiTokenFile crée un jeton hexadécimal de 64 caractères en 0600', async () => {
  const storeDir = await makeTempStore();
  try {
    const token = ensureApiTokenFile(storeDir);
    assert.match(token, /^[0-9a-f]{64}$/);

    const tokenPath = path.join(storeDir, API_TOKEN_FILENAME);
    const stat = await fs.stat(tokenPath);
    assert.equal(stat.mode & 0o777, 0o600);

    const content = await fs.readFile(tokenPath, 'utf8');
    assert.equal(content, token);
    assert.equal(resolveApiToken({}, storeDir), token);
  } finally {
    await fs.rm(storeDir, { recursive: true, force: true });
  }
});

test('ensureApiTokenFile est stable au second appel et corrige des permissions invalides', async () => {
  const storeDir = await makeTempStore();
  try {
    const first = ensureApiTokenFile(storeDir);
    const second = ensureApiTokenFile(storeDir);
    assert.equal(second, first);

    const tokenPath = path.join(storeDir, API_TOKEN_FILENAME);
    await fs.chmod(tokenPath, 0o644);
    assert.equal((await fs.stat(tokenPath)).mode & 0o777, 0o644);

    const third = ensureApiTokenFile(storeDir);
    assert.equal(third, first);
    assert.equal((await fs.stat(tokenPath)).mode & 0o777, 0o600);

    await fs.chmod(tokenPath, 0o000);
    const fourth = ensureApiTokenFile(storeDir);
    assert.equal(fourth, first);
    assert.equal((await fs.stat(tokenPath)).mode & 0o777, 0o600);
  } finally {
    await fs.rm(storeDir, { recursive: true, force: true });
  }
});

test('resolveApiToken privilégie JEDI_API_TOKEN puis lit api-token avec trim et borne 512', async () => {
  const storeDir = await makeTempStore();
  try {
    ensureApiTokenFile(storeDir);
    assert.equal(resolveApiToken({ JEDI_API_TOKEN: '  env-token  ' }, storeDir), 'env-token');
    assert.equal(resolveApiToken({ JEDI_API_TOKEN: '   ' }, storeDir), ensureApiTokenFile(storeDir));

    const tokenPath = path.join(storeDir, API_TOKEN_FILENAME);
    await fs.writeFile(tokenPath, `  ${'a'.repeat(32)}\n`, { mode: 0o600 });
    assert.equal(resolveApiToken({}, storeDir), 'a'.repeat(32));

    await fs.writeFile(tokenPath, 'b'.repeat(513), { mode: 0o600 });
    assert.equal(resolveApiToken({}, storeDir), null);
    assert.equal(resolveApiToken({ JEDI_API_TOKEN: 'c'.repeat(513) }, storeDir), null);
  } finally {
    await fs.rm(storeDir, { recursive: true, force: true });
  }
});

test('resolveApiToken retourne null si le fichier est absent ou illisible', async () => {
  const missingDir = path.join(os.tmpdir(), `jedi-api-token-absent-${Date.now()}-${Math.random()}`);
  assert.equal(resolveApiToken({}, missingDir), null);
  assert.equal(resolveApiToken({}, ''), null);
});
