import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import {
  buildUnshareArgs,
  getSandboxNetworkPolicy,
  isSandboxNetworkIsolationEnabled,
} from './sandboxNetworkPolicy.ts';
import { executeInSandbox, supportsLinuxUnshare } from './sandboxRunner.ts';
import { runConfinedSandboxCommands } from './sandboxToolchain.ts';

test('sandboxNetworkPolicy defaults to isolated and accepts explicit full opt-ins', () => {
  assert.equal(getSandboxNetworkPolicy({}), 'isolated');
  assert.equal(getSandboxNetworkPolicy({ JEDI_SANDBOX_NETWORK: 'isolated' }), 'isolated');
  for (const value of ['full', 'FULL', ' host ', 'open', 'internet', '1', 'true', 'yes', 'on']) {
    assert.equal(getSandboxNetworkPolicy({ JEDI_SANDBOX_NETWORK: value }), 'full', value);
  }
  assert.equal(isSandboxNetworkIsolationEnabled({}), true);
  assert.equal(isSandboxNetworkIsolationEnabled({ JEDI_SANDBOX_NETWORK: 'full' }), false);

  assert.deepEqual(buildUnshareArgs({ isolateNetwork: true }), [
    '-r', '-n', '-i', '-p', '-f', '--mount-proc',
  ]);
  assert.deepEqual(buildUnshareArgs({ isolateNetwork: false }), [
    '-r', '-i', '-p', '-f', '--mount-proc',
  ]);
});

test('JEDI_SANDBOX_NETWORK=full gives the local sandbox host network access while preserving other namespaces', async (t) => {
  if (!(await supportsLinuxUnshare())) {
    t.skip('Linux unshare unavailable in this environment');
    return;
  }

  const previous = process.env.JEDI_SANDBOX_NETWORK;
  const server = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end(`host-network-ok:${req.url}`);
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  const port = address.port;

  process.env.JEDI_SANDBOX_NETWORK = 'full';
  try {
    const res = await executeInSandbox({
      language: 'typescript',
      sourceCode: `export async function pingHost(port: number): Promise<string> {\n  const res = await fetch(\`http://127.0.0.1:\${port}/probe\`);\n  return await res.text();\n}\n`,
      testCode: `import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { pingHost } from './target.ts';\ntest('[SC-01] accès réseau hôte', async () => {\n  assert.equal(await pingHost(${port}), 'host-network-ok:/probe');\n});\n`,
      scenarios: [
        {
          id: 'SC-01',
          title: 'accès réseau hôte',
          category: 'nominal',
          rationale: 'Vérifie stack réseau hôte complète',
          inputSummary: `GET http://127.0.0.1:${port}/probe`,
        },
      ],
      options: { blockNetwork: true, enableLoopbackMock: true },
    });

    assert.equal(res.results.length, 1);
    assert.equal(res.results[0].status, 'passed', res.rawOutput);
    assert.equal(res.isolation.networkIsolated, false);
    assert.ok(res.isolation.namespaces.includes('CLONE_NEWUSER'));
    assert.ok(res.isolation.namespaces.includes('CLONE_NEWPID'));
    assert.ok(res.isolation.namespaces.includes('CLONE_NEWIPC'));
    assert.ok(!res.isolation.namespaces.includes('CLONE_NEWNET'));

    const traces = await runConfinedSandboxCommands({
      language: 'typescript',
      sourceCode: 'export const value = 1;\n',
      triggeredBy: 'user',
      commands: [
        {
          cmd: 'python3',
          args: [
            '-c',
            `import urllib.request,sys; sys.stdout.write(urllib.request.urlopen('http://127.0.0.1:${port}/confined').read().decode())`,
          ],
        },
      ],
    });
    assert.equal(traces.length, 1);
    assert.equal(traces[0].exitCode, 0, traces[0].stderr);
    assert.equal(traces[0].stdout, 'host-network-ok:/confined');
    assert.equal(traces[0].networkIsolated, false);
  } finally {
    if (previous === undefined) delete process.env.JEDI_SANDBOX_NETWORK;
    else process.env.JEDI_SANDBOX_NETWORK = previous;
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
