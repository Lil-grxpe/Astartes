import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { runHybridSastScan, runIndependentSastScan } from './sastScanner.ts';
import { parseSemgrepJson, probeSemgrep, scanWithSemgrep } from './semgrepAdapter.ts';

const FAKE_SEMGREP_JSON = JSON.stringify({
  version: '1.99.0-fake',
  results: [
    {
      check_id: 'python.lang.security.audit.eval-injection.eval-injection',
      path: 'app.py',
      start: { line: 3, col: 5 },
      end: { line: 3, col: 12 },
      extra: {
        message: 'Detected use of eval on user input',
        severity: 'ERROR',
        metadata: { category: 'security', cwe: ['CWE-95'] },
        lines: 'eval(user_input)',
      },
    },
    {
      check_id: 'python.lang.security.audit.hardcoded-password',
      path: 'src/b.py',
      start: { line: 12, col: 1 },
      extra: {
        message: 'Hardcoded password detected',
        severity: 'WARNING',
        metadata: { category: 'security' },
        lines: "password = 'hunter2'",
      },
    },
    {
      check_id: 'generic.audit.note',
      path: 'app.py',
      start: { line: 8, col: 1 },
      extra: {
        message: 'Information only',
        severity: 'INFO',
        lines: 'print(x)',
      },
    },
    {
      check_id: 'generic.critical.rce',
      path: 'src/c.py',
      start: { line: 1, col: 1 },
      extra: {
        message: 'Remote command execution',
        severity: 'CRITICAL',
        lines: 'os.system(cmd)',
      },
    },
  ],
  errors: [],
  paths: { scanned: ['/tmp/app.py', '/tmp/src/b.py'] },
});

async function withFakeSemgrep<T>(
  script: string,
  fn: (ctx: { binDir: string; logFile: string }) => Promise<T>,
): Promise<T> {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-semgrep-fake-'));
  const binDir = path.join(tmpDir, 'bin');
  const logFile = path.join(tmpDir, 'args.log');
  await fs.mkdir(binDir, { recursive: true });
  const exe = path.join(binDir, 'semgrep');
  await fs.writeFile(exe, script, { mode: 0o755 });
  const oldPath = process.env.PATH;
  const oldLog = process.env.FAKE_SEMGREP_LOG;
  process.env.PATH = `${binDir}${path.delimiter}${oldPath ?? '/usr/bin:/bin'}`;
  process.env.FAKE_SEMGREP_LOG = logFile;
  try {
    return await fn({ binDir, logFile });
  } finally {
    process.env.PATH = oldPath;
    if (oldLog === undefined) delete process.env.FAKE_SEMGREP_LOG;
    else process.env.FAKE_SEMGREP_LOG = oldLog;
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
}

const SUCCESS_SCRIPT = `#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "1.99.0-fake"
  exit 0
fi
printf '%s\\n' "$@" > "$FAKE_SEMGREP_LOG"
cat <<'JSON'
${FAKE_SEMGREP_JSON}
JSON
`;

test('semgrepAdapter: parseSemgrepJson mappe sévérités, catégories, chemins et borne les résultats', () => {
  const parsed = parseSemgrepJson(FAKE_SEMGREP_JSON, { baseDir: '/tmp', maxFindings: 10 });
  assert.equal(parsed.errors.length, 0);
  assert.equal(parsed.totalResults, 4);
  assert.equal(parsed.findings.length, 4);
  assert.equal(parsed.rulesApplied, 4);
  assert.equal(parsed.filesScanned, 2);
  assert.equal(parsed.truncated, false);

  assert.equal(parsed.findings[0].ruleId, 'python.lang.security.audit.eval-injection.eval-injection');
  assert.equal(parsed.findings[0].severity, 'elevee');
  assert.equal(parsed.findings[0].category, 'code_execution');
  assert.equal(parsed.findings[0].file, 'app.py');
  assert.equal(parsed.findings[0].line, 3);
  assert.match(parsed.findings[0].description, /eval/);
  assert.equal(parsed.findings[0].snippet, 'eval(user_input)');

  assert.equal(parsed.findings[1].severity, 'moyenne');
  assert.equal(parsed.findings[1].category, 'secrets');
  assert.equal(parsed.findings[2].severity, 'faible');
  assert.equal(parsed.findings[3].severity, 'critique');

  const bounded = parseSemgrepJson(FAKE_SEMGREP_JSON, { baseDir: '/tmp', maxFindings: 2 });
  assert.equal(bounded.findings.length, 2);
  assert.equal(bounded.truncated, true);
  assert.equal(bounded.totalResults, 4);

  const absolute = parseSemgrepJson(
    JSON.stringify({
      results: [
        {
          check_id: 'generic.test.rule',
          path: '/tmp/project/src/vuln.c',
          start: { line: 9 },
          extra: { message: 'test', severity: 'ERROR', lines: 'strcpy(a,b)' },
        },
      ],
      paths: { scanned: ['/tmp/project/src/vuln.c'] },
    }),
    { baseDir: '/tmp/project', maxFindings: 10 },
  );
  assert.equal(absolute.findings[0].file, 'src/vuln.c');
  assert.equal(absolute.findings[0].line, 9);

  const invalid = parseSemgrepJson('not json at all {{{', { maxFindings: 10 });
  assert.equal(invalid.findings.length, 0);
  assert.ok(invalid.errors.length > 0);
});

test('semgrepAdapter: absence de semgrep -> { available: false, reason } sans exception', async () => {
  const emptyDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-semgrep-empty-path-'));
  const oldPath = process.env.PATH;
  process.env.PATH = emptyDir;
  try {
    const probe = await probeSemgrep();
    assert.equal(probe.available, false);
    assert.ok(probe.reason && probe.reason.includes('introuvable'));

    const res = await scanWithSemgrep({ targetPath: emptyDir });
    assert.equal(res.available, false);
    assert.equal(res.ok, false);
    assert.ok(res.reason && res.reason.length > 0);
    assert.deepEqual(res.findings, []);
    assert.equal(res.truncated, false);
  } finally {
    process.env.PATH = oldPath;
    await fs.rm(emptyDir, { recursive: true, force: true });
  }
});

test('semgrepAdapter: exécute le faux semgrep avec --json --quiet --config auto et borne la sortie', async () => {
  const workDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-semgrep-scan-'));
  try {
    await withFakeSemgrep(SUCCESS_SCRIPT, async ({ logFile }) => {
      const probe = await probeSemgrep();
      assert.equal(probe.available, true);
      assert.ok(probe.version?.includes('1.99.0-fake'));

      const res = await scanWithSemgrep({
        targetPath: workDir,
        maxFindings: 2,
        timeoutMs: 5000,
        maxBuffer: 1024 * 1024,
      });
      assert.equal(res.available, true);
      assert.equal(res.ok, true);
      assert.equal(res.truncated, true);
      assert.equal(res.findings.length, 2);
      assert.equal(res.rulesApplied, 4);
      assert.equal(res.filesScanned, 2);
      assert.equal(res.findings[0].severity, 'elevee');

      const loggedArgs = (await fs.readFile(logFile, 'utf8')).trim().split(/\r?\n/);
      assert.deepEqual(loggedArgs.slice(0, 4), ['--json', '--quiet', '--config', 'auto']);
      assert.equal(loggedArgs[4], await fs.realpath(workDir));
    });
  } finally {
    await fs.rm(workDir, { recursive: true, force: true });
  }
});

test('semgrepAdapter: refuse un chemin hors périmètre et les échecs externes restent des limitations', async () => {
  const tmpRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-semgrep-perim-'));
  const allowedDir = path.join(tmpRoot, 'allowed');
  const outsideDir = path.join(tmpRoot, 'outside');
  try {
    await fs.mkdir(allowedDir, { recursive: true });
    await fs.mkdir(outsideDir, { recursive: true });
    const outsideFile = path.join(outsideDir, 'secret.py');
    await fs.writeFile(outsideFile, 'eval(x)\n');

    await withFakeSemgrep(SUCCESS_SCRIPT, async ({ logFile }) => {
      const refused = await scanWithSemgrep({
        targetPath: outsideFile,
        allowedRoot: allowedDir,
        timeoutMs: 5000,
      });
      assert.equal(refused.available, true);
      assert.equal(refused.ok, false);
      assert.match(refused.reason ?? '', /hors du périmètre|refusé/i);
      assert.deepEqual(refused.findings, []);
      await assert.rejects(fs.access(logFile), 'le faux semgrep ne doit pas être lancé hors périmètre');

      const missing = await scanWithSemgrep({
        targetPath: path.join(allowedDir, 'absent.py'),
        allowedRoot: allowedDir,
      });
      assert.equal(missing.ok, false);
      assert.match(missing.reason ?? '', /introuvable/i);
    });

    const failingScript = `#!/bin/sh
if [ "$1" = "--version" ]; then echo "1.99.0-fake"; exit 0; fi
echo "fatal parse error" >&2
exit 2
`;
    await withFakeSemgrep(failingScript, async () => {
      const failed = await scanWithSemgrep({ targetPath: allowedDir, timeoutMs: 5000 });
      assert.equal(failed.available, true);
      assert.equal(failed.ok, false);
      assert.match(failed.reason ?? '', /Échec Semgrep|code 2/i);
      assert.deepEqual(failed.findings, []);
    });

    const slowScript = `#!/bin/sh
if [ "$1" = "--version" ]; then echo "1.99.0-fake"; exit 0; fi
sleep 5
`;
    await withFakeSemgrep(slowScript, async () => {
      const timedOut = await scanWithSemgrep({ targetPath: allowedDir, timeoutMs: 200 });
      assert.equal(timedOut.ok, false);
      assert.match(timedOut.reason ?? '', /timeout|interrompu/i);
    });
  } finally {
    await fs.rm(tmpRoot, { recursive: true, force: true });
  }
});

test('sastScanner: hybride préfère Semgrep, retombe sur regex si absent, API par défaut inchangée', async () => {
  const workDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-sast-hybrid-'));
  const file = path.join(workDir, 'app.ts');
  try {
    await fs.writeFile(file, 'export function run(x: string) { return eval(x); }\n');

    // Défaut historique : regex uniquement, même si un faux semgrep est dans le PATH.
    await withFakeSemgrep(SUCCESS_SCRIPT, async ({ logFile }) => {
      const legacy = await runIndependentSastScan({ targetPath: file });
      assert.equal(legacy.engine, 'regex');
      assert.ok(legacy.findings.some((f) => f.ruleId === 'js-eval'));
      await assert.rejects(fs.access(logFile), 'le mode par défaut ne doit pas appeler semgrep');

      const hybrid = await runHybridSastScan({ targetPath: file, semgrepTimeoutMs: 5000 });
      assert.equal(hybrid.engine, 'semgrep');
      assert.equal(hybrid.findings[0].ruleId, 'python.lang.security.audit.eval-injection.eval-injection');
      assert.equal(hybrid.bySeverity.elevee, 1);
      assert.equal(hybrid.bySeverity.critique, 1);
      assert.equal(hybrid.semgrep?.available, true);

      const explicit = await runIndependentSastScan({ targetPath: file, preferSemgrep: true });
      assert.equal(explicit.engine, 'semgrep');
    });

    // PATH vide : Semgrep indisponible -> fallback regex explicite.
    const emptyDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-sast-empty-path-'));
    const oldPath = process.env.PATH;
    process.env.PATH = emptyDir;
    try {
      const fallback = await runHybridSastScan({ targetPath: file });
      assert.equal(fallback.engine, 'regex');
      assert.equal(fallback.semgrep?.available, false);
      assert.match(fallback.semgrep?.reason ?? '', /introuvable/i);
      assert.match(fallback.note, /repli sur le scanner regex/i);
      assert.ok(fallback.findings.some((f) => f.ruleId === 'js-eval'));
    } finally {
      process.env.PATH = oldPath;
      await fs.rm(emptyDir, { recursive: true, force: true });
    }
  } finally {
    await fs.rm(workDir, { recursive: true, force: true });
  }
});
