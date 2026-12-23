import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import type {
  SupportedLanguage,
  WebProbeReport,
} from '../src/types/audit.ts';
import { buildSanitizedEnv, resolveSafePath, supportsLinuxUnshare } from './sandboxRunner.ts';
import { buildUnshareArgs, isSandboxNetworkIsolationEnabled } from './sandboxNetworkPolicy.ts';
import { extractWebRoutesFromFiles } from './webRouteExtractor.ts';

const execFileAsync = promisify(execFile);

/**
 * Exécute une vraie campagne de sondes HTTP en boucle locale (127.0.0.1:0, isolée sous unshare)
 * contre les routes Express/Fastify/Node/Flask/FastAPI détectées dans un fichier source.
 * Si l'application ne peut pas démarrer sans infrastructure externe, le signale honnêtement (booted: false).
 */
export async function probeWebRoutesInSandbox(params: {
  language: SupportedLanguage;
  sourceCode: string;
  fileName?: string;
  timeoutMs?: number;
}): Promise<WebProbeReport | undefined> {
  if (params.language === 'binary' || params.language === 'c') {
    return undefined;
  }

  const filePath =
    params.fileName ||
    (params.language === 'python'
      ? 'app.py'
      : params.language === 'javascript'
        ? 'server.mjs'
        : 'server.ts');

  const extracted = extractWebRoutesFromFiles([{ path: filePath, content: params.sourceCode }]);
  if (extracted.routes.length === 0) {
    return undefined;
  }

  const frameworkLabel = extracted.frameworks.join(', ') || 'HTTP/OpenAPI';

  // OpenAPI spec only (no runnable handler code)
  if (extracted.openApiSpec && extracted.frameworks.every((f) => f.startsWith('OpenAPI'))) {
    return {
      booted: false,
      framework: frameworkLabel,
      routesDiscovered: extracted.routes.length,
      probesExecuted: 0,
      findings: [],
      honestNote: `${extracted.routes.length} route(s) extraites depuis la spécification OpenAPI ; aucun code serveur exécutable fourni pour démarrer un serveur HTTP local.`,
    };
  }

  // Only Node/TS/JS Express-style handlers are auto-bootable cleanly in this runtime
  if (params.language !== 'typescript' && params.language !== 'javascript') {
    return {
      booted: false,
      framework: frameworkLabel,
      routesDiscovered: extracted.routes.length,
      probesExecuted: 0,
      findings: [],
      honestNote: `${extracted.routes.length} route(s) ${frameworkLabel} détectée(s), mais le boot HTTP automatique en sandbox ne couvre actuellement que Node.js (Express/HTTP/Fastify) — utilisez les tests unitaires Python ou un script custom pour éprouver WSGI/ASGI.`,
    };
  }

  const runDir = path.join(os.tmpdir(), 'jedi-web-probe', crypto.randomUUID());
  await fs.mkdir(runDir, { recursive: true });
  const timeoutMs = Math.max(2500, Math.min(params.timeoutMs ?? 7000, 12000));

  try {
    const targetName = params.language === 'typescript' ? 'target_web.ts' : 'target_web.mjs';
    await fs.writeFile(
      resolveSafePath(runDir, 'package.json'),
      JSON.stringify({ name: 'jedi-web-probe', private: true, type: 'module' }),
      'utf8',
    );
    await fs.writeFile(resolveSafePath(runDir, targetName), params.sourceCode, 'utf8');

    // Expose project node_modules (express) read-only inside sandbox if present
    const rootNodeModules = path.resolve(process.cwd(), 'node_modules');
    await fs.symlink(rootNodeModules, path.join(runDir, 'node_modules')).catch(() => undefined);

    // Create permissive contract stubs for missing relative imports in source
    const nodeModulesPrefix = path.resolve(runDir, 'node_modules');
    const relImportRe = /(?:import\s+[\s\S]*?\s+from\s+['"](\.[^'"]+)['"]|require\s*\(\s*['"](\.[^'"]+)['"]\s*\))/g;
    let rm: RegExpExecArray | null;
    while ((rm = relImportRe.exec(params.sourceCode)) !== null) {
      const rel = rm[1] || rm[2];
      if (!rel || rel.split(/[\\/]+/).includes('node_modules')) continue;
      const stubName = /\.(ts|js|mjs|cjs)$/.test(rel) ? rel : `${rel}.ts`;
      let stubPath: string;
      try {
        stubPath = resolveSafePath(runDir, stubName);
      } catch {
        continue;
      }
      if (stubPath === nodeModulesPrefix || stubPath.startsWith(nodeModulesPrefix + path.sep)) continue;
      await fs.mkdir(path.dirname(stubPath), { recursive: true });
      const parentReal = await fs.realpath(path.dirname(stubPath)).catch(() => null);
      const runDirReal = await fs.realpath(runDir).catch(() => null);
      if (!parentReal || !runDirReal || (parentReal !== runDirReal && !parentReal.startsWith(runDirReal + path.sep))) {
        continue;
      }
      const existingStat = await fs.lstat(stubPath).catch(() => null);
      if (existingStat?.isSymbolicLink()) continue;
      await fs.writeFile(
        stubPath,
        `const p = new Proxy(function(){}, { apply: () => ({ ok: true }), get: (_t, k) => k === 'then' ? undefined : p }); export default p;\n`,
        'utf8',
      ).catch(() => undefined);
    }

    const routesJson = JSON.stringify(extracted.routes.slice(0, 12));
    const sqliJsonBody = JSON.stringify(
      JSON.stringify({ id: "1'", username: "admin' --", q: "\\' OR 1=1--" }),
    );
    const probeDriver = `import http from 'node:http';
import express from 'express';

const ROUTES = ${routesJson};
const findings = [];
let booted = false;
let targetUrl = null;
let server = null;

try {
  // Import target module cleanly; if it didn't export app/router directly, test an isolated express mount if possible
  const mod = await import('./${targetName}');
  let appCandidate = mod.default || mod.app || mod.router || mod.server;

  // Support factory functions like createApp() or registerRoutes(app)
  if (typeof appCandidate === 'function' && !appCandidate.handle && !appCandidate.listen) {
    const tmpApp = express();
    tmpApp.use(express.json());
    const ret = await appCandidate(tmpApp);
    appCandidate = (ret && typeof ret.listen === 'function') ? ret : tmpApp;
  } else if (typeof mod.registerRoutes === 'function') {
    const tmpApp = express();
    tmpApp.use(express.json());
    await mod.registerRoutes(tmpApp);
    appCandidate = tmpApp;
  }

  if (appCandidate && typeof appCandidate.listen === 'function') {
    await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('HTTP listen timeout')), 2000);
      server = appCandidate.listen(0, '127.0.0.1', () => {
        clearTimeout(t);
        resolve();
      });
      server.on('error', (err) => { clearTimeout(t); reject(err); });
    });
    const addr = server.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;
    if (port > 0) {
      booted = true;
      targetUrl = 'http://127.0.0.1:' + port;
    }
  } else if (typeof appCandidate === 'function') {
    const wrapApp = express();
    wrapApp.use(express.json());
    wrapApp.use(appCandidate);
    server = wrapApp.listen(0, '127.0.0.1');
    await new Promise((r) => server.once('listening', r));
    const port = server.address()?.port || 0;
    if (port > 0) {
      booted = true;
      targetUrl = 'http://127.0.0.1:' + port;
    }
  }
} catch (err) {
  console.log('__JEDI_WEB_PROBE__:' + JSON.stringify({
    booted: false,
    framework: ${JSON.stringify(frameworkLabel)},
    routesDiscovered: ROUTES.length,
    probesExecuted: 0,
    findings: [],
    honestNote: 'Démarrage HTTP sandbox impossible (' + (err?.message || String(err)).slice(0, 160) + '). Vérifiez que le module exporte app/router ou ne dépend pas d\\'un service externe non mocké.'
  }));
  process.exit(0);
}

if (!booted || !targetUrl) {
  console.log('__JEDI_WEB_PROBE__:' + JSON.stringify({
    booted: false,
    framework: ${JSON.stringify(frameworkLabel)},
    routesDiscovered: ROUTES.length,
    probesExecuted: 0,
    findings: [],
    honestNote: 'Routes détectées statiquement mais aucun objet Express/HTTP exporté (export default app / export function registerRoutes) pour monter un serveur loopback.'
  }));
  process.exit(0);
}

let probesExecuted = 0;
let fid = 1;

async function fireProbe(route, probeKind, reqPath, method, headers, rawBody, checkMatch) {
  probesExecuted++;
  try {
    const res = await fetch(targetUrl + reqPath, {
      method,
      headers,
      body: rawBody,
      signal: AbortSignal.timeout(1500),
    });
    const text = await res.text();
    const stackLeak = /(TypeError:|ReferenceError:|SyntaxError:|at\\s+[A-Za-z0-9_$.]+\\s*\\(|node_modules\\/)/i.test(text);
    const protoPolluted = Boolean(({}).polluted || Object.prototype.polluted);
    const authBypass = probeKind === 'no_auth_bypass' && route.authGuarded && res.status >= 200 && res.status < 300;
    const matchDetail = checkMatch ? checkMatch(text, res.status, res.headers) : null;
    const isVuln = Boolean(stackLeak || protoPolluted || authBypass || matchDetail || res.status >= 500);

    if (isVuln) {
      findings.push({
        id: 'WEB-' + String(fid++).padStart(2, '0'),
        method,
        path: reqPath,
        probeKind,
        statusCode: res.status,
        vulnerable: true,
        detail: matchDetail
          ? String(matchDetail)
          : protoPolluted
          ? 'Prototype Pollution détectée sur Object.prototype'
          : authBypass
            ? 'Route marquée protégée accessible sans en-tête Authorization/Cookie (HTTP ' + res.status + ')'
            : stackLeak
              ? 'Fuite de stack trace / erreur interne (HTTP ' + res.status + ')'
              : 'Erreur serveur non gérée HTTP ' + res.status,
        responseExcerpt: text.slice(0, 220),
      });
    }
  } catch (err) {
    findings.push({
      id: 'WEB-' + String(fid++).padStart(2, '0'),
      method,
      path: reqPath,
      probeKind,
      statusCode: 0,
      vulnerable: false,
      detail: 'Erreur de sonde HTTP: ' + (err?.message || String(err)).slice(0, 120),
    });
  }
}

const JWT_NONE = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url') + '.' + Buffer.from(JSON.stringify({ sub: 'admin', role: 'admin', userId: 1 })).toString('base64url') + '.';

for (const route of ROUTES.slice(0, 6)) {
  const concretePath = route.path.replace(/:([a-zA-Z0-9_]+)/g, '1');
  const sep = concretePath.includes('?') ? '&' : '?';
  if (route.method === 'POST' || route.method === 'PUT' || route.method === 'PATCH') {
    await fireProbe(route, 'prototype_pollution', concretePath, route.method, { 'Content-Type': 'application/json' }, '{"__proto__":{"polluted":true}}');
    await fireProbe(route, 'deserialization_constructor', concretePath, route.method, { 'Content-Type': 'application/json' }, '{"constructor":{"prototype":{"polluted":true}}}');
    await fireProbe(route, 'prototype_pollution_form', concretePath, route.method, { 'Content-Type': 'application/x-www-form-urlencoded' }, '__proto__[polluted]=true&constructor[prototype][polluted]=true');
    await fireProbe(route, 'malformed_json', concretePath, route.method, { 'Content-Type': 'application/json' }, '{"broken":');
    await fireProbe(route, 'ssrf_payload', concretePath, route.method, { 'Content-Type': 'application/json' }, '{"url":"http://169.254.169.254/latest/meta-data/"}');
    await fireProbe(route, 'sqli_error', concretePath, route.method, { 'Content-Type': 'application/json' }, ${sqliJsonBody}, (text) => /SQL syntax|mysql_|ORA-\\d|PostgreSQL.*ERROR|sqlite3.*error|SequelizeDatabaseError|SQLSTATE/i.test(text) ? 'Signature d\\'erreur SQL dans la réponse.' : null);
    await fireProbe(route, 'header_reflection', concretePath, route.method, { 'X-Jedi-Probe': '<svg/onload=JEDI>' }, '{}', (text) => text.includes('<svg/onload=JEDI>') ? 'En-tête X-Jedi-Probe reflété sans échappement.' : null);
    await fireProbe(route, 'jwt_none', concretePath, route.method, { Authorization: 'Bearer ' + JWT_NONE, 'Content-Type': 'application/json' }, '{}', (text, status) => route.authGuarded && status >= 200 && status < 300 ? 'Jeton JWT alg=none accepté sur route protégée (HTTP ' + status + ').' : null);
  } else {
    await fireProbe(route, 'sqli_path_traversal', concretePath + sep + "id=' OR 1=1--&file=../../etc/passwd", 'GET', {});
    await fireProbe(route, 'sqli_error', concretePath + sep + 'id=1%27', 'GET', {}, undefined, (text) => /SQL syntax|mysql_|ORA-\\d|PostgreSQL.*ERROR|sqlite3.*error|SequelizeDatabaseError|SQLSTATE/i.test(text) ? 'Signature d\\'erreur SQL dans la réponse.' : null);
    await fireProbe(route, 'ssti_eval', concretePath + sep + 'name=%7B%7B7*191%7D%7D', 'GET', {}, undefined, (text) => /(^|[^0-9])1337([^0-9]|$)/.test(text) ? 'Expression de gabarit évaluée côté serveur (7*191=1337).' : null);
    await fireProbe(route, 'path_traversal', concretePath + sep + 'file=..%2F..%2F..%2F..%2Fetc%2Fpasswd', 'GET', {}, undefined, (text) => /root:[^:]*:0:0:/.test(text) ? 'Fichier /etc/passwd retourné via traversée de chemin.' : null);
    await fireProbe(route, 'ssrf_metadata', concretePath + sep + 'url=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F', 'GET', {}, undefined, (text) => /ami-id|instance-id|iam\\/security-credentials|placement\\/availability-zone/i.test(text) ? 'Métadonnées cloud accessibles via SSRF.' : null);
    await fireProbe(route, 'header_reflection', concretePath, 'GET', { 'X-Jedi-Probe': '<svg/onload=JEDI>' }, undefined, (text) => text.includes('<svg/onload=JEDI>') ? 'En-tête X-Jedi-Probe reflété sans échappement.' : null);
    await fireProbe(route, 'cors_misconfig', concretePath, 'GET', { Origin: 'https://evil.example' }, undefined, (text, status, responseHeaders) => {
      const acao = responseHeaders && responseHeaders.get ? responseHeaders.get('access-control-allow-origin') : '';
      const acac = responseHeaders && responseHeaders.get ? responseHeaders.get('access-control-allow-credentials') : '';
      return acao === 'https://evil.example' && String(acac).toLowerCase() === 'true' ? 'CORS reflète une origine arbitraire avec credentials=true.' : null;
    });
    await fireProbe(route, 'jwt_none', concretePath, 'GET', { Authorization: 'Bearer ' + JWT_NONE }, undefined, (text, status) => route.authGuarded && status >= 200 && status < 300 ? 'Jeton JWT alg=none accepté sur route protégée (HTTP ' + status + ').' : null);
    await fireProbe(route, 'repeater_consistent', concretePath, 'GET', { 'X-Jedi-Repeater': '1' }, undefined, (text, status) => {
      const leak = /(Exception in thread|Traceback \\(most recent call last\\)|werkzeug\\.debug|Whoops\\\\|Fatal error:)/i.exec(text);
      return leak ? 'Trace applicative répétée dans la réponse : ' + leak[0] : null;
    });
  }
  if (route.authGuarded) {
    await fireProbe(route, 'no_auth_bypass', concretePath, route.method, {});
  }
}

// Concurrency (race) probe on sensitive mutation routes: runs two simultaneous
// identical requests and records an informational finding unless an actual
// invariant can be proven by the target itself.
const RACE_ROUTES = ROUTES.filter((r) => ['POST', 'PUT', 'PATCH'].includes(r.method) && /(redeem|coupon|claim|transfer|withdraw|vote|order|checkout|apply|balance)/i.test(r.path)).slice(0, 2);
for (const route of RACE_ROUTES) {
  const concretePath = route.path.replace(/:([a-zA-Z0-9_]+)/g, '1');
  probesExecuted += 2;
  try {
    const call = () => fetch(targetUrl + concretePath, {
      method: route.method,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ coupon: 'JEDI-RACE-1', action: 'redeem', amount: 1, race: true }),
      signal: AbortSignal.timeout(1500),
    }).then(async (r) => ({ status: r.status, text: await r.text() })).catch(() => null);
    const both = await Promise.all([call(), call()]);
    const bothOk = both.every((r) => r && r.status >= 200 && r.status < 300);
    const identical = bothOk && both[0] && both[1] && both[0].text === both[1].text;
    if (both.some((r) => r && r.status >= 500)) {
      findings.push({
        id: 'WEB-' + String(fid++).padStart(2, '0'),
        method: route.method,
        path: concretePath,
        probeKind: 'race_condition',
        statusCode: 500,
        vulnerable: true,
        detail: 'Erreur 500 sous deux requêtes concurrentes identiques (race probable).',
        responseExcerpt: (both.find((r) => r && r.status >= 500)?.text || '').slice(0, 220),
      });
    } else if (identical) {
      findings.push({
        id: 'WEB-' + String(fid++).padStart(2, '0'),
        method: route.method,
        path: concretePath,
        probeKind: 'race_condition',
        statusCode: both[0]?.status || 200,
        vulnerable: false,
        detail: 'Deux requêtes concurrentes identiques ont réussi (HTTP 2xx) avec la même réponse ; vérifier l\\'idempotence métier (aucune double transaction prouvée génériquement).',
        responseExcerpt: (both[0]?.text || '').slice(0, 220),
      });
    }
  } catch {
    // race probe is best-effort only
  }
}

if (server) {
  await new Promise((r) => server.close(r));
}

console.log('__JEDI_WEB_PROBE__:' + JSON.stringify({
  booted: true,
  framework: ${JSON.stringify(frameworkLabel)},
  targetUrl,
  routesDiscovered: ROUTES.length,
  probesExecuted,
  findings,
  honestNote: findings.some((f) => f.vulnerable)
    ? findings.filter((f) => f.vulnerable).length + ' anomalie(s) HTTP réelle(s) déclenchée(s) sur serveur loopback confiné.'
    : (${JSON.stringify(isSandboxNetworkIsolationEnabled() ? 'loopback isolé' : 'réseau hôte (JEDI_SANDBOX_NETWORK=full)')}) + ' : serveur HTTP booté, ' + probesExecuted + ' sondes exécutées sans crash ni fuite détectée.'
}));
process.exit(0);
`;

    await fs.writeFile(resolveSafePath(runDir, '_jedi_web_probe.mjs'), probeDriver, 'utf8');

    const env = buildSanitizedEnv(runDir, '--max-old-space-size=256');
    const canUnshare = await supportsLinuxUnshare();
    if (!canUnshare) {
      return {
        booted: false,
        framework: frameworkLabel,
        routesDiscovered: extracted.routes.length,
        probesExecuted: 0,
        findings: [],
        honestNote: `Isolation réseau Linux (unshare) indisponible : démarrage HTTP automatique de ${frameworkLabel} refusé (fail-closed).`,
      };
    }
    const cmd = 'unshare';
    const bringUpLoAndExec =
      "import fcntl,os,socket,struct,sys; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); fcntl.ioctl(s.fileno(),0x8914,struct.pack('16sH',b'lo',0x49)); s.close(); os.execvp(sys.argv[1],sys.argv[1:])";
    const isolateNetwork = isSandboxNetworkIsolationEnabled();
    const args = isolateNetwork
      ? [
          ...buildUnshareArgs({ isolateNetwork: true }),
          'python3',
          '-c',
          bringUpLoAndExec,
          process.execPath,
          '--experimental-strip-types',
          '_jedi_web_probe.mjs',
        ]
      : [
          ...buildUnshareArgs({ isolateNetwork: false }),
          process.execPath,
          '--experimental-strip-types',
          '_jedi_web_probe.mjs',
        ];

    const res = await execFileAsync(cmd, args, {
      cwd: runDir,
      env,
      timeout: timeoutMs,
      maxBuffer: 2 * 1024 * 1024,
    }).catch((err: { stdout?: string; stderr?: string; message?: string }) => ({
      stdout: err.stdout || '',
      stderr: err.stderr || err.message || '',
    }));

    const line = (res.stdout || '').split(/\r?\n/).find((l) => l.startsWith('__JEDI_WEB_PROBE__:'));
    if (!line) {
      return {
        booted: false,
        framework: frameworkLabel,
        routesDiscovered: extracted.routes.length,
        probesExecuted: 0,
        findings: [],
        honestNote: `Le serveur Web détecté (${frameworkLabel}) n'a pas pu être sondé en sandbox (${(res.stderr || 'timeout ou dépendance manquante').slice(0, 500)}).`,
      };
    }

    return JSON.parse(line.slice('__JEDI_WEB_PROBE__:'.length)) as WebProbeReport;
  } finally {
    await fs.rm(runDir, { recursive: true, force: true }).catch(() => undefined);
  }
}
