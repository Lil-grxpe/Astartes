import { spawn } from 'node:child_process';
import net from 'node:net';
import { assertRemoteTargetAllowedAsync } from './securityPolicy.ts';
import { isBlockedMetadataOrLinkLocalHost } from './urlSafety.ts';

export interface RemoteTarget {
  transport: 'tcp' | 'ssh';
  host: string;
  port: number;
  user?: string;
  keyPath?: string;
  command?: string;
}

export interface RemoteSessionResult {
  target: string;
  transport: 'tcp' | 'ssh';
  connected: boolean;
  sentBytes: number;
  receivedBytes: number;
  output: string;
  outputBase64: string;
  matchedExpect?: boolean;
  closedByRemote: boolean;
  timedOut: boolean;
  durationMs: number;
  error?: string;
}

const HOST_RE = /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?|\[[0-9a-fA-F:]+\])$/;

/**
 * Parses CTF/lab remote endpoints:
 *   host:port, tcp://host:port, ssh://user@host:port[/command], nc host port (passed as host:port)
 * Defaults: tcp transport, port 22 for ssh://.
 */
export function parseRemoteTarget(raw: string): RemoteTarget {
  const trimmed = String(raw || '').trim();
  if (!trimmed) throw new Error('Cible distante vide (format attendu host:port ou ssh://user@host:port).');

  if (trimmed.startsWith('ssh://')) {
    const rest = trimmed.slice(6);
    const slash = rest.indexOf('/');
    const authority = slash >= 0 ? rest.slice(0, slash) : rest;
    const command = slash >= 0 ? rest.slice(slash + 1) : undefined;
    const at = authority.lastIndexOf('@');
    const user = at >= 0 ? authority.slice(0, at) : undefined;
    const hostPort = at >= 0 ? authority.slice(at + 1) : authority;
    const colon = hostPort.lastIndexOf(':');
    const host = colon >= 0 ? hostPort.slice(0, colon) : hostPort;
    const port = colon >= 0 ? Number(hostPort.slice(colon + 1)) : 22;
    if (!host || !HOST_RE.test(host) || !Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`Cible SSH invalide : ${raw}`);
    }
    if (isBlockedMetadataOrLinkLocalHost(host)) {
      throw new Error(`Adresse metadata/link-local bloquée : ${host}`);
    }
    return { transport: 'ssh', host, port, user, command: command || undefined };
  }

  let body = trimmed;
  if (/^tcp:\/\//i.test(body)) body = body.slice(6);
  const colon = body.lastIndexOf(':');
  if (colon <= 0) throw new Error(`Cible distante invalide (attendu host:port) : ${raw}`);
  let host = body.slice(0, colon);
  if (host === 'nc' || host.endsWith(' nc')) {
    const parts = body.trim().split(/\s+/);
    if (parts.length === 3 && parts[0] === 'nc') {
      host = parts[1];
      const p = Number(parts[2]);
      if (!HOST_RE.test(host) || !Number.isInteger(p) || p < 1 || p > 65535) {
        throw new Error(`Cible nc invalide : ${raw}`);
      }
      if (isBlockedMetadataOrLinkLocalHost(host)) {
        throw new Error(`Adresse metadata/link-local bloquée : ${host}`);
      }
      return { transport: 'tcp', host, port: p };
    }
  }
  const port = Number(body.slice(colon + 1));
  if (!HOST_RE.test(host) || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Cible distante invalide (attendu host:port) : ${raw}`);
  }
  if (isBlockedMetadataOrLinkLocalHost(host)) {
    throw new Error(`Adresse metadata/link-local bloquée : ${host}`);
  }
  return { transport: 'tcp', host, port };
}

function formatTarget(t: RemoteTarget): string {
  const auth = t.user ? `${t.user}@` : '';
  return `${t.transport}://${auth}${t.host}:${t.port}`;
}

export function buildExpectMatcher(expect?: string): ((data: string) => boolean) | null {
  if (!expect) return null;
  // Support /regex/flags or plain substring
  const reMatch = expect.match(/^\/(.+)\/([a-z]*)$/);
  if (reMatch) {
    try {
      const re = new RegExp(reMatch[1], reMatch[2] || '');
      return (data: string) => re.test(data);
    } catch {
      // fallthrough to literal
    }
  }
  return (data: string) => data.includes(expect);
}

/**
 * Runs one TCP or SSH session against a remote CTF/lab target, optionally
 * sending a binary payload and stopping early when `expect` matches (e.g. a flag
 * or shell prompt). Never executes shell locally; SSH uses BatchMode.
 */
export async function runRemoteSession(params: {
  target: RemoteTarget;
  payload?: Buffer | string;
  payloadHex?: string;
  payloadBase64?: string;
  expect?: string;
  timeoutMs?: number;
  idleMs?: number;
  maxBytes?: number;
}): Promise<RemoteSessionResult> {
  await assertRemoteTargetAllowedAsync(params.target.host);
  const timeoutMs = Math.max(200, Math.min(params.timeoutMs ?? 10_000, 120_000));
  const idleMs = Math.max(50, Math.min(params.idleMs ?? 500, timeoutMs));
  const maxBytes = Math.max(1024, Math.min(params.maxBytes ?? 512 * 1024, 4 * 1024 * 1024));
  const matcher = buildExpectMatcher(params.expect);

  let payload: Buffer;
  if (Buffer.isBuffer(params.payload)) payload = params.payload;
  else if (typeof params.payload === 'string') payload = Buffer.from(params.payload, 'utf8');
  else if (params.payloadHex) payload = Buffer.from(params.payloadHex.replace(/^0x|\\x|\s/g, ''), 'hex');
  else if (params.payloadBase64) payload = Buffer.from(params.payloadBase64, 'base64');
  else payload = Buffer.alloc(0);

  const start = Date.now();
  const targetLabel = formatTarget(params.target);
  let output = '';
  let matchedExpect: boolean | undefined;
  let closedByRemote = false;
  let timedOut = false;
  let connected = false;
  let error: string | undefined;

  within: {
    if (params.target.transport === 'ssh') {
      const t = params.target;
      if (t.keyPath && (t.keyPath.startsWith('-') || /[\0\r\n]/.test(t.keyPath))) {
        throw new Error('Chemin de clé SSH invalide.');
      }
      if (t.user && (t.user.startsWith('-') || /[\0\r\n\s]/.test(t.user))) {
        throw new Error('Utilisateur SSH invalide.');
      }
      const sshArgs = [
        '-o',
        'BatchMode=yes',
        '-o',
        'StrictHostKeyChecking=accept-new',
        '-o',
        `ConnectTimeout=${Math.max(1, Math.min(10, Math.ceil(timeoutMs / 1000)))}`,
        '-p',
        String(t.port),
        ...(t.keyPath ? ['-i', t.keyPath] : []),
        `${t.user ? `${t.user}@` : ''}${t.host}`,
        ...(t.command ? [t.command] : []),
      ];
      const res = await new Promise<{ output: string; closed: boolean; timedOut: boolean; error?: string }>((resolve) => {
        const child = spawn('ssh', sshArgs, { stdio: ['pipe', 'pipe', 'pipe'] });
        let buf = '';
        let settled = false;
        let idleTimer: NodeJS.Timeout | undefined;
        const finish = (closed: boolean, to: boolean, err?: string) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          if (idleTimer) clearTimeout(idleTimer);
          try {
            child.kill('SIGKILL');
          } catch {
            // exited
          }
          resolve({ output: buf, closed, timedOut: to, error: err });
        };
        const checkExpect = () => {
          if (matcher && matcher(buf)) finish(false, false);
        };
        const timer = setTimeout(() => finish(false, true), timeoutMs);
        const bumpIdle = () => {
          if (idleTimer) clearTimeout(idleTimer);
          idleTimer = setTimeout(() => finish(false, false), idleMs);
          idleTimer.unref();
        };
        child.stdout.on('data', (c: Buffer) => {
          if (Buffer.byteLength(buf) < maxBytes) buf += c.toString('utf8');
          bumpIdle();
          checkExpect();
        });
        child.stderr.on('data', (c: Buffer) => {
          if (Buffer.byteLength(buf) < maxBytes) buf += c.toString('utf8');
        });
        child.on('error', (e) => finish(false, false, e.message));
        child.on('close', () => finish(true, false));
        child.stdin.on('error', () => undefined);
        if (payload.length > 0) child.stdin.write(payload);
        child.stdin.end();
      });
      connected = !res.error;
      output = res.output;
      closedByRemote = res.closed;
      timedOut = res.timedOut;
      error = res.error;
      matchedExpect = matcher ? matcher(output) : undefined;
      break within;
    }

    // TCP transport
    const t = params.target;
    const res = await new Promise<{
      connected: boolean;
      output: string;
      closed: boolean;
      timedOut: boolean;
      error?: string;
    }>((resolve) => {
      const socket = net.createConnection({ host: t.host, port: t.port });
      let buf = '';
      let settled = false;
      let idleTimer: NodeJS.Timeout | undefined;
      const finish = (conn: boolean, closed: boolean, to: boolean, err?: string) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (idleTimer) clearTimeout(idleTimer);
        socket.destroy();
        resolve({ connected: conn, output: buf, closed, timedOut: to, error: err });
      };
      const timer = setTimeout(() => finish(true, false, true), timeoutMs);
      const bumpIdle = () => {
        if (idleTimer) clearTimeout(idleTimer);
        idleTimer = setTimeout(() => finish(true, false, false, undefined), Math.max(idleMs, 250));
        idleTimer.unref();
      };
      const checkExpect = () => {
        if (matcher && matcher(buf)) finish(true, false, false);
      };
      socket.on('connect', () => {
        // Don't start idle timer until we either get data or finish sending
        if (payload.length === 0) bumpIdle();
        socket.write(payload, () => {
          if (payload.length > 0) bumpIdle();
        });
      });
      socket.on('data', (chunk: Buffer) => {
        if (Buffer.byteLength(buf) < maxBytes) buf += chunk.toString('utf8');
        bumpIdle();
        checkExpect();
      });
      socket.on('error', (err) => finish(false, false, false, err.message));
      socket.on('close', () => finish(true, true, false));
    });
    connected = res.connected;
    output = res.output;
    closedByRemote = res.closed;
    timedOut = res.timedOut;
    error = res.error;
    matchedExpect = matcher ? matcher(output) : undefined;
  }

  return {
    target: targetLabel,
    transport: params.target.transport,
    connected,
    sentBytes: payload.length,
    receivedBytes: Buffer.byteLength(output),
    output: output.slice(0, maxBytes),
    outputBase64: Buffer.from(output.slice(0, maxBytes), 'utf8').toString('base64'),
    matchedExpect,
    closedByRemote,
    timedOut,
    durationMs: Date.now() - start,
    error,
  };
}

/**
 * Convenience helper to replay a local exploit payload (bytes or string) against
 * a remote host:port over TCP (or an SSH session), capturing the server response.
 */
export async function replayExploitRemote(params: {
  remote: string;
  payload?: Buffer | string;
  payloadHex?: string;
  payloadBase64?: string;
  expect?: string;
  timeoutMs?: number;
  sshUser?: string;
  sshKeyPath?: string;
  sshCommand?: string;
}): Promise<RemoteSessionResult> {
  let target = parseRemoteTarget(params.remote);
  if (target.transport === 'ssh') {
    target = {
      ...target,
      user: params.sshUser ?? target.user,
      keyPath: params.sshKeyPath ?? target.keyPath,
      command: params.sshCommand ?? target.command,
    };
  }
  return runRemoteSession({
    target,
    payload: params.payload,
    payloadHex: params.payloadHex,
    payloadBase64: params.payloadBase64,
    expect: params.expect,
    timeoutMs: params.timeoutMs,
  });
}
