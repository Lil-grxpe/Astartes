import dns from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';

function parseIpv4MappedToIpv4(host: string): string | null {
  const lower = host.toLowerCase().replace(/^\[|\]$/g, '');
  const dotted = lower.match(/^::(?:ffff:)?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (dotted) return dotted[1];

  const hex = lower.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (hex) {
    const hi = parseInt(hex[1], 16);
    const lo = parseInt(hex[2], 16);
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }
  return null;
}

function parseIpv4Octets(ip: string): [number, number, number, number] | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : NaN));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return [nums[0], nums[1], nums[2], nums[3]];
}

function parseEmbeddedNat64Or6to4Ipv4(host: string): string | null {
  const lower = host.toLowerCase().replace(/^\[|\]$/g, '');
  // NAT64 well-known prefix 64:ff9b::w.x.y.z or 64:ff9b::aabb:ccdd
  const nat64Dotted = lower.match(/^64:ff9b:(?:1:)?(?::|0:)*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (nat64Dotted) return nat64Dotted[1];
  const nat64Hex = lower.match(/^64:ff9b:(?:1:)?(?::|0:)*([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (nat64Hex) {
    const hi = parseInt(nat64Hex[1], 16);
    const lo = parseInt(nat64Hex[2], 16);
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }
  // 6to4 prefix 2002:AABB:CCDD::
  const s6to4 = lower.match(/^2002:([0-9a-f]{1,4}):([0-9a-f]{1,4})(?::|$)/);
  if (s6to4) {
    const hi = parseInt(s6to4[1], 16);
    const lo = parseInt(s6to4[2], 16);
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }
  return null;
}

function isIpv4MetadataOrLinkLocal(ip: string): boolean {
  const oct = parseIpv4Octets(ip);
  if (!oct) return false;
  const [a, b, c, d] = oct;
  if (a === 169 && b === 254) return true; // RFC 3927 / AWS/GCP/Azure IMDS
  if (a === 192 && b === 0 && c === 0 && d === 192) return true; // Oracle Cloud IMDS
  if (a === 100 && b === 100 && c === 100 && d === 200) return true; // Alibaba Cloud IMDS
  return false;
}

function isIpv4PrivateOrLoopback(ip: string): boolean {
  const oct = parseIpv4Octets(ip);
  if (!oct) return false;
  const [a, b, c] = oct;
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) || // CGNAT RFC 6598
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 0 && c === 0) || // IETF protocol assignments
    (a === 192 && b === 0 && c === 2) || // TEST-NET-1
    (a === 192 && b === 88 && c === 99) || // 6to4 relay anycast
    (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19)) || // Benchmarking RFC 2544
    (a === 198 && b === 51 && c === 100) || // TEST-NET-2
    (a === 203 && b === 0 && c === 113) || // TEST-NET-3
    a >= 224 // Multicast + Reserved + Broadcast
  );
}

export function normalizeHost(rawHost: string): string {
  return String(rawHost ?? '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
}

export function isLoopbackHost(rawHost: string): boolean {
  const host = normalizeHost(rawHost);
  if (!host) return false;
  if (host === 'localhost' || host === '::1' || host === '0:0:0:0:0:0:0:1') return true;
  if (/^127\./.test(host)) return true;
  const mapped = parseIpv4MappedToIpv4(host);
  if (mapped && /^127\./.test(mapped)) return true;
  return false;
}

export function isBlockedMetadataOrLinkLocalHost(rawHost: string): boolean {
  const host = normalizeHost(rawHost);
  if (!host) return true;
  if (
    host === 'metadata.google.internal' ||
    host === 'metadata.goog' ||
    host === 'instance-data' ||
    host === 'metadata.azure.com' ||
    host === 'fd00:ec2::254' || // AWS IPv6 IMDS
    host === 'fd00:0ec2:0000:0000:0000:0000:0000:0254'
  ) {
    return true;
  }
  if (isIpv4MetadataOrLinkLocal(host)) return true;
  if (/^fe[89ab][0-9a-f]?:/i.test(host)) return true;

  const mapped = parseIpv4MappedToIpv4(host);
  if (mapped && isIpv4MetadataOrLinkLocal(mapped)) return true;

  const embedded = parseEmbeddedNat64Or6to4Ipv4(host);
  if (embedded && isIpv4MetadataOrLinkLocal(embedded)) return true;

  return false;
}

export function isPrivateOrLoopbackHost(rawHost: string): boolean {
  const host = normalizeHost(rawHost);
  if (
    host === 'localhost' ||
    host === '0.0.0.0' ||
    host === '::' ||
    host === '::1' ||
    host === '0:0:0:0:0:0:0:0' ||
    host === '0:0:0:0:0:0:0:1' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.localhost')
  ) {
    return true;
  }
  if (isIpv4PrivateOrLoopback(host)) return true;
  if (/^fc[0-9a-f]{2}:/i.test(host) || /^fd[0-9a-f]{2}:/i.test(host)) return true;

  const mapped = parseIpv4MappedToIpv4(host);
  if (mapped && isIpv4PrivateOrLoopback(mapped)) return true;

  const embedded = parseEmbeddedNat64Or6to4Ipv4(host);
  if (embedded && isIpv4PrivateOrLoopback(embedded)) return true;

  return false;
}

export function validateSafeHttpUrl(
  rawUrl: string,
  options: { requireHttps?: boolean; allowLocal?: boolean; label?: string } = {},
): URL {
  const label = options.label || 'URL';
  const allowLocal = Boolean(options.allowLocal);
  const requireHttps = Boolean(options.requireHttps) && !allowLocal;

  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error(`${label} invalide.`);
  }

  if (parsed.username || parsed.password) {
    throw new Error(`Identifiants intégrés dans l’URL interdits pour ${label}.`);
  }

  if (requireHttps) {
    if (parsed.protocol !== 'https:') {
      throw new Error(`Seules les connexions sécurisées (https://) sont autorisées pour ${label}.`);
    }
  } else if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Protocole non autorisé pour ${label} (http:// ou https:// requis).`);
  }

  const host = normalizeHost(parsed.hostname);
  if (isBlockedMetadataOrLinkLocalHost(host)) {
    throw new Error('Adresse metadata/link-local bloquée pour des raisons de sécurité.');
  }
  if (!allowLocal && isPrivateOrLoopbackHost(host)) {
    throw new Error('Les adresses locales ou privées ne sont pas autorisées.');
  }

  return parsed;
}

export interface ResolvedHostEntry {
  address: string;
  family: 4 | 6;
}

export async function resolveSafeHostEntries(
  rawHost: string,
  options: { allowLocal?: boolean } = {},
): Promise<ResolvedHostEntry[]> {
  const host = normalizeHost(rawHost);
  if (isBlockedMetadataOrLinkLocalHost(host)) {
    throw new Error('Adresse metadata/link-local bloquée pour des raisons de sécurité.');
  }
  const ipVersion = net.isIP(host);
  if (ipVersion) {
    if (!options.allowLocal && isPrivateOrLoopbackHost(host)) {
      throw new Error('Les adresses IP locales ou privées ne sont pas autorisées.');
    }
    return [{ address: host, family: ipVersion === 6 ? 6 : 4 }];
  }

  const resolved = await dns.lookup(host, { all: true, verbatim: true });
  if (resolved.length === 0) {
    throw new Error(`Résolution DNS vide pour ${host}.`);
  }
  for (const entry of resolved) {
    if (isBlockedMetadataOrLinkLocalHost(entry.address)) {
      throw new Error('Résolution DNS vers une adresse metadata/link-local bloquée.');
    }
    if (!options.allowLocal && isPrivateOrLoopbackHost(entry.address)) {
      throw new Error('Résolution DNS vers une adresse locale ou privée bloquée.');
    }
  }
  return resolved.map((entry) => ({
    address: entry.address,
    family: entry.family === 6 ? 6 : 4,
  }));
}

export async function assertResolvedHostIsSafe(
  rawHost: string,
  options: { allowLocal?: boolean } = {},
): Promise<void> {
  await resolveSafeHostEntries(rawHost, options);
}

export interface SafeFetchTextOptions {
  allowLocal?: boolean;
  requireHttps?: boolean;
  maxBytes?: number;
  timeoutMs?: number;
  maxRedirects?: number;
  userAgent?: string;
  label?: string;
  allowedContentTypes?: string[];
}

export interface SafeFetchTextResult {
  url: string;
  finalUrl: string;
  status: number;
  contentType: string;
  text: string;
  bytes: number;
}

function isAbortError(err: unknown): boolean {
  return Boolean(err && typeof err === 'object' && (err as { name?: string }).name === 'AbortError');
}

async function discardResponseBody(resp: Response): Promise<void> {
  if (!resp.body) return;
  try {
    await resp.body.cancel();
  } catch {
    // ignore
  }
}

function requestPinnedText(
  url: URL,
  pinned: ResolvedHostEntry,
  options: { timeoutMs: number; maxBytes: number; userAgent: string; allowedContentTypes?: string[] },
): Promise<{ status: number; location: string | null; contentType: string; text: string }> {
  return new Promise((resolve, reject) => {
    const isHttps = url.protocol === 'https:';
    const transport = isHttps ? https : http;
    const port = url.port ? Number(url.port) : isHttps ? 443 : 80;
    const hostHeader = url.hostname.includes(':') ? `[${url.hostname}]` : url.hostname;
    const fullHostHeader = url.port ? `${hostHeader}:${url.port}` : hostHeader;

    let settled = false;
    const done = (fn: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn();
    };

    const req = transport.request(
      {
        hostname: pinned.address,
        port,
        path: `${url.pathname}${url.search}`,
        method: 'GET',
        family: pinned.family,
        servername: isHttps && !net.isIP(normalizeHost(url.hostname)) ? normalizeHost(url.hostname) : undefined,
        headers: {
          Host: fullHostHeader,
          'User-Agent': options.userAgent,
          Accept: 'text/markdown, text/plain, text/html, application/json;q=0.8, */*;q=0.5',
        },
        lookup: (_h, _opts, cb) => {
          cb(null, pinned.address, pinned.family);
        },
      },
      (res) => {
        const status = res.statusCode ?? 0;
        const locationHeader = res.headers.location;
        const location = typeof locationHeader === 'string' ? locationHeader : null;
        const contentType = String(res.headers['content-type'] || '').split(';')[0].trim().toLowerCase();

        if ([301, 302, 303, 307, 308].includes(status)) {
          res.resume();
          done(() => resolve({ status, location, contentType, text: '' }));
          return;
        }

        if (status >= 200 && status < 300 && options.allowedContentTypes && options.allowedContentTypes.length > 0 && contentType) {
          const allowed = options.allowedContentTypes.some(
            (ct) => contentType === ct.toLowerCase() || (ct.endsWith('/') && contentType.startsWith(ct.toLowerCase())),
          );
          if (!allowed) {
            res.destroy();
            done(() => reject(new Error(`Type MIME non autorisé (${contentType}) pour ${url.toString()}.`)));
            return;
          }
        }

        const contentLength = Number(res.headers['content-length'] || '0');
        if (Number.isFinite(contentLength) && contentLength > options.maxBytes) {
          res.destroy();
          done(() => reject(new Error(`Réponse HTTP trop volumineuse (${contentLength} octets > ${options.maxBytes}).`)));
          return;
        }

        const chunks: Buffer[] = [];
        let total = 0;
        res.on('data', (chunk: Buffer) => {
          total += chunk.length;
          if (total > options.maxBytes) {
            res.destroy();
            done(() => reject(new Error(`Réponse HTTP trop volumineuse (> ${options.maxBytes} octets).`)));
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          done(() => resolve({ status, location, contentType, text: Buffer.concat(chunks).toString('utf8') }));
        });
        res.on('error', (err) => {
          done(() => reject(err));
        });
      },
    );

    const timer = setTimeout(() => {
      req.destroy();
      const abortErr = new Error(`Délai dépassé (${options.timeoutMs} ms) pour ${url.toString()}.`);
      abortErr.name = 'AbortError';
      done(() => reject(abortErr));
    }, options.timeoutMs);

    req.on('error', (err) => {
      done(() => reject(err));
    });
    req.end();
  });
}

/**
 * Récupère un document texte/HTML/Markdown public avec validation SSRF :
 * - schéma http(s) uniquement (https par défaut hors allowLocal) ;
 * - rejet des identifiants dans l'URL et des adresses metadata/privées ;
 * - résolution DNS vérifiée et épinglée (protection anti DNS-rebinding) ;
 * - redirections suivies manuellement et revalidées à chaque saut ;
 * - taille et budget de durée globale bornés.
 */
export async function fetchSafeHttpText(
  rawUrl: string,
  options: SafeFetchTextOptions = {},
): Promise<SafeFetchTextResult> {
  const allowLocal = Boolean(options.allowLocal);
  const maxBytes = Math.max(1024, options.maxBytes ?? 2 * 1024 * 1024);
  const timeoutMs = Math.max(500, options.timeoutMs ?? 15000);
  const maxRedirects = Math.max(0, Math.min(options.maxRedirects ?? 5, 10));
  const requireHttps = options.requireHttps ?? true;
  const label = options.label || 'URL';
  const deadlineMs = Date.now() + timeoutMs;
  let current = validateSafeHttpUrl(rawUrl, { allowLocal, requireHttps, label });
  const requestedUrl = current.toString();

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const remainingMs = deadlineMs - Date.now();
    if (remainingMs <= 0) {
      throw new Error(`Délai dépassé (${timeoutMs} ms) pour ${current.toString()}.`);
    }
    const entries = await resolveSafeHostEntries(current.hostname, { allowLocal });
    const pinned = entries[0];
    try {
      const resp = await requestPinnedText(current, pinned, {
        timeoutMs: Math.max(200, remainingMs),
        maxBytes,
        userAgent: options.userAgent || 'Jedi-ReCorpus/1.0',
        allowedContentTypes: options.allowedContentTypes,
      });

      if ([301, 302, 303, 307, 308].includes(resp.status)) {
        if (!resp.location) {
          throw new Error(`Redirection HTTP ${resp.status} sans en-tête Location pour ${current.toString()}.`);
        }
        if (hop === maxRedirects) {
          throw new Error(`Trop de redirections HTTP pour ${requestedUrl}.`);
        }
        const nextUrl = new URL(resp.location, current).toString();
        current = validateSafeHttpUrl(nextUrl, { allowLocal, requireHttps, label });
        continue;
      }

      if (resp.status < 200 || resp.status >= 300) {
        throw new Error(`HTTP ${resp.status} pour ${current.toString()}.`);
      }

      return {
        url: requestedUrl,
        finalUrl: current.toString(),
        status: resp.status,
        contentType: resp.contentType,
        text: resp.text,
        bytes: Buffer.byteLength(resp.text, 'utf8'),
      };
    } catch (err) {
      if (isAbortError(err)) {
        throw new Error(`Délai dépassé (${timeoutMs} ms) pour ${current.toString()}.`);
      }
      throw err;
    }
  }

  throw new Error(`Trop de redirections HTTP pour ${requestedUrl}.`);
}

export async function readResponseTextCapped(resp: Response, maxBytes = 2 * 1024 * 1024): Promise<string> {
  const contentLength = Number(resp.headers.get('content-length') || '0');
  if (Number.isFinite(contentLength) && contentLength > maxBytes) {
    await discardResponseBody(resp);
    throw new Error(`Réponse HTTP trop volumineuse (${contentLength} octets > ${maxBytes}).`);
  }
  if (!resp.body) {
    const text = await resp.text();
    if (Buffer.byteLength(text, 'utf8') > maxBytes) {
      throw new Error(`Réponse HTTP trop volumineuse (> ${maxBytes} octets).`);
    }
    return text;
  }
  const reader = resp.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw new Error(`Réponse HTTP trop volumineuse (> ${maxBytes} octets).`);
      }
      chunks.push(value);
    }
  }
  return Buffer.concat(chunks.map((c) => Buffer.from(c))).toString('utf8');
}
