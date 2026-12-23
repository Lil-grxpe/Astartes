import type { ArchEdge, ArchNode, SoftwareProject } from '../types/architecture';
import { normalizeHexAddress } from './carteAdapter';

export type DynamicTraceFormat = 'auto' | 'frida' | 'x64dbg' | 'procmon' | 'etw';

export interface ParsedDynamicTraceEvent {
  callerVa?: string;
  callerName?: string;
  targetVa?: string;
  targetApi?: string;
  dllName?: string;
  moduleBase?: string;
  count: number;
}

export interface DynamicTraceCorrelationReport {
  format: Exclude<DynamicTraceFormat, 'auto'>;
  totalEvents: number;
  confirmedStaticEdges: number;
  dynamicOnlyEdges: number;
  unreachedStaticEdges: number;
  indirectSitesResolved: number;
  observedApis: string[];
  aslrRebased: boolean;
  rebasedDeltaHex?: string;
  updatedProject: SoftwareProject;
}

interface RawRecord {
  [key: string]: unknown;
}

function splitCsvLine(line: string): string[] {
  const out: string[] = [];
  let curr = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        curr += '"';
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      out.push(curr.trim());
      curr = '';
    } else {
      curr += ch;
    }
  }
  out.push(curr.trim());
  return out;
}

function maybeHexAddress(raw: unknown): string | undefined {
  if (typeof raw !== 'string' && typeof raw !== 'number') return undefined;
  const s = String(raw).trim();
  if (!s) return undefined;
  if (/^0x[0-9a-f]+$/i.test(s) || /^[0-9a-f]{6,16}$/i.test(s)) {
    return normalizeHexAddress(s.startsWith('0x') ? s : `0x${s}`);
  }
  return undefined;
}

function extractApiName(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const s = raw.trim();
  if (!s || /^0x[0-9a-f]+$/i.test(s)) return undefined;
  if (s.includes('!')) return s.split('!').pop()?.trim() || undefined;
  return s;
}

export function parseDynamicTrace(
  rawText: string,
  requestedFormat: DynamicTraceFormat = 'auto'
): { format: Exclude<DynamicTraceFormat, 'auto'>; events: ParsedDynamicTraceEvent[] } {
  const trimmed = rawText.trim();
  if (!trimmed) {
    throw new Error('La trace dynamique fournie est vide.');
  }

  let detectedFormat: Exclude<DynamicTraceFormat, 'auto'> =
    requestedFormat === 'auto' ? 'frida' : requestedFormat;
  const events: ParsedDynamicTraceEvent[] = [];

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    let records: RawRecord[] = [];
    if (trimmed.startsWith('[')) {
      const parsed = JSON.parse(trimmed) as unknown;
      if (Array.isArray(parsed)) records = parsed.filter((x): x is RawRecord => Boolean(x && typeof x === 'object'));
    } else {
      try {
        const parsed = JSON.parse(trimmed) as RawRecord;
        if (Array.isArray(parsed.events)) records = parsed.events as RawRecord[];
        else if (Array.isArray(parsed.calls)) records = parsed.calls as RawRecord[];
        else if (Array.isArray(parsed.Events)) records = parsed.Events as RawRecord[];
        else records = [parsed];
      } catch {
        // JSONL (up to 250,000 events)
        const lines = trimmed.split(/\r?\n/).slice(0, 250_000);
        for (const line of lines) {
          const l = line.trim();
          if (!l) continue;
          try {
            const obj = JSON.parse(l) as RawRecord;
            records.push(obj);
          } catch {
            // skip malformed JSONL line
          }
        }
      }
    }

    if (requestedFormat === 'auto' && records.length > 0) {
      const sample = JSON.stringify(records[0]).toLowerCase();
      if (sample.includes('provider') || sample.includes('eventname') || sample.includes('taskname')) {
        detectedFormat = 'etw';
      } else if (sample.includes('from') || sample.includes('cip') || sample.includes('x64dbg')) {
        detectedFormat = 'x64dbg';
      } else {
        detectedFormat = 'frida';
      }
    }

    for (const r of records.slice(0, 250_000)) {
      const callerVa = maybeHexAddress(r.callerVa ?? r.from ?? r.fromVa ?? r.src ?? r.cip ?? r.caller_addr);
      const targetVa = maybeHexAddress(r.targetVa ?? r.to ?? r.toVa ?? r.dst ?? r.target ?? r.target_addr);
      const targetApi =
        extractApiName(r.api ?? r.symbol ?? r.targetName ?? r.function ?? r.EventName ?? r.apiName) ??
        extractApiName(r.to);
      const callerName = extractApiName(r.callerName ?? r.caller ?? r.module);
      const dllName = typeof r.dll === 'string' ? r.dll : typeof r.module === 'string' ? r.module : undefined;
      const moduleBase = maybeHexAddress(r.moduleBase ?? r.baseAddress ?? r.runtimeBase ?? r.imageBase);
      const count = Math.max(1, Number(r.count ?? 1) || 1);
      if (callerVa || targetVa || targetApi || callerName) {
        events.push({ callerVa, callerName, targetVa, targetApi, dllName, moduleBase, count });
      }
    }
  } else {
    // CSV (ProcMon / x64dbg trace CSV, up to 250,000 lines)
    const lines = trimmed.split(/\r?\n/).filter((l) => l.trim().length > 0).slice(0, 250_000);
    if (lines.length < 2) {
      throw new Error('Trace CSV invalide : en-tête et lignes de trace attendus.');
    }
    const headers = splitCsvLine(lines[0]).map((h) => h.toLowerCase().replace(/[^a-z0-9_]/g, ''));
    if (requestedFormat === 'auto') {
      detectedFormat = headers.includes('operation') || headers.includes('processname') ? 'procmon' : 'x64dbg';
    }

    const idxCaller = headers.findIndex((h) => ['caller', 'callerva', 'from', 'fromva', 'address', 'cip'].includes(h));
    const idxTarget = headers.findIndex((h) => ['target', 'targetva', 'to', 'tova', 'destination', 'dst'].includes(h));
    const idxApi = headers.findIndex((h) => ['api', 'operation', 'symbol', 'function', 'apiname', 'detail'].includes(h));
    const idxDll = headers.findIndex((h) => ['dll', 'module', 'path'].includes(h));
    const idxBase = headers.findIndex((h) => ['modulebase', 'baseaddress', 'runtimebase', 'imagebase'].includes(h));

    for (let i = 1; i < lines.length; i++) {
      const cols = splitCsvLine(lines[i]);
      const rawCaller = idxCaller >= 0 ? cols[idxCaller] : cols[0];
      const rawTarget = idxTarget >= 0 ? cols[idxTarget] : cols[1];
      const rawApi = idxApi >= 0 ? cols[idxApi] : cols[2];
      const callerVa = maybeHexAddress(rawCaller);
      const targetVa = maybeHexAddress(rawTarget);
      const targetApi = extractApiName(rawApi) ?? extractApiName(rawTarget);
      const dllName = idxDll >= 0 ? cols[idxDll] : undefined;
      const moduleBase = idxBase >= 0 ? maybeHexAddress(cols[idxBase]) : undefined;
      if (callerVa || targetVa || targetApi) {
        events.push({
          callerVa,
          callerName: !callerVa ? extractApiName(rawCaller) : undefined,
          targetVa,
          targetApi,
          dllName,
          moduleBase,
          count: 1,
        });
      }
    }
  }

  if (events.length === 0) {
    throw new Error('Aucun événement exploitable détecté dans la trace dynamique.');
  }

  return { format: detectedFormat, events };
}

function findContainingNodeByVa(nodes: ArchNode[], hexVa: string): ArchNode | undefined {
  let targetBig: bigint;
  try {
    targetBig = BigInt(hexVa);
  } catch {
    return undefined;
  }
  for (const n of nodes) {
    if (!n.carteMeta) continue;
    try {
      const start = BigInt(n.carteMeta.debut);
      const end = BigInt(n.carteMeta.fin);
      if (targetBig === start || (targetBig >= start && targetBig < end)) {
        return n;
      }
    } catch {
      continue;
    }
  }
  return undefined;
}

function normalizeSymbolKey(raw: string): string {
  return raw
    .toLowerCase()
    .replace(/^__imp_/, '')
    .replace(/^thunk_/, '')
    .replace(/^plt_?/, '')
    .replace(/@[0-9]+$/, '')
    .trim();
}

function parseHexBigIntSafe(raw?: string): bigint | null {
  if (!raw) return null;
  const clean = raw.trim();
  if (!clean) return null;
  try {
    return BigInt(clean.startsWith('0x') || clean.startsWith('0X') ? clean : `0x${clean}`);
  } catch {
    return null;
  }
}

interface StaticVaRange {
  node: ArchNode;
  start: bigint;
  end: bigint;
}

function buildStaticInternalRanges(nodes: ArchNode[]): StaticVaRange[] {
  const ranges: StaticVaRange[] = [];
  for (const n of nodes) {
    if (!n.carteMeta || n.carteMeta.fnType === 'externe') continue;
    try {
      const start = BigInt(n.carteMeta.debut);
      const end = BigInt(n.carteMeta.fin);
      if (end >= start) {
        ranges.push({ node: n, start, end });
      }
    } catch {
      continue;
    }
  }
  return ranges;
}

function countHitsForDelta(addrs: bigint[], ranges: StaticVaRange[], delta: bigint): number {
  let hits = 0;
  for (const addr of addrs) {
    const staticCand = addr - delta;
    for (const r of ranges) {
      if (staticCand === r.start || (staticCand >= r.start && staticCand < r.end)) {
        hits++;
        break;
      }
    }
  }
  return hits;
}

/**
 * Infers an ASLR/PIE page-aligned rebase delta (`runtimeVa - staticVa`) using:
 * 1) explicit runtimeBaseVa (UI option or trace moduleBase),
 * 2) symbol anchors where trace supplies both symbol name + runtime VA, or
 * 3) stripped page-aligned trace-to-static-range fitting.
 */
function inferAslrRebaseDelta(
  project: SoftwareProject,
  events: ParsedDynamicTraceEvent[],
  ranges: StaticVaRange[],
  nodeByNameKey: Map<string, ArchNode>,
  explicitRuntimeBaseVa?: string
): { delta: bigint; rebased: boolean } {
  if (ranges.length === 0) return { delta: 0n, rebased: false };

  const staticImageBase = parseHexBigIntSafe(project.carteMeta?.binaire.imageBase) ?? 0n;
  const traceModuleBase =
    parseHexBigIntSafe(explicitRuntimeBaseVa) ??
    events.map((e) => parseHexBigIntSafe(e.moduleBase)).find((b): b is bigint => b !== null) ??
    null;

  if (traceModuleBase !== null && traceModuleBase !== staticImageBase) {
    return { delta: traceModuleBase - staticImageBase, rebased: true };
  }

  const traceAddrs: bigint[] = [];
  for (const ev of events) {
    const c = parseHexBigIntSafe(ev.callerVa);
    if (c !== null) traceAddrs.push(c);
    const t = parseHexBigIntSafe(ev.targetVa);
    if (t !== null) traceAddrs.push(t);
    if (traceAddrs.length >= 256) break;
  }
  if (traceAddrs.length === 0) return { delta: 0n, rebased: false };

  // Already aligned with static image base
  const directHits = countHitsForDelta(traceAddrs, ranges, 0n);
  if (directHits > 0) return { delta: 0n, rebased: false };

  const minStatic = ranges.reduce((m, r) => (r.start < m ? r.start : m), ranges[0].start);
  const maxStatic = ranges.reduce((m, r) => (r.end > m ? r.end : m), ranges[0].end);
  const candidateDeltas = new Set<bigint>();

  // Symbol-anchored deltas (when trace supplies name + runtime VA)
  for (const ev of events) {
    if (ev.callerVa && ev.callerName) {
      const va = parseHexBigIntSafe(ev.callerVa);
      const node = nodeByNameKey.get(normalizeSymbolKey(ev.callerName));
      const fnStart = parseHexBigIntSafe(node?.carteMeta?.debut);
      if (va !== null && fnStart !== null) {
        candidateDeltas.add((va - fnStart) & ~0xfffn);
      }
    }
    if (ev.targetVa && ev.targetApi) {
      const va = parseHexBigIntSafe(ev.targetVa);
      const node = nodeByNameKey.get(normalizeSymbolKey(ev.targetApi));
      const fnStart = parseHexBigIntSafe(node?.carteMeta?.debut);
      if (va !== null && fnStart !== null) {
        candidateDeltas.add((va - fnStart) & ~0xfffn);
      }
    }
  }

  // Stripped ASLR/PIE alignment:
  // A) align lowest pages in trace against static code anchors
  const sortedUniqueAddrs = [...new Set(traceAddrs)].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const lowestAddrs = sortedUniqueAddrs.slice(0, 8);
  const anchorStaticVAs = ranges.slice(0, 10).map((r) => r.start);
  for (const ra of lowestAddrs) {
    for (const sa of anchorStaticVAs) {
      const d = (ra - sa) & ~0xfffn;
      if (d !== 0n) candidateDeltas.add(d);
    }
  }

  // B) Structural inter-call delta alignment: match trace (caller -> target) spacing against static edges
  const rangeByNodeId = new Map<string, StaticVaRange>(ranges.map((r) => [r.node.id, r]));
  const staticEdgeDiffs = new Map<bigint, bigint[]>();
  for (const e of project.edges) {
    const srcR = rangeByNodeId.get(e.source);
    const tgtR = rangeByNodeId.get(e.target);
    if (!srcR || !tgtR) continue;
    const diff = tgtR.start - srcR.start;
    const arr = staticEdgeDiffs.get(diff) ?? [];
    if (arr.length < 4) arr.push(srcR.start);
    staticEdgeDiffs.set(diff, arr);
  }
  for (const ev of events.slice(0, 400)) {
    const c = parseHexBigIntSafe(ev.callerVa);
    const t = parseHexBigIntSafe(ev.targetVa);
    if (c === null || t === null) continue;
    const approxStaticSrcStarts = staticEdgeDiffs.get(t - c);
    if (approxStaticSrcStarts) {
      for (const sStart of approxStaticSrcStarts) {
        const d = (c - sStart) & ~0xfffn;
        if (d !== 0n) candidateDeltas.add(d);
      }
    }
  }

  let bestDelta = 0n;
  let bestHits = 0;
  for (const delta of candidateDeltas) {
    if (delta === 0n) continue;
    // Reject absurd negative rebasing outside binary space
    if (minStatic + delta < 0n) continue;
    const hits = countHitsForDelta(traceAddrs, ranges, delta);
    if (hits > bestHits) {
      bestHits = hits;
      bestDelta = delta;
    }
  }

  // Require at least 1 strong symbol anchor or >= 2 stripped trace hits (or 100% single-event hit when exact range matches)
  const minRequired = sortedUniqueAddrs.length === 1 ? 1 : 2;
  if (bestDelta !== 0n && bestHits >= minRequired && maxStatic >= minStatic) {
    return { delta: bestDelta, rebased: true };
  }

  return { delta: 0n, rebased: false };
}

/**
 * Correlates a parsed dynamic trace (ETW/Frida/ProcMon/x64dbg) against Jedi's static call graph,
 * automatically rebasing ASLR/PIE runtime addresses when needed, computes static vs dynamic diff,
 * creates runtime-only edges, and upgrades resolved indirect sites to `confirme_dynamique`.
 */
export function correlateDynamicTraceWithProject(
  project: SoftwareProject,
  rawTraceText: string,
  traceName = 'trace-dynamique',
  requestedFormat: DynamicTraceFormat = 'auto',
  options?: { runtimeBaseVa?: string }
): DynamicTraceCorrelationReport {
  const { format, events } = parseDynamicTrace(rawTraceText, requestedFormat);

  // Clone project structures immutably
  const nodes: ArchNode[] = project.nodes.map((n) => ({
    ...n,
    exports: [...n.exports],
    carteMeta: n.carteMeta
      ? {
          ...n.carteMeta,
          indirectSites: n.carteMeta.indirectSites
            ? n.carteMeta.indirectSites.map((s) => ({ ...s, cibles: [...s.cibles] }))
            : undefined,
        }
      : undefined,
  }));

  const edges: ArchEdge[] = project.edges.map((e) => ({
    ...e,
    carteMeta: e.carteMeta ? { ...e.carteMeta } : undefined,
  }));

  const nodeByNameKey = new Map<string, ArchNode>();
  for (const n of nodes) {
    nodeByNameKey.set(normalizeSymbolKey(n.name), n);
  }

  const staticRanges = buildStaticInternalRanges(nodes);
  const { delta: aslrDelta, rebased: aslrRebased } = inferAslrRebaseDelta(
    project,
    events,
    staticRanges,
    nodeByNameKey,
    options?.runtimeBaseVa
  );
  const minStaticVa =
    staticRanges.length > 0
      ? staticRanges.reduce((m, r) => (r.start < m ? r.start : m), staticRanges[0].start)
      : 0n;
  const maxStaticVa =
    staticRanges.length > 0
      ? staticRanges.reduce((m, r) => (r.end > m ? r.end : m), staticRanges[0].end)
      : 0n;

  const rebaseHexIfInModule = (hexVa?: string): string | undefined => {
    if (!hexVa || !aslrRebased || aslrDelta === 0n) return hexVa;
    const raw = parseHexBigIntSafe(hexVa);
    if (raw === null) return hexVa;
    const candidate = raw - aslrDelta;
    if (candidate >= minStaticVa - 0x4000n && candidate <= maxStaticVa + 0x40000n) {
      return `0x${candidate.toString(16)}`;
    }
    return hexVa;
  };

  const edgeByPair = new Map<string, ArchEdge>();
  for (const e of edges) {
    edgeByPair.set(`${e.source}->${e.target}`, e);
  }

  const observedEdgeIds = new Set<string>();
  const observedApisSet = new Set<string>();
  let dynamicOnlyEdges = 0;
  let indirectSitesResolved = 0;

  // Ensure an external stratum exists if runtime discovers new API nodes
  const externalStratumId =
    project.strata.find((s) => s.id === 'carte-externes')?.id ??
    project.strata[project.strata.length - 1]?.id ??
    'carte-internal';

  let syntheticDynAddr = 0x7ff00000n;

  for (const ev of events) {
    const effCallerVa = rebaseHexIfInModule(ev.callerVa);
    const effTargetVa = rebaseHexIfInModule(ev.targetVa);

    let callerNode = effCallerVa ? findContainingNodeByVa(nodes, effCallerVa) : undefined;
    if (!callerNode && ev.callerName) {
      callerNode = nodeByNameKey.get(normalizeSymbolKey(ev.callerName));
    }

    let targetNode = effTargetVa ? findContainingNodeByVa(nodes, effTargetVa) : undefined;
    if (!targetNode && ev.targetApi) {
      observedApisSet.add(ev.targetApi);
      targetNode = nodeByNameKey.get(normalizeSymbolKey(ev.targetApi));
      if (!targetNode && callerNode) {
        // Synthesize external API node discovered dynamically
        const addrHex = `0x${syntheticDynAddr.toString(16)}`;
        syntheticDynAddr += 0x10n;
        const newNode: ArchNode = {
          id: `fn-dyn-${addrHex}`,
          name: ev.targetApi,
          path: `${addrHex} (trace dynamique)`,
          stratumId: externalStratumId,
          kind: 'storage',
          loc: 8,
          exports: [ev.targetApi],
          summary: `Symbole observé dynamiquement (${format.toUpperCase()})${ev.dllName ? ` depuis ${ev.dllName}` : ''}.`,
          carteMeta: {
            debut: addrHex,
            fin: `0x${(syntheticDynAddr - 8n).toString(16)}`,
            taille: 8,
            fnType: 'externe',
            confiance: 'confirme_dynamique',
            fragmentePossible: false,
            moteurs: [`trace-${format}`],
          },
        };
        nodes.push(newNode);
        nodeByNameKey.set(normalizeSymbolKey(ev.targetApi), newNode);
        targetNode = newNode;
      }
    }

    if (!callerNode || !targetNode || callerNode.id === targetNode.id) continue;

    // Upgrade indirect call sites on caller node if caller address matches or node has unresolved indirectSites
    if (callerNode.carteMeta?.indirectSites && callerNode.carteMeta.indirectSites.length > 0) {
      const targetHex = targetNode.carteMeta?.debut ?? effTargetVa ?? targetNode.name;
      for (const site of callerNode.carteMeta.indirectSites) {
        const matchesExactSite = effCallerVa && normalizeHexAddress(site.depuis) === normalizeHexAddress(effCallerVa);
        const canUpgradeGeneral = !effCallerVa && site.confiance !== 'confirme' && site.confiance !== 'confirme_dynamique';
        if (matchesExactSite || canUpgradeGeneral) {
          if (!site.cibles.includes(targetHex)) {
            site.cibles.push(targetHex);
          }
          if (site.confiance !== 'confirme_dynamique') {
            indirectSitesResolved++;
          }
          site.resolution = 'trace_dynamique';
          site.confiance = 'confirme_dynamique';
          break;
        }
      }
    }

    const pairKey = `${callerNode.id}->${targetNode.id}`;
    const existingEdge = edgeByPair.get(pairKey);
    if (existingEdge) {
      observedEdgeIds.add(existingEdge.id);
      if (existingEdge.carteMeta) {
        existingEdge.carteMeta.dynamicObserved = true;
        existingEdge.carteMeta.observedCount = (existingEdge.carteMeta.observedCount ?? 0) + ev.count;
        if (existingEdge.carteMeta.confiance !== 'confirme') {
          existingEdge.carteMeta.confiance = 'confirme_dynamique';
          existingEdge.carteMeta.resolution = 'trace_dynamique';
        }
      }
    } else {
      dynamicOnlyEdges++;
      const newEdge: ArchEdge = {
        id: `dyn-edge-${edges.length + 1}`,
        source: callerNode.id,
        target: targetNode.id,
        kind: 'event',
        weight: Math.max(1, ev.count),
        carteMeta: {
          callType: 'indirect',
          confiance: 'confirme_dynamique',
          depuis: effCallerVa ?? callerNode.carteMeta?.debut,
          resolution: 'trace_dynamique',
          genre: 'appel',
          dynamicObserved: true,
          observedCount: ev.count,
        },
      };
      edges.push(newEdge);
      edgeByPair.set(pairKey, newEdge);
      observedEdgeIds.add(newEdge.id);
    }
  }

  const confirmedStaticEdges = [...observedEdgeIds].filter((id) => !id.startsWith('dyn-edge-')).length;
  const unreachedStaticEdges = Math.max(0, project.edges.length - confirmedStaticEdges);
  const rebasedDeltaHex =
    aslrRebased && aslrDelta !== 0n
      ? `${aslrDelta < 0n ? '-' : ''}0x${(aslrDelta < 0n ? -aslrDelta : aslrDelta).toString(16)}`
      : undefined;

  const updatedProject: SoftwareProject = {
    ...project,
    nodes,
    edges,
    carteMeta: project.carteMeta
      ? {
          ...project.carteMeta,
          traceCorrelation: {
            traceName,
            format,
            importedAt: new Date().toISOString(),
            totalEvents: events.length,
            confirmedStaticEdges,
            dynamicOnlyEdges,
            indirectSitesResolved,
            observedApis: [...observedApisSet].slice(0, 100),
            ...(aslrRebased ? { aslrRebased: true, rebasedDeltaHex } : {}),
          },
        }
      : undefined,
  };

  return {
    format,
    totalEvents: events.length,
    confirmedStaticEdges,
    dynamicOnlyEdges,
    unreachedStaticEdges,
    indirectSitesResolved,
    observedApis: [...observedApisSet],
    aslrRebased,
    rebasedDeltaHex,
    updatedProject,
  };
}
