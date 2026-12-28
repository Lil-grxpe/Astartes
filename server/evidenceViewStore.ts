/**
 * Retained-evidence paging store (inspired by morluto/rea's inspect_analysis_view).
 *
 * Solves MCP 48 KiB truncation without losing data: large static/decompile results
 * (manifest XML, .NET types/methods/CIL, Android classes, PE imports, Ghidra output)
 * are stored under a stable `ev_<sha256>` ID and paged by offset/limit.
 */
import crypto from 'node:crypto';

export interface RetainedEvidenceRecord {
  evidenceId: string;
  tool: string;
  createdAt: string;
  byteLength: number;
  facets: Record<string, unknown>;
}

export interface EvidenceViewRequest {
  evidenceId: string;
  facet: string;
  offset?: number;
  limit?: number;
  filter?: string;
}

export interface EvidenceViewPage {
  evidenceId: string;
  tool: string;
  facet: string;
  kind: 'text' | 'rows' | 'json';
  offset: number;
  limit: number;
  total: number;
  nextOffset: number | null;
  availableFacets: string[];
  slice: unknown;
}

export class EvidenceViewStore {
  private readonly records = new Map<string, RetainedEvidenceRecord>();
  private totalBytes = 0;
  private readonly maxBytes: number;
  private readonly maxEntries: number;

  constructor(options?: { maxBytes?: number; maxEntries?: number }) {
    this.maxBytes = Math.max(64 * 1024, options?.maxBytes ?? Number(process.env.JEDI_RETAINED_EVIDENCE_BYTES || 64 * 1024 * 1024));
    this.maxEntries = Math.max(4, options?.maxEntries ?? Number(process.env.JEDI_RETAINED_EVIDENCE_ENTRIES || 64));
  }

  retain(tool: string, facets: Record<string, unknown>): RetainedEvidenceRecord {
    const serialized = JSON.stringify(facets);
    const byteLength = Buffer.byteLength(serialized, 'utf8');
    const digest = crypto.createHash('sha256').update(tool).update('\0').update(serialized).digest('hex').slice(0, 24);
    const evidenceId = `ev_${digest}`;

    const existing = this.records.get(evidenceId);
    if (existing) {
      // Touch for LRU ordering
      this.records.delete(evidenceId);
      this.records.set(evidenceId, existing);
      return existing;
    }

    while (
      this.records.size > 0 &&
      (this.records.size >= this.maxEntries || this.totalBytes + byteLength > this.maxBytes)
    ) {
      const oldestKey = this.records.keys().next().value;
      if (!oldestKey) break;
      const oldest = this.records.get(oldestKey);
      this.records.delete(oldestKey);
      if (oldest) this.totalBytes -= oldest.byteLength;
    }

    const record: RetainedEvidenceRecord = {
      evidenceId,
      tool,
      createdAt: new Date().toISOString(),
      byteLength,
      facets,
    };
    this.records.set(evidenceId, record);
    this.totalBytes += byteLength;
    return record;
  }

  has(evidenceId: string): boolean {
    return this.records.has(evidenceId);
  }

  list(limit = 50): Array<{ evidenceId: string; tool: string; createdAt: string; byteLength: number; facets: string[] }> {
    const items = [...this.records.values()].reverse().slice(0, Math.max(1, Math.min(200, limit)));
    return items.map((r) => ({
      evidenceId: r.evidenceId,
      tool: r.tool,
      createdAt: r.createdAt,
      byteLength: r.byteLength,
      facets: Object.keys(r.facets),
    }));
  }

  stats(): { count: number; totalBytes: number; maxBytes: number; maxEntries: number } {
    return {
      count: this.records.size,
      totalBytes: this.totalBytes,
      maxBytes: this.maxBytes,
      maxEntries: this.maxEntries,
    };
  }

  page(req: EvidenceViewRequest): EvidenceViewPage {
    const record = this.records.get(req.evidenceId);
    if (!record) {
      throw new Error(`Retained evidence not found: ${req.evidenceId}`);
    }
    const availableFacets = Object.keys(record.facets);
    if (!(req.facet in record.facets)) {
      throw new Error(`Unknown facet "${req.facet}" for ${req.evidenceId}. Available: ${availableFacets.join(', ')}`);
    }

    const raw = record.facets[req.facet];
    const offset = Math.max(0, Math.trunc(req.offset ?? 0));
    const filterLower = (req.filter ?? '').trim().toLowerCase();

    if (typeof raw === 'string') {
      const limit = Math.max(64, Math.min(32_768, Math.trunc(req.limit ?? 4_096)));
      const slice = raw.slice(offset, offset + limit);
      const nextOffset = offset + slice.length < raw.length ? offset + slice.length : null;
      return {
        evidenceId: record.evidenceId,
        tool: record.tool,
        facet: req.facet,
        kind: 'text',
        offset,
        limit,
        total: raw.length,
        nextOffset,
        availableFacets,
        slice,
      };
    }

    if (Array.isArray(raw)) {
      const limit = Math.max(1, Math.min(500, Math.trunc(req.limit ?? 50)));
      const filtered = filterLower
        ? raw.filter((item) => JSON.stringify(item).toLowerCase().includes(filterLower))
        : raw;
      const slice = filtered.slice(offset, offset + limit);
      const nextOffset = offset + slice.length < filtered.length ? offset + slice.length : null;
      return {
        evidenceId: record.evidenceId,
        tool: record.tool,
        facet: req.facet,
        kind: 'rows',
        offset,
        limit,
        total: filtered.length,
        nextOffset,
        availableFacets,
        slice,
      };
    }

    const jsonText = JSON.stringify(raw, null, 2);
    const limit = Math.max(64, Math.min(32_768, Math.trunc(req.limit ?? 4_096)));
    const slice = jsonText.slice(offset, offset + limit);
    const nextOffset = offset + slice.length < jsonText.length ? offset + slice.length : null;
    return {
      evidenceId: record.evidenceId,
      tool: record.tool,
      facet: req.facet,
      kind: 'json',
      offset,
      limit,
      total: jsonText.length,
      nextOffset,
      availableFacets,
      slice,
    };
  }
}

let singletonStore: EvidenceViewStore | null = null;

export function getEvidenceViewStore(): EvidenceViewStore {
  if (!singletonStore) singletonStore = new EvidenceViewStore();
  return singletonStore;
}
