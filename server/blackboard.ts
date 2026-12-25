import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

export const NODE_KINDS = [
  'Binary',
  'Section',
  'Function',
  'EntryPoint',
  'TrustBoundary',
  'Hypothesis',
  'Experiment',
  'Evidence',
  'Finding',
  'FalsePositive',
] as const;
export type NodeKind = (typeof NODE_KINDS)[number];

export const EDGE_KINDS = [
  'EXPOSES',
  'CALLS',
  'TAINT_FLOWS_TO',
  'SUPPORTS',
  'REFUTES',
  'MITIGATED_BY',
  'DUPLICATE_OF',
] as const;
export type EdgeKind = (typeof EDGE_KINDS)[number];

export const EVIDENCE_LEVELS = ['E0', 'E1', 'E2', 'E3', 'E4'] as const;
export type EvidenceLevel = (typeof EVIDENCE_LEVELS)[number];

const NODE_KIND_SET = new Set<string>(NODE_KINDS);
const EDGE_KIND_SET = new Set<string>(EDGE_KINDS);
const EVIDENCE_LEVEL_SET = new Set<string>(EVIDENCE_LEVELS);

const MAX_ID_LENGTH = 128;
const MAX_PROJECT_ID_LENGTH = 200;
const MAX_NAME_LENGTH = 200;
const MAX_ADDRESS_LENGTH = 256;
const MAX_ATTRIBUTE_KEYS = 64;
const MAX_ATTRIBUTE_KEY_LENGTH = 128;
const MAX_ATTRIBUTE_STRING_LENGTH = 1000;
const MAX_PROVENANCE_FIELD_LENGTH = 200;
const MAX_PROVENANCE_HASH_LENGTH = 128;
const MAX_QUERY_LENGTH = 200;
const DEFAULT_LIST_LIMIT = 200;
const MAX_LIST_LIMIT = 1000;
const MAX_NEIGHBOR_DEPTH = 3;
const MAX_NEIGHBOR_NODES = 2000;
const MAX_IMPORT_NODES = 10_000;
const MAX_IMPORT_EDGES = 20_000;
const SQL_CHUNK_SIZE = 200;

const NODE_COLUMNS =
  'id, project_id, kind, name, address, attributes_json, evidence_level, provenance_json';
const EDGE_COLUMNS = 'id, project_id, from_id, to_id, kind, provenance_json';

export interface Provenance {
  agent: string;
  model?: string;
  tool?: string;
  timestamp: string;
  hash?: string;
}

export interface ProvenanceInput {
  agent: string;
  model?: string;
  tool?: string;
  timestamp?: string;
  hash?: string;
}

export type NodeAttributes = Record<string, string | number | boolean>;

export interface BlackboardNode {
  id: string;
  projectId: string;
  kind: NodeKind;
  name: string;
  address?: string;
  attributes?: NodeAttributes;
  evidenceLevel?: EvidenceLevel;
  provenance: Provenance;
}

export interface BlackboardNodeInput {
  id?: string;
  projectId: string;
  kind: NodeKind;
  name: string;
  address?: string;
  attributes?: NodeAttributes;
  evidenceLevel?: EvidenceLevel;
  provenance: ProvenanceInput;
}

export interface BlackboardEdge {
  id: string;
  projectId: string;
  from: string;
  to: string;
  kind: EdgeKind;
  provenance: Provenance;
}

export interface BlackboardEdgeInput {
  id?: string;
  projectId: string;
  from: string;
  to: string;
  kind: EdgeKind;
  provenance: ProvenanceInput;
}

export interface ListNodesOptions {
  projectId: string;
  kind?: NodeKind;
  query?: string;
  limit?: number;
}

export type NeighborDirection = 'both' | 'in' | 'out';

export interface NeighborOptions {
  depth?: number;
  edgeKinds?: EdgeKind[];
  direction?: NeighborDirection;
}

export interface BlackboardNeighborhood {
  rootId: string;
  depth: number;
  nodes: Array<BlackboardNode & { distance: number }>;
  edges: BlackboardEdge[];
}

export interface BlackboardExport {
  nodes: BlackboardNode[];
  edges: BlackboardEdge[];
}

export interface ImportProjectOptions {
  projectId?: string;
  replace?: boolean;
}

export interface ImportProjectResult {
  projectId: string;
  nodes: number;
  edges: number;
}

export interface BlackboardSummary {
  projectId: string;
  nodes: { total: number; byKind: Record<NodeKind, number> };
  edges: { total: number; byKind: Record<EdgeKind, number> };
}

export interface RemoveProjectResult {
  projectId: string;
  removedNodes: number;
  removedEdges: number;
}

interface NormalizedNode {
  id: string | undefined;
  projectId: string;
  kind: NodeKind;
  name: string;
  address: string | null;
  attributes: NodeAttributes;
  attributesJson: string;
  evidenceLevel: EvidenceLevel | null;
  provenance: Provenance;
  provenanceJson: string;
}

interface NormalizedEdge {
  id: string | undefined;
  projectId: string;
  from: string;
  to: string;
  kind: EdgeKind;
  provenance: Provenance;
  provenanceJson: string;
}

interface NodeRow {
  id: string;
  project_id: string;
  kind: string;
  name: string;
  address: string | null;
  attributes_json: string;
  evidence_level: string | null;
  provenance_json: string;
}

interface EdgeRow {
  id: string;
  project_id: string;
  from_id: string;
  to_id: string;
  kind: string;
  provenance_json: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function normalizeProjectId(value: unknown): string {
  if (typeof value !== 'string') throw new Error('projectId doit être une chaîne non vide');
  const v = value.trim();
  if (!v) throw new Error('projectId ne peut pas être vide');
  if (v.length > MAX_PROJECT_ID_LENGTH) {
    throw new Error(`projectId dépasse ${MAX_PROJECT_ID_LENGTH} caractères`);
  }
  if (/[\u0000-\u001f\u007f]/.test(v)) throw new Error('projectId contient des caractères de contrôle');
  return v;
}

function normalizeId(value: unknown, field: string): string {
  if (typeof value !== 'string') throw new Error(`${field} doit être une chaîne non vide`);
  const v = value.trim();
  if (!v) throw new Error(`${field} ne peut pas être vide`);
  if (v.length > MAX_ID_LENGTH) throw new Error(`${field} dépasse ${MAX_ID_LENGTH} caractères`);
  if (/[\u0000-\u001f\u007f]/.test(v)) throw new Error(`${field} contient des caractères de contrôle`);
  return v;
}

function normalizeOptionalId(value: unknown, field: string): string | undefined {
  if (value === undefined || value === null) return undefined;
  return normalizeId(value, field);
}

function normalizeNodeKind(value: unknown): NodeKind {
  if (typeof value !== 'string' || !NODE_KIND_SET.has(value)) {
    throw new Error(`kind de nœud inconnu : ${String(value)}`);
  }
  return value as NodeKind;
}

function normalizeEdgeKind(value: unknown): EdgeKind {
  if (typeof value !== 'string' || !EDGE_KIND_SET.has(value)) {
    throw new Error(`kind d'arête inconnu : ${String(value)}`);
  }
  return value as EdgeKind;
}

function normalizeNodeName(value: unknown): string {
  if (typeof value !== 'string') throw new Error('name doit être une chaîne');
  const v = value.trim();
  if (!v) throw new Error('name ne peut pas être vide');
  if (v.length > MAX_NAME_LENGTH) throw new Error(`name dépasse ${MAX_NAME_LENGTH} caractères`);
  return v;
}

function normalizeAddress(value: unknown): string {
  if (typeof value !== 'string') throw new Error('address doit être une chaîne');
  const v = value.trim();
  if (!v) throw new Error('address ne peut pas être vide');
  if (v.length > MAX_ADDRESS_LENGTH) throw new Error(`address dépasse ${MAX_ADDRESS_LENGTH} caractères`);
  return v;
}

function normalizeEvidenceLevel(value: unknown): EvidenceLevel {
  if (typeof value !== 'string' || !EVIDENCE_LEVEL_SET.has(value)) {
    throw new Error(`evidenceLevel inconnu : ${String(value)} (attendu E0..E4)`);
  }
  return value as EvidenceLevel;
}

function normalizeAttributes(value: unknown): NodeAttributes {
  if (value === undefined || value === null) return {};
  if (!isRecord(value)) throw new Error('attributes doit être un objet');
  const entries = Object.entries(value);
  if (entries.length > MAX_ATTRIBUTE_KEYS) {
    throw new Error(`attributes dépasse ${MAX_ATTRIBUTE_KEYS} clés`);
  }
  const out: NodeAttributes = {};
  for (const [key, raw] of entries) {
    if (!key) throw new Error('clé d\'attribut vide interdite');
    if (key.length > MAX_ATTRIBUTE_KEY_LENGTH) {
      throw new Error(`clé d'attribut trop longue (> ${MAX_ATTRIBUTE_KEY_LENGTH})`);
    }
    if (/[\u0000-\u001f\u007f]/.test(key)) throw new Error('clé d\'attribut invalide');
    let normalized: string | number | boolean;
    if (typeof raw === 'string') {
      if (raw.length > MAX_ATTRIBUTE_STRING_LENGTH) {
        throw new Error(`attributes.${key} dépasse ${MAX_ATTRIBUTE_STRING_LENGTH} caractères`);
      }
      normalized = raw;
    } else if (typeof raw === 'number') {
      if (!Number.isFinite(raw)) throw new Error(`attributes.${key} doit être un nombre fini`);
      normalized = raw;
    } else if (typeof raw === 'boolean') {
      normalized = raw;
    } else {
      throw new Error(`attributes.${key} doit être string|number|boolean`);
    }
    Object.defineProperty(out, key, {
      value: normalized,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return out;
}

function normalizeProvenanceString(value: unknown, field: string, maxLength: number): string {
  if (typeof value !== 'string') throw new Error(`${field} doit être une chaîne`);
  const v = value.trim();
  if (!v) throw new Error(`${field} ne peut pas être vide`);
  if (v.length > maxLength) throw new Error(`${field} dépasse ${maxLength} caractères`);
  return v;
}

function normalizeProvenance(value: unknown): Provenance {
  if (!isRecord(value)) throw new Error('provenance obligatoire (objet avec agent)');
  if (value.agent === undefined || value.agent === null) {
    throw new Error('provenance.agent obligatoire');
  }
  const agent = normalizeProvenanceString(
    value.agent,
    'provenance.agent',
    MAX_PROVENANCE_FIELD_LENGTH,
  );
  const prov: Provenance = { agent, timestamp: '' };
  if (value.model !== undefined && value.model !== null) {
    prov.model = normalizeProvenanceString(
      value.model,
      'provenance.model',
      MAX_PROVENANCE_FIELD_LENGTH,
    );
  }
  if (value.tool !== undefined && value.tool !== null) {
    prov.tool = normalizeProvenanceString(
      value.tool,
      'provenance.tool',
      MAX_PROVENANCE_FIELD_LENGTH,
    );
  }
  if (value.hash !== undefined && value.hash !== null) {
    prov.hash = normalizeProvenanceString(
      value.hash,
      'provenance.hash',
      MAX_PROVENANCE_HASH_LENGTH,
    );
  }
  if (value.timestamp === undefined || value.timestamp === null) {
    prov.timestamp = new Date().toISOString();
  } else {
    const ts = normalizeProvenanceString(value.timestamp, 'provenance.timestamp', 64);
    if (Number.isNaN(Date.parse(ts))) throw new Error('provenance.timestamp invalide');
    prov.timestamp = ts;
  }
  return prov;
}

function normalizeNodeInput(value: unknown): NormalizedNode {
  if (!isRecord(value)) throw new Error('Nœud invalide : objet attendu');
  const projectId = normalizeProjectId(value.projectId);
  const kind = normalizeNodeKind(value.kind);
  const name = normalizeNodeName(value.name);
  const id = normalizeOptionalId(value.id, 'id de nœud');
  const address =
    value.address === undefined || value.address === null ? null : normalizeAddress(value.address);
  const attributes = normalizeAttributes(value.attributes);
  const evidenceLevel =
    value.evidenceLevel === undefined || value.evidenceLevel === null
      ? null
      : normalizeEvidenceLevel(value.evidenceLevel);
  const provenance = normalizeProvenance(value.provenance);
  return {
    id,
    projectId,
    kind,
    name,
    address,
    attributes,
    attributesJson: JSON.stringify(attributes),
    evidenceLevel,
    provenance,
    provenanceJson: JSON.stringify(provenance),
  };
}

function normalizeEdgeInput(value: unknown): NormalizedEdge {
  if (!isRecord(value)) throw new Error('Arête invalide : objet attendu');
  const projectId = normalizeProjectId(value.projectId);
  const from = normalizeId(value.from, 'from');
  const to = normalizeId(value.to, 'to');
  const kind = normalizeEdgeKind(value.kind);
  const id = normalizeOptionalId(value.id, 'id d\'arête');
  const provenance = normalizeProvenance(value.provenance);
  return {
    id,
    projectId,
    from,
    to,
    kind,
    provenance,
    provenanceJson: JSON.stringify(provenance),
  };
}

function sha16(input: string): string {
  return crypto.createHash('sha256').update(input).digest('hex').slice(0, 16);
}

function generateNodeId(projectId: string, kind: NodeKind, name: string): string {
  return `node-${sha16(`${projectId}\u0000${kind}\u0000${name}`)}`;
}

function generateEdgeId(projectId: string, from: string, to: string, kind: EdgeKind): string {
  return `edge-${sha16(`${projectId}\u0000${from}\u0000${to}\u0000${kind}`)}`;
}

function nodeFromNormalized(id: string, n: NormalizedNode): BlackboardNode {
  const node: BlackboardNode = {
    id,
    projectId: n.projectId,
    kind: n.kind,
    name: n.name,
    provenance: n.provenance,
  };
  if (n.address !== null) node.address = n.address;
  if (Object.keys(n.attributes).length > 0) node.attributes = n.attributes;
  if (n.evidenceLevel !== null) node.evidenceLevel = n.evidenceLevel;
  return node;
}

function edgeFromNormalized(id: string, e: NormalizedEdge): BlackboardEdge {
  return {
    id,
    projectId: e.projectId,
    from: e.from,
    to: e.to,
    kind: e.kind,
    provenance: e.provenance,
  };
}

function rowToNode(row: NodeRow): BlackboardNode {
  const node: BlackboardNode = {
    id: row.id,
    projectId: row.project_id,
    kind: row.kind as NodeKind,
    name: row.name,
    provenance: JSON.parse(row.provenance_json) as Provenance,
  };
  if (row.address !== null) node.address = row.address;
  const attrs = JSON.parse(row.attributes_json) as NodeAttributes;
  if (Object.keys(attrs).length > 0) node.attributes = attrs;
  if (row.evidence_level !== null) node.evidenceLevel = row.evidence_level as EvidenceLevel;
  return node;
}

function rowToEdge(row: EdgeRow): BlackboardEdge {
  return {
    id: row.id,
    projectId: row.project_id,
    from: row.from_id,
    to: row.to_id,
    kind: row.kind as EdgeKind,
    provenance: JSON.parse(row.provenance_json) as Provenance,
  };
}

function escapeLike(value: string): string {
  return value.replace(/[\\%_]/g, '\\$&');
}

function emptyNodeCounts(): Record<NodeKind, number> {
  const counts = {} as Record<NodeKind, number>;
  for (const kind of NODE_KINDS) counts[kind] = 0;
  return counts;
}

function emptyEdgeCounts(): Record<EdgeKind, number> {
  const counts = {} as Record<EdgeKind, number>;
  for (const kind of EDGE_KINDS) counts[kind] = 0;
  return counts;
}

export class Blackboard {
  readonly dbPath: string;
  private db: DatabaseSync;

  constructor(dbPath?: string) {
    const defaultDir = process.env.JEDI_STORE_DIR || path.join(process.cwd(), '.jedi-store');
    fs.mkdirSync(defaultDir, { recursive: true });
    this.dbPath = dbPath ? path.resolve(dbPath) : path.join(defaultDir, 'jedi.sqlite');
    fs.mkdirSync(path.dirname(this.dbPath), { recursive: true });
    this.db = new DatabaseSync(this.dbPath);
    this.db.exec(`
      PRAGMA busy_timeout = 5000;
      PRAGMA journal_mode = WAL;
      PRAGMA foreign_keys = ON;
      CREATE TABLE IF NOT EXISTS blackboard_nodes (
        id TEXT PRIMARY KEY,
        project_id TEXT NOT NULL,
        kind TEXT NOT NULL,
        name TEXT NOT NULL,
        address TEXT,
        attributes_json TEXT NOT NULL DEFAULT '{}',
        evidence_level TEXT,
        provenance_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE(project_id, kind, name)
      );
      CREATE INDEX IF NOT EXISTS idx_blackboard_nodes_project_kind
        ON blackboard_nodes(project_id, kind);
      CREATE TABLE IF NOT EXISTS blackboard_edges (
        id TEXT PRIMARY KEY,
        project_id TEXT NOT NULL,
        from_id TEXT NOT NULL,
        to_id TEXT NOT NULL,
        kind TEXT NOT NULL,
        provenance_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        UNIQUE(from_id, to_id, kind),
        FOREIGN KEY(from_id) REFERENCES blackboard_nodes(id) ON DELETE CASCADE,
        FOREIGN KEY(to_id) REFERENCES blackboard_nodes(id) ON DELETE CASCADE
      );
      CREATE INDEX IF NOT EXISTS idx_blackboard_edges_project_kind
        ON blackboard_edges(project_id, kind);
      CREATE INDEX IF NOT EXISTS idx_blackboard_edges_from ON blackboard_edges(from_id);
      CREATE INDEX IF NOT EXISTS idx_blackboard_edges_to ON blackboard_edges(to_id);
    `);
  }

  private getNodeRow(id: string): NodeRow | undefined {
    return this.db
      .prepare(`SELECT ${NODE_COLUMNS} FROM blackboard_nodes WHERE id = ?`)
      .get(id) as unknown as NodeRow | undefined;
  }

  private getEdgeRow(id: string): EdgeRow | undefined {
    return this.db
      .prepare(`SELECT ${EDGE_COLUMNS} FROM blackboard_edges WHERE id = ?`)
      .get(id) as unknown as EdgeRow | undefined;
  }

  private upsertNodeNormalized(node: NormalizedNode): BlackboardNode {
    const existingByKey = this.db
      .prepare(
        `SELECT ${NODE_COLUMNS} FROM blackboard_nodes WHERE project_id = ? AND kind = ? AND name = ?`,
      )
      .get(node.projectId, node.kind, node.name) as unknown as NodeRow | undefined;
    const now = new Date().toISOString();
    if (existingByKey) {
      if (node.id !== undefined && node.id !== existingByKey.id) {
        throw new Error(
          `id de nœud ${node.id} incompatible avec le nœud existant ${existingByKey.id} pour (${node.projectId}, ${node.kind}, ${node.name})`,
        );
      }
      this.db
        .prepare(
          `UPDATE blackboard_nodes
           SET address = ?, attributes_json = ?, evidence_level = ?, provenance_json = ?, updated_at = ?
           WHERE id = ?`,
        )
        .run(
          node.address,
          node.attributesJson,
          node.evidenceLevel,
          node.provenanceJson,
          now,
          existingByKey.id,
        );
      return nodeFromNormalized(existingByKey.id, node);
    }

    let id = node.id;
    if (id !== undefined) {
      const existingById = this.getNodeRow(id);
      if (existingById) throw new Error(`id de nœud déjà utilisé : ${id}`);
    } else {
      id = generateNodeId(node.projectId, node.kind, node.name);
      if (this.getNodeRow(id)) throw new Error(`collision d'identifiant généré : ${id}`);
    }
    this.db
      .prepare(
        `INSERT INTO blackboard_nodes
         (id, project_id, kind, name, address, attributes_json, evidence_level, provenance_json, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        node.projectId,
        node.kind,
        node.name,
        node.address,
        node.attributesJson,
        node.evidenceLevel,
        node.provenanceJson,
        now,
        now,
      );
    return nodeFromNormalized(id, node);
  }

  upsertNode(input: BlackboardNodeInput): BlackboardNode {
    return this.upsertNodeNormalized(normalizeNodeInput(input));
  }

  private addEdgeNormalized(edge: NormalizedEdge): BlackboardEdge {
    const fromRow = this.getNodeRow(edge.from);
    if (!fromRow) throw new Error(`extrémité from introuvable : ${edge.from}`);
    if (fromRow.project_id !== edge.projectId) {
      throw new Error(
        `extrémité from ${edge.from} hors du projet ${edge.projectId} (projet ${fromRow.project_id})`,
      );
    }
    const toRow = this.getNodeRow(edge.to);
    if (!toRow) throw new Error(`extrémité to introuvable : ${edge.to}`);
    if (toRow.project_id !== edge.projectId) {
      throw new Error(
        `extrémité to ${edge.to} hors du projet ${edge.projectId} (projet ${toRow.project_id})`,
      );
    }
    const existing = this.db
      .prepare(
        `SELECT ${EDGE_COLUMNS} FROM blackboard_edges WHERE from_id = ? AND to_id = ? AND kind = ?`,
      )
      .get(edge.from, edge.to, edge.kind) as unknown as EdgeRow | undefined;
    if (existing) {
      if (existing.project_id !== edge.projectId) {
        throw new Error(`arête existante ${existing.id} dans un autre projet que ${edge.projectId}`);
      }
      return rowToEdge(existing);
    }

    let id = edge.id;
    if (id !== undefined) {
      if (this.getEdgeRow(id)) throw new Error(`id d'arête déjà utilisé : ${id}`);
    } else {
      id = generateEdgeId(edge.projectId, edge.from, edge.to, edge.kind);
      if (this.getEdgeRow(id)) throw new Error(`collision d'identifiant généré : ${id}`);
    }
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO blackboard_edges
         (id, project_id, from_id, to_id, kind, provenance_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(id, edge.projectId, edge.from, edge.to, edge.kind, edge.provenanceJson, now);
    return edgeFromNormalized(id, edge);
  }

  addEdge(input: BlackboardEdgeInput): BlackboardEdge {
    return this.addEdgeNormalized(normalizeEdgeInput(input));
  }

  getNode(id: string, projectId?: string): BlackboardNode | null {
    const nodeId = normalizeId(id, 'id');
    const pid = projectId === undefined ? undefined : normalizeProjectId(projectId);
    const row = this.getNodeRow(nodeId);
    if (!row) return null;
    if (pid !== undefined && row.project_id !== pid) return null;
    return rowToNode(row);
  }

  listNodes(options: ListNodesOptions): BlackboardNode[] {
    const raw: unknown = options;
    if (!isRecord(raw)) throw new Error('listNodes : objet d\'options attendu');
    const projectId = normalizeProjectId(raw.projectId);
    const kind =
      raw.kind === undefined || raw.kind === null ? undefined : normalizeNodeKind(raw.kind);
    let query: string | undefined;
    if (raw.query !== undefined && raw.query !== null) {
      if (typeof raw.query !== 'string') throw new Error('query doit être une chaîne');
      const q = raw.query.trim();
      if (q.length > MAX_QUERY_LENGTH) {
        throw new Error(`query dépasse ${MAX_QUERY_LENGTH} caractères`);
      }
      if (q) query = q;
    }
    let limit = DEFAULT_LIST_LIMIT;
    if (raw.limit !== undefined && raw.limit !== null) {
      if (
        typeof raw.limit !== 'number' ||
        !Number.isInteger(raw.limit) ||
        raw.limit < 1
      ) {
        throw new Error('limit doit être un entier positif');
      }
      limit = Math.min(raw.limit, MAX_LIST_LIMIT);
    }
    let sql = `SELECT ${NODE_COLUMNS} FROM blackboard_nodes WHERE project_id = ?`;
    const params: Array<string | number> = [projectId];
    if (kind !== undefined) {
      sql += ' AND kind = ?';
      params.push(kind);
    }
    if (query !== undefined) {
      const pattern = `%${escapeLike(query.toLowerCase())}%`;
      sql += " AND (LOWER(name) LIKE ? ESCAPE '\\' OR LOWER(kind) LIKE ? ESCAPE '\\')";
      params.push(pattern, pattern);
    }
    sql += ' ORDER BY kind ASC, name ASC, id ASC LIMIT ?';
    params.push(limit);
    const rows = this.db.prepare(sql).all(...params) as unknown as NodeRow[];
    return rows.map(rowToNode);
  }

  private incidentEdges(
    ids: string[],
    projectId: string,
    edgeKinds: EdgeKind[] | undefined,
    direction: NeighborDirection,
  ): BlackboardEdge[] {
    const out = new Map<string, BlackboardEdge>();
    for (let i = 0; i < ids.length; i += SQL_CHUNK_SIZE) {
      const chunk = ids.slice(i, i + SQL_CHUNK_SIZE);
      const placeholders = chunk.map(() => '?').join(',');
      const params: string[] = [projectId];
      let where: string;
      if (direction === 'out') {
        where = `from_id IN (${placeholders})`;
        params.push(...chunk);
      } else if (direction === 'in') {
        where = `to_id IN (${placeholders})`;
        params.push(...chunk);
      } else {
        where = `(from_id IN (${placeholders}) OR to_id IN (${placeholders}))`;
        params.push(...chunk, ...chunk);
      }
      let sql = `SELECT ${EDGE_COLUMNS} FROM blackboard_edges WHERE project_id = ? AND ${where}`;
      if (edgeKinds && edgeKinds.length > 0) {
        sql += ` AND kind IN (${edgeKinds.map(() => '?').join(',')})`;
        params.push(...edgeKinds);
      }
      sql += ' ORDER BY id ASC';
      const rows = this.db.prepare(sql).all(...params) as unknown as EdgeRow[];
      for (const row of rows) out.set(row.id, rowToEdge(row));
    }
    return Array.from(out.values());
  }

  private fetchNodesByIds(projectId: string, ids: string[]): Map<string, NodeRow> {
    const out = new Map<string, NodeRow>();
    for (let i = 0; i < ids.length; i += SQL_CHUNK_SIZE) {
      const chunk = ids.slice(i, i + SQL_CHUNK_SIZE);
      const placeholders = chunk.map(() => '?').join(',');
      const rows = this.db
        .prepare(
          `SELECT ${NODE_COLUMNS} FROM blackboard_nodes WHERE project_id = ? AND id IN (${placeholders})`,
        )
        .all(projectId, ...chunk) as unknown as NodeRow[];
      for (const row of rows) out.set(row.id, row);
    }
    return out;
  }

  neighbors(nodeId: string, options: NeighborOptions = {}): BlackboardNeighborhood {
    const rootId = normalizeId(nodeId, 'nodeId');
    const rawOpts: unknown = options;
    if (!isRecord(rawOpts)) throw new Error('neighbors : objet d\'options attendu');
    let depth = 1;
    if (rawOpts.depth !== undefined && rawOpts.depth !== null) {
      if (
        typeof rawOpts.depth !== 'number' ||
        !Number.isInteger(rawOpts.depth) ||
        rawOpts.depth < 1 ||
        rawOpts.depth > MAX_NEIGHBOR_DEPTH
      ) {
        throw new Error(`depth doit être un entier entre 1 et ${MAX_NEIGHBOR_DEPTH}`);
      }
      depth = rawOpts.depth;
    }
    let edgeKinds: EdgeKind[] | undefined;
    if (rawOpts.edgeKinds !== undefined && rawOpts.edgeKinds !== null) {
      if (!Array.isArray(rawOpts.edgeKinds)) throw new Error('edgeKinds doit être un tableau');
      const set = new Set<EdgeKind>();
      for (const kind of rawOpts.edgeKinds) set.add(normalizeEdgeKind(kind));
      edgeKinds = Array.from(set);
    }
    let direction: NeighborDirection = 'both';
    if (rawOpts.direction !== undefined && rawOpts.direction !== null) {
      if (rawOpts.direction !== 'both' && rawOpts.direction !== 'out' && rawOpts.direction !== 'in') {
        throw new Error('direction doit être both|in|out');
      }
      direction = rawOpts.direction;
    }
    const rootRow = this.getNodeRow(rootId);
    if (!rootRow) throw new Error(`nœud introuvable : ${rootId}`);
    const discovered = new Map<string, BlackboardNode & { distance: number }>();
    discovered.set(rootId, { ...rowToNode(rootRow), distance: 0 });
    const resultEdges = new Map<string, BlackboardEdge>();
    if (edgeKinds !== undefined && edgeKinds.length === 0) {
      return {
        rootId,
        depth,
        nodes: [discovered.get(rootId)!],
        edges: [],
      };
    }
    let frontier: string[] = [rootId];
    for (let d = 0; d < depth && frontier.length > 0; d++) {
      const frontierSet = new Set(frontier);
      const edges = this.incidentEdges(frontier, rootRow.project_id, edgeKinds, direction);
      const nextIds = new Set<string>();
      for (const edge of edges) {
        let candidate: string | null = null;
        if (direction === 'out') {
          if (frontierSet.has(edge.from)) candidate = edge.to;
        } else if (direction === 'in') {
          if (frontierSet.has(edge.to)) candidate = edge.from;
        } else if (frontierSet.has(edge.from)) {
          candidate = edge.to;
        } else if (frontierSet.has(edge.to)) {
          candidate = edge.from;
        }
        if (candidate === null) continue;
        resultEdges.set(edge.id, edge);
        if (!discovered.has(candidate)) nextIds.add(candidate);
      }
      if (nextIds.size === 0) break;
      const ids = Array.from(nextIds);
      if (discovered.size + ids.length > MAX_NEIGHBOR_NODES) {
        throw new Error(`voisinage dépasse la borne de ${MAX_NEIGHBOR_NODES} nœuds`);
      }
      const rows = this.fetchNodesByIds(rootRow.project_id, ids);
      const nextFrontier: string[] = [];
      for (const id of ids) {
        const row = rows.get(id);
        if (!row) throw new Error(`incohérence : nœud ${id} introuvable`);
        discovered.set(id, { ...rowToNode(row), distance: d + 1 });
        nextFrontier.push(id);
      }
      frontier = nextFrontier;
    }
    const nodes = Array.from(discovered.values()).sort(
      (a, b) =>
        a.distance - b.distance ||
        a.kind.localeCompare(b.kind) ||
        a.name.localeCompare(b.name) ||
        a.id.localeCompare(b.id),
    );
    const edges = Array.from(resultEdges.values()).sort(
      (a, b) =>
        a.kind.localeCompare(b.kind) ||
        a.from.localeCompare(b.from) ||
        a.to.localeCompare(b.to) ||
        a.id.localeCompare(b.id),
    );
    return { rootId, depth, nodes, edges };
  }

  exportProject(projectId: string): BlackboardExport {
    const pid = normalizeProjectId(projectId);
    const nodeRows = this.db
      .prepare(
        `SELECT ${NODE_COLUMNS} FROM blackboard_nodes WHERE project_id = ? ORDER BY kind ASC, name ASC, id ASC`,
      )
      .all(pid) as unknown as NodeRow[];
    const edgeRows = this.db
      .prepare(
        `SELECT ${EDGE_COLUMNS} FROM blackboard_edges WHERE project_id = ? ORDER BY kind ASC, from_id ASC, to_id ASC, id ASC`,
      )
      .all(pid) as unknown as EdgeRow[];
    return { nodes: nodeRows.map(rowToNode), edges: edgeRows.map(rowToEdge) };
  }

  summarizeProject(projectId: string): BlackboardSummary {
    const pid = normalizeProjectId(projectId);
    const nodesByKind = emptyNodeCounts();
    const edgesByKind = emptyEdgeCounts();
    const nodeRows = this.db
      .prepare(
        'SELECT kind, COUNT(*) AS count FROM blackboard_nodes WHERE project_id = ? GROUP BY kind',
      )
      .all(pid) as unknown as Array<{ kind: string; count: number | bigint }>;
    for (const row of nodeRows) {
      const kind = normalizeNodeKind(row.kind);
      nodesByKind[kind] += Number(row.count);
    }
    const edgeRows = this.db
      .prepare(
        'SELECT kind, COUNT(*) AS count FROM blackboard_edges WHERE project_id = ? GROUP BY kind',
      )
      .all(pid) as unknown as Array<{ kind: string; count: number | bigint }>;
    for (const row of edgeRows) {
      const kind = normalizeEdgeKind(row.kind);
      edgesByKind[kind] += Number(row.count);
    }
    const totalNodes = Object.values(nodesByKind).reduce((a, b) => a + b, 0);
    const totalEdges = Object.values(edgesByKind).reduce((a, b) => a + b, 0);
    return {
      projectId: pid,
      nodes: { total: totalNodes, byKind: nodesByKind },
      edges: { total: totalEdges, byKind: edgesByKind },
    };
  }

  private deleteProjectRows(projectId: string): { removedNodes: number; removedEdges: number } {
    const removedEdges = Number(
      this.db
        .prepare(
          `DELETE FROM blackboard_edges
           WHERE project_id = ?
              OR from_id IN (SELECT id FROM blackboard_nodes WHERE project_id = ?)
              OR to_id IN (SELECT id FROM blackboard_nodes WHERE project_id = ?)`,
        )
        .run(projectId, projectId, projectId).changes,
    );
    const removedNodes = Number(
      this.db.prepare('DELETE FROM blackboard_nodes WHERE project_id = ?').run(projectId).changes,
    );
    return { removedNodes, removedEdges };
  }

  removeProject(projectId: string): RemoveProjectResult {
    const pid = normalizeProjectId(projectId);
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const removed = this.deleteProjectRows(pid);
      this.db.exec('COMMIT');
      return { projectId: pid, ...removed };
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // ignore rollback failure
      }
      throw err;
    }
  }

  importProject(json: unknown, options: ImportProjectOptions = {}): ImportProjectResult {
    let raw: unknown;
    if (typeof json === 'string') {
      try {
        raw = JSON.parse(json);
      } catch (err) {
        throw new Error(`JSON invalide : ${errorMessage(err)}`);
      }
    } else {
      raw = json;
    }
    if (!isRecord(raw)) throw new Error('Import invalide : objet { nodes, edges } attendu');
    if (!Array.isArray(raw.nodes)) throw new Error('Import invalide : nodes doit être un tableau');
    if (!Array.isArray(raw.edges)) throw new Error('Import invalide : edges doit être un tableau');
    if (raw.nodes.length > MAX_IMPORT_NODES) {
      throw new Error(`Import refuse : plus de ${MAX_IMPORT_NODES} nœuds`);
    }
    if (raw.edges.length > MAX_IMPORT_EDGES) {
      throw new Error(`Import refuse : plus de ${MAX_IMPORT_EDGES} arêtes`);
    }
    const rawOpts: unknown = options;
    if (!isRecord(rawOpts)) throw new Error('importProject : options invalides');
    if (rawOpts.replace !== undefined && typeof rawOpts.replace !== 'boolean') {
      throw new Error('importProject : replace doit être un booléen');
    }
    let targetProjectId: string | undefined;
    if (rawOpts.projectId !== undefined && rawOpts.projectId !== null) {
      targetProjectId = normalizeProjectId(rawOpts.projectId);
    }
    if (raw.projectId !== undefined && raw.projectId !== null) {
      const envelopeProjectId = normalizeProjectId(raw.projectId);
      if (targetProjectId !== undefined && targetProjectId !== envelopeProjectId) {
        throw new Error(
          `projectId d'import (${targetProjectId}) différent de l'enveloppe (${envelopeProjectId})`,
        );
      }
      targetProjectId = envelopeProjectId;
    }

    const nodes: NormalizedNode[] = [];
    for (let i = 0; i < raw.nodes.length; i++) {
      try {
        nodes.push(normalizeNodeInput(raw.nodes[i]));
      } catch (err) {
        throw new Error(`nodes[${i}] : ${errorMessage(err)}`);
      }
    }
    const edges: NormalizedEdge[] = [];
    for (let i = 0; i < raw.edges.length; i++) {
      try {
        edges.push(normalizeEdgeInput(raw.edges[i]));
      } catch (err) {
        throw new Error(`edges[${i}] : ${errorMessage(err)}`);
      }
    }
    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      if (targetProjectId === undefined) targetProjectId = n.projectId;
      else if (n.projectId !== targetProjectId) {
        throw new Error(
          `nodes[${i}].projectId (${n.projectId}) diffère du projet cible (${targetProjectId})`,
        );
      }
    }
    for (let i = 0; i < edges.length; i++) {
      const e = edges[i];
      if (targetProjectId === undefined) targetProjectId = e.projectId;
      else if (e.projectId !== targetProjectId) {
        throw new Error(
          `edges[${i}].projectId (${e.projectId}) diffère du projet cible (${targetProjectId})`,
        );
      }
    }
    if (targetProjectId === undefined) {
      throw new Error(
        'projectId introuvable : fournissez-le en option ou dans un export contenant des nœuds',
      );
    }

    this.db.exec('BEGIN IMMEDIATE');
    try {
      if (rawOpts.replace === true) this.deleteProjectRows(targetProjectId);
      for (const node of nodes) this.upsertNodeNormalized(node);
      for (const edge of edges) this.addEdgeNormalized(edge);
      this.db.exec('COMMIT');
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // ignore rollback failure
      }
      throw err;
    }
    return { projectId: targetProjectId, nodes: nodes.length, edges: edges.length };
  }

  close(): void {
    this.db.close();
  }
}

let defaultBlackboard: Blackboard | null = null;

export function getBlackboard(): Blackboard {
  if (!defaultBlackboard) defaultBlackboard = new Blackboard();
  return defaultBlackboard;
}

export function closeBlackboard(): void {
  const current = defaultBlackboard;
  defaultBlackboard = null;
  if (current) current.close();
}

export function upsertNode(input: BlackboardNodeInput): BlackboardNode {
  return getBlackboard().upsertNode(input);
}

export function addEdge(input: BlackboardEdgeInput): BlackboardEdge {
  return getBlackboard().addEdge(input);
}

export function getNode(id: string, projectId?: string): BlackboardNode | null {
  return getBlackboard().getNode(id, projectId);
}

export function listNodes(options: ListNodesOptions): BlackboardNode[] {
  return getBlackboard().listNodes(options);
}

export function neighbors(nodeId: string, options: NeighborOptions = {}): BlackboardNeighborhood {
  return getBlackboard().neighbors(nodeId, options);
}

export function exportProject(projectId: string): BlackboardExport {
  return getBlackboard().exportProject(projectId);
}

export function importProject(json: unknown, options: ImportProjectOptions = {}): ImportProjectResult {
  return getBlackboard().importProject(json, options);
}

export function summarizeProject(projectId: string): BlackboardSummary {
  return getBlackboard().summarizeProject(projectId);
}

export function removeProject(projectId: string): RemoveProjectResult {
  return getBlackboard().removeProject(projectId);
}

