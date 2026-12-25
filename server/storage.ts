import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type {
  SoftwareProject,
} from '../src/types/architecture.ts';
import { buildCompactAtlasProject } from './atlasCompaction.ts';
import { buildDisplayGraph } from './atlasDisplayGraph.ts';
import type { DisplayGraph } from './atlasDisplayGraph.ts';
import type {
  AuditRunResult,
  EvidenceLevel,
  EvidenceManifest,
  EvidenceReplaySpec,
  EvidenceReplayStatus,
  SupportedLanguage,
  WorkerCapabilityId,
  WorkerJobKind,
  WorkerJobRecord,
  WorkerJobResult,
  WorkerJobStatus,
  WorkerNodeRecord,
} from '../src/types/audit.ts';

export interface StorageStats {
  dbPath: string;
  casDir: string;
  journalMode: string;
  totalRuns: number;
  totalCorpusSeeds: number;
  totalCasObjects: number;
}

export interface AtlasProjectSummary {
  id: string;
  name: string;
  language: string;
  createdAt: string;
  updatedAt: string;
}

export interface StoredCorpusSeed {
  sha256: string;
  projectName: string;
  targetFunction: string;
  language: SupportedLanguage;
  source: string;
  linesCovered: number;
  input: unknown;
  createdAt: string;
}

export interface StoredBinaryArtifact {
  id: string;
  fileName: string;
  sizeBytes: number;
  sha256: string;
  diskPath: string;
  createdAt: string;
}

export interface StoredMcpEvidenceRecord {
  id: string;
  tool: string;
  command: string;
  exitCode: number | null;
  signal: string | null;
  timedOut: boolean;
  networkIsolated: boolean;
  outputSha256: string;
  normalizedOutput: string;
  createdAt: string;
  level: EvidenceLevel;
  replayStatus: EvidenceReplayStatus;
  manifest: EvidenceManifest | null;
  replaySpec: EvidenceReplaySpec | null;
  replayJustification: string | null;
  replayedAt: string | null;
}

export type StoredMcpEvidenceSummary = Omit<StoredMcpEvidenceRecord, 'normalizedOutput' | 'replaySpec'>;

export class JediStore {
  readonly baseDir: string;
  readonly dbPath: string;
  readonly casDir: string;
  readonly artifactsDir: string;
  readonly toolsDir: string;
  private db: DatabaseSync;
  // Évite de re-parser plusieurs dizaines de Mo de JSON à chaque page du graphe.
  private displayGraphCache = new Map<string, DisplayGraph>();

  constructor(baseDir?: string) {
    this.baseDir = path.resolve(baseDir || process.env.JEDI_STORE_DIR || path.join(process.cwd(), '.jedi-store'));
    this.dbPath = path.join(this.baseDir, 'jedi.sqlite');
    this.casDir = path.join(this.baseDir, 'cas');
    this.artifactsDir = path.join(this.baseDir, 'artifacts');
    this.toolsDir = path.join(this.baseDir, 'sandbox-tools');

    fs.mkdirSync(this.baseDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(this.casDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(this.artifactsDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(this.toolsDir, { recursive: true, mode: 0o700 });
    try {
      fs.chmodSync(this.baseDir, 0o700);
    } catch {
      // ignore on filesystems without POSIX mode support
    }

    this.db = new DatabaseSync(this.dbPath);
    for (const p of [this.dbPath, `${this.dbPath}-wal`, `${this.dbPath}-shm`]) {
      try {
        if (fs.existsSync(p)) fs.chmodSync(p, 0o600);
      } catch {
        // ignore
      }
    }
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      PRAGMA busy_timeout = 5000;
      PRAGMA foreign_keys = ON;

      CREATE TABLE IF NOT EXISTS audit_runs (
        id TEXT PRIMARY KEY,
        project_name TEXT NOT NULL,
        target_function TEXT NOT NULL,
        language TEXT NOT NULL,
        profile TEXT NOT NULL,
        created_at TEXT NOT NULL,
        coverage_pct REAL,
        mutation_score REAL,
        bug_count INTEGER NOT NULL DEFAULT 0,
        payload_json TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_audit_runs_created_at
        ON audit_runs(created_at DESC);

      CREATE TABLE IF NOT EXISTS fuzz_corpus (
        sha256 TEXT PRIMARY KEY,
        project_name TEXT NOT NULL,
        target_function TEXT NOT NULL,
        language TEXT NOT NULL,
        source TEXT NOT NULL,
        lines_covered INTEGER NOT NULL DEFAULT 0,
        payload_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_fuzz_corpus_target
        ON fuzz_corpus(project_name, target_function, language, lines_covered DESC);

      CREATE TABLE IF NOT EXISTS cas_objects (
        sha256 TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS binary_artifacts (
        id TEXT PRIMARY KEY,
        file_name TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        sha256 TEXT NOT NULL,
        disk_path TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS atlas_projects (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        language TEXT NOT NULL,
        binary_artifact_id TEXT,
        payload_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_atlas_projects_updated
        ON atlas_projects(updated_at DESC);

      CREATE TABLE IF NOT EXISTS atlas_node_codes (
        project_id TEXT NOT NULL,
        node_id TEXT NOT NULL,
        code_text TEXT NOT NULL,
        PRIMARY KEY (project_id, node_id),
        FOREIGN KEY (project_id) REFERENCES atlas_projects(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS atlas_display_graphs (
        project_id TEXT PRIMARY KEY,
        payload_json TEXT NOT NULL,
        node_count INTEGER NOT NULL,
        edge_count INTEGER NOT NULL,
        updated_at TEXT NOT NULL,
        FOREIGN KEY (project_id) REFERENCES atlas_projects(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS atlas_ai_renames (
        project_id TEXT NOT NULL,
        node_id TEXT NOT NULL,
        suggested_name TEXT NOT NULL,
        confidence TEXT NOT NULL,
        rationale TEXT NOT NULL,
        role_tag TEXT,
        PRIMARY KEY (project_id, node_id),
        FOREIGN KEY (project_id) REFERENCES atlas_projects(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS jedi_settings (
        key TEXT PRIMARY KEY,
        value_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS worker_nodes (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        hostname TEXT NOT NULL,
        platform TEXT NOT NULL,
        capabilities_json TEXT NOT NULL,
        versions_json TEXT NOT NULL,
        last_heartbeat_at TEXT NOT NULL,
        registered_at TEXT NOT NULL,
        active_job_id TEXT
      );

      CREATE TABLE IF NOT EXISTS worker_jobs (
        id TEXT PRIMARY KEY,
        audit_id TEXT NOT NULL,
        project_name TEXT NOT NULL,
        kind TEXT NOT NULL,
        target_function TEXT NOT NULL,
        language TEXT NOT NULL,
        status TEXT NOT NULL,
        assigned_worker_id TEXT,
        assigned_worker_name TEXT,
        required_capabilities_json TEXT NOT NULL,
        payload_summary TEXT NOT NULL,
        staging_url TEXT,
        payload_json TEXT NOT NULL,
        result_json TEXT,
        error TEXT,
        created_at TEXT NOT NULL,
        started_at TEXT,
        finished_at TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_worker_jobs_audit
        ON worker_jobs(audit_id, created_at DESC);

      CREATE INDEX IF NOT EXISTS idx_worker_jobs_status
        ON worker_jobs(status, created_at ASC);

      CREATE TABLE IF NOT EXISTS mcp_evidence (
        id TEXT PRIMARY KEY,
        tool TEXT NOT NULL,
        command TEXT NOT NULL,
        exit_code INTEGER,
        signal TEXT,
        timed_out INTEGER NOT NULL DEFAULT 0,
        network_isolated INTEGER NOT NULL DEFAULT 0,
        output_sha256 TEXT NOT NULL,
        normalized_output TEXT NOT NULL,
        created_at TEXT NOT NULL,
        level TEXT NOT NULL DEFAULT 'E1',
        replay_status TEXT NOT NULL DEFAULT 'not_replayed',
        manifest_json TEXT,
        replay_spec_json TEXT,
        replay_justification TEXT,
        replayed_at TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_mcp_evidence_created
        ON mcp_evidence(created_at DESC);

      CREATE TABLE IF NOT EXISTS triage_sessions (
        id TEXT PRIMARY KEY,
        target_name TEXT NOT NULL,
        target_path TEXT,
        method TEXT NOT NULL,
        phase TEXT NOT NULL,
        batch_size INTEGER NOT NULL DEFAULT 5,
        budget_minutes INTEGER NOT NULL DEFAULT 15,
        model_name TEXT,
        entry_points_json TEXT NOT NULL DEFAULT '[]',
        covered_zones_json TEXT NOT NULL DEFAULT '[]',
        sast_evidence_id TEXT,
        sast_summary TEXT,
        sast_findings_count INTEGER,
        pivot_history_json TEXT NOT NULL DEFAULT '[]',
        started_at TEXT NOT NULL,
        phase_started_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        closed_at TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_triage_sessions_updated
        ON triage_sessions(updated_at DESC);

      CREATE TABLE IF NOT EXISTS triage_logs (
        id TEXT PRIMARY KEY,
        session_id TEXT NOT NULL,
        method TEXT NOT NULL,
        phase TEXT NOT NULL,
        model_name TEXT,
        zone TEXT,
        input_summary TEXT NOT NULL,
        raw_outcome TEXT NOT NULL,
        pre_rag_note TEXT,
        post_rag_delta TEXT,
        evidence_id TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY (session_id) REFERENCES triage_sessions(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_triage_logs_session
        ON triage_logs(session_id, created_at ASC);

      CREATE TABLE IF NOT EXISTS triage_fp_fn (
        id TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        target_name TEXT NOT NULL,
        pattern TEXT NOT NULL,
        reason TEXT NOT NULL,
        playbook_id TEXT,
        playbook_version TEXT,
        evidence_id TEXT,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_triage_fp_fn_created
        ON triage_fp_fn(created_at DESC);

      CREATE TABLE IF NOT EXISTS triage_clean_closures (
        id TEXT PRIMARY KEY,
        session_id TEXT NOT NULL,
        target_name TEXT NOT NULL,
        target_path TEXT,
        methods_used_json TEXT NOT NULL,
        covered_zones_json TEXT NOT NULL,
        sast_evidence_id TEXT NOT NULL,
        sast_findings_count INTEGER NOT NULL DEFAULT 0,
        sast_disposition TEXT NOT NULL,
        human_review_points_json TEXT NOT NULL,
        unknowns_json TEXT NOT NULL DEFAULT '["non déclarés"]',
        coverage_json TEXT NOT NULL DEFAULT '{"functionsCovered":0,"method":"non mesurée"}',
        budget_spent_json TEXT NOT NULL DEFAULT '{"minutes":0}',
        notes TEXT,
        export_path TEXT,
        closed_at TEXT NOT NULL,
        FOREIGN KEY (session_id) REFERENCES triage_sessions(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_triage_clean_closures_closed
        ON triage_clean_closures(closed_at DESC);
    `);

    // Migration sûre des bases existantes : ajout de colonnes manquantes pour
    // la taxonomie de preuve et les manifestes scellés, sans recréer la table.
    this.ensureColumn('mcp_evidence', 'level', "TEXT NOT NULL DEFAULT 'E1'");
    this.ensureColumn('mcp_evidence', 'replay_status', "TEXT NOT NULL DEFAULT 'not_replayed'");
    this.ensureColumn('mcp_evidence', 'manifest_json', 'TEXT');
    this.ensureColumn('mcp_evidence', 'replay_spec_json', 'TEXT');
    this.ensureColumn('mcp_evidence', 'replay_justification', 'TEXT');
    this.ensureColumn('mcp_evidence', 'replayed_at', 'TEXT');
    // Certificat borné de non-détection : migration idempotente des bases
    // existantes sans recréer la table ni perdre les clôtures déjà enregistrées.
    this.ensureColumn(
      'triage_clean_closures',
      'unknowns_json',
      `TEXT NOT NULL DEFAULT '["non déclarés"]'`,
    );
    this.ensureColumn(
      'triage_clean_closures',
      'coverage_json',
      `TEXT NOT NULL DEFAULT '{"functionsCovered":0,"method":"non mesurée"}'`,
    );
    this.ensureColumn(
      'triage_clean_closures',
      'budget_spent_json',
      `TEXT NOT NULL DEFAULT '{"minutes":0}'`,
    );
  }

  private ensureColumn(table: string, column: string, definition: string): void {
    const rows = this.db.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>;
    if (!rows.some((row) => row.name === column)) {
      this.db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
    }
  }

  async saveBinaryArtifactFromStream(
    stream: NodeJS.ReadableStream,
    rawFileName: string,
  ): Promise<StoredBinaryArtifact> {
    const id = crypto.randomUUID();
    const safeName = path.basename(rawFileName || 'target.bin').replace(/[^a-zA-Z0-9._-]/g, '_') || 'target.bin';
    const diskPath = path.resolve(this.artifactsDir, `${id}.bin`);
    if (!diskPath.startsWith(this.artifactsDir + path.sep)) {
      throw new Error('Chemin d’artefact hors périmètre interdit.');
    }

    const maxUploadMb = Math.max(1, Number(process.env.JEDI_MAX_UPLOAD_MB) || 1024);
    const maxBytes = maxUploadMb * 1024 * 1024;
    const hash = crypto.createHash('sha256');
    let sizeBytes = 0;
    let finished = false;

    try {
      await new Promise<void>((resolve, reject) => {
        const ws = fs.createWriteStream(diskPath, { mode: 0o600 });
        const fail = (err: Error) => {
          if (finished) return;
          finished = true;
          ws.destroy();
          reject(err);
        };
        stream.on('data', (chunk: Buffer | string) => {
          if (finished) return;
          const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
          sizeBytes += buf.length;
          if (sizeBytes > maxBytes) {
            fail(new Error(`Artefact trop volumineux (limite ${maxUploadMb} Mo).`));
            return;
          }
          hash.update(buf);
        });
        stream.on('aborted', () => fail(new Error('Téléversement binaire interrompu.')));
        stream.on('error', (err) => fail(err));
        ws.on('error', (err) => fail(err));
        ws.on('finish', () => {
          if (finished) return;
          finished = true;
          resolve();
        });
        stream.pipe(ws);
      });
    } catch (err) {
      fs.rmSync(diskPath, { force: true });
      throw err;
    }

    if (sizeBytes === 0) {
      fs.rmSync(diskPath, { force: true });
      throw new Error('Flux binaire vide.');
    }

    fs.chmodSync(diskPath, 0o444);
    const sha256 = hash.digest('hex');
    const createdAt = new Date().toISOString();

    this.db
      .prepare(
        `INSERT INTO binary_artifacts (id, file_name, size_bytes, sha256, disk_path, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(id, safeName, sizeBytes, sha256, diskPath, createdAt);

    return { id, fileName: safeName, sizeBytes, sha256, diskPath, createdAt };
  }

  saveBinaryArtifactFromBuffer(buf: Buffer, rawFileName: string): StoredBinaryArtifact {
    const id = crypto.randomUUID();
    const safeName = path.basename(rawFileName || 'target.bin').replace(/[^a-zA-Z0-9._-]/g, '_') || 'target.bin';
    const diskPath = path.resolve(this.artifactsDir, `${id}.bin`);
    if (!diskPath.startsWith(this.artifactsDir + path.sep)) {
      throw new Error('Chemin d’artefact hors périmètre interdit.');
    }
    fs.writeFileSync(diskPath, buf, { mode: 0o444 });
    const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
    const createdAt = new Date().toISOString();

    this.db
      .prepare(
        `INSERT INTO binary_artifacts (id, file_name, size_bytes, sha256, disk_path, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(id, safeName, buf.length, sha256, diskPath, createdAt);

    return { id, fileName: safeName, sizeBytes: buf.length, sha256, diskPath, createdAt };
  }

  getBinaryArtifact(id: string): StoredBinaryArtifact | null {
    if (!/^[0-9a-f-]{36}$/i.test(id)) return null;
    const row = this.db
      .prepare(
        `SELECT id, file_name, size_bytes, sha256, disk_path, created_at
         FROM binary_artifacts WHERE id = ?`,
      )
      .get(id) as
      | {
          id: string;
          file_name: string;
          size_bytes: number;
          sha256: string;
          disk_path: string;
          created_at: string;
        }
      | undefined;
    if (!row) return null;
    const resolved = path.resolve(row.disk_path);
    if (!resolved.startsWith(this.artifactsDir + path.sep) || !fs.existsSync(resolved)) {
      return null;
    }
    return {
      id: row.id,
      fileName: row.file_name,
      sizeBytes: Number(row.size_bytes),
      sha256: row.sha256,
      diskPath: resolved,
      createdAt: row.created_at,
    };
  }

  private getCasObjectPath(sha256: string): string {
    if (!/^[0-9a-f]{64}$/.test(sha256)) {
      throw new Error(`Invalid CAS hash: ${sha256}`);
    }
    const prefix = sha256.slice(0, 2);
    return path.join(this.casDir, prefix, sha256);
  }

  putCasObject(content: string | Buffer, kind: string): { sha256: string; sizeBytes: number } {
    const buf = typeof content === 'string' ? Buffer.from(content, 'utf8') : content;
    const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
    const objPath = this.getCasObjectPath(sha256);
    fs.mkdirSync(path.dirname(objPath), { recursive: true });
    if (!fs.existsSync(objPath)) {
      fs.writeFileSync(objPath, buf);
    }

    const stmt = this.db.prepare(`
      INSERT OR IGNORE INTO cas_objects (sha256, kind, size_bytes, created_at)
      VALUES (?, ?, ?, ?)
    `);
    stmt.run(sha256, kind, buf.length, new Date().toISOString());

    return { sha256, sizeBytes: buf.length };
  }

  getCasObject(sha256: string): Buffer | null {
    try {
      const objPath = this.getCasObjectPath(sha256);
      if (!fs.existsSync(objPath)) return null;
      return fs.readFileSync(objPath);
    } catch {
      return null;
    }
  }

  saveAuditRun(run: AuditRunResult): AuditRunResult {
    const casArtifacts = [...(run.casArtifacts ?? [])];
    if (run.sourceCode) {
      const srcObj = this.putCasObject(run.sourceCode, 'source');
      if (!casArtifacts.some((a) => a.sha256 === srcObj.sha256)) {
        casArtifacts.push({ kind: 'source', ...srcObj });
      }
    }
    if (run.generatedTestCode) {
      const testObj = this.putCasObject(run.generatedTestCode, 'test_suite');
      if (!casArtifacts.some((a) => a.sha256 === testObj.sha256)) {
        casArtifacts.push({ kind: 'test_suite', ...testObj });
      }
    }

    const enriched: AuditRunResult = {
      ...run,
      persistedToSqlite: true,
      casArtifacts,
    };

    const stmt = this.db.prepare(`
      INSERT OR REPLACE INTO audit_runs (
        id, project_name, target_function, language, profile,
        created_at, coverage_pct, mutation_score, bug_count, payload_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    stmt.run(
      enriched.id,
      enriched.projectName,
      enriched.targetFunction,
      enriched.language,
      enriched.profile,
      enriched.createdAt,
      enriched.coverage?.linePct ?? null,
      enriched.mutationReport?.mutationScorePct ?? null,
      enriched.bugReports.length,
      JSON.stringify(enriched),
    );

    return enriched;
  }

  listAuditRuns(limit = 30): AuditRunResult[] {
    const stmt = this.db.prepare(`
      SELECT payload_json FROM audit_runs
      ORDER BY created_at DESC
      LIMIT ?
    `);
    const rows = stmt.all(Math.max(1, Math.min(limit, 200))) as Array<{ payload_json: string }>;
    const results: AuditRunResult[] = [];
    for (const row of rows) {
      try {
        results.push(JSON.parse(row.payload_json) as AuditRunResult);
      } catch {
        // skip corrupted row
      }
    }
    return results;
  }

  getAuditRun(id: string): AuditRunResult | null {
    const stmt = this.db.prepare('SELECT payload_json FROM audit_runs WHERE id = ?');
    const row = stmt.get(id) as { payload_json?: string } | undefined;
    if (!row?.payload_json) return null;
    try {
      return JSON.parse(row.payload_json) as AuditRunResult;
    } catch {
      return null;
    }
  }

  deleteAuditRun(id: string): boolean {
    const stmt = this.db.prepare('DELETE FROM audit_runs WHERE id = ?');
    const info = stmt.run(id);
    return Number(info.changes) > 0;
  }

  saveCorpusSeed(entry: {
    projectName: string;
    targetFunction: string;
    language: SupportedLanguage;
    source: string;
    linesCovered: number;
    input: unknown;
  }): { sha256: string; isNew: boolean } {
    const serialized = JSON.stringify(entry.input);
    const keyMaterial = `${entry.projectName}\0${entry.targetFunction}\0${entry.language}\0${serialized}`;
    const sha256 = crypto.createHash('sha256').update(keyMaterial, 'utf8').digest('hex');

    this.putCasObject(serialized, 'fuzz_seed');

    const stmt = this.db.prepare(`
      INSERT OR IGNORE INTO fuzz_corpus (
        sha256, project_name, target_function, language, source,
        lines_covered, payload_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);
    const info = stmt.run(
      sha256,
      entry.projectName,
      entry.targetFunction,
      entry.language,
      entry.source,
      entry.linesCovered,
      serialized,
      new Date().toISOString(),
    );

    if (Number(info.changes) === 0) {
      this.db
        .prepare('UPDATE fuzz_corpus SET lines_covered = MAX(lines_covered, ?) WHERE sha256 = ?')
        .run(entry.linesCovered, sha256);
    }

    return { sha256, isNew: Number(info.changes) > 0 };
  }

  loadCorpusSeeds(
    projectName: string,
    targetFunction: string,
    language: SupportedLanguage,
    limit = 64,
  ): StoredCorpusSeed[] {
    const stmt = this.db.prepare(`
      SELECT sha256, project_name, target_function, language, source, lines_covered, payload_json, created_at
      FROM fuzz_corpus
      WHERE project_name = ? AND target_function = ? AND language = ?
      ORDER BY lines_covered DESC, created_at DESC
      LIMIT ?
    `);
    const rows = stmt.all(projectName, targetFunction, language, Math.max(1, Math.min(limit, 500))) as Array<{
      sha256: string;
      project_name: string;
      target_function: string;
      language: string;
      source: string;
      lines_covered: number;
      payload_json: string;
      created_at: string;
    }>;

    const seeds: StoredCorpusSeed[] = [];
    for (const r of rows) {
      try {
        seeds.push({
          sha256: r.sha256,
          projectName: r.project_name,
          targetFunction: r.target_function,
          language: r.language as SupportedLanguage,
          source: r.source,
          linesCovered: r.lines_covered,
          input: JSON.parse(r.payload_json),
          createdAt: r.created_at,
        });
      } catch {
        // skip malformed seed
      }
    }
    return seeds;
  }

  listAllCorpusStats(): Array<{
    projectName: string;
    targetFunction: string;
    language: string;
    seedCount: number;
    maxLinesCovered: number;
  }> {
    const stmt = this.db.prepare(`
      SELECT project_name, target_function, language,
             COUNT(*) AS seed_count, MAX(lines_covered) AS max_lines
      FROM fuzz_corpus
      GROUP BY project_name, target_function, language
      ORDER BY seed_count DESC
      LIMIT 50
    `);
    const rows = stmt.all() as Array<{
      project_name: string;
      target_function: string;
      language: string;
      seed_count: number;
      max_lines: number;
    }>;
    return rows.map((r) => ({
      projectName: r.project_name,
      targetFunction: r.target_function,
      language: r.language,
      seedCount: Number(r.seed_count),
      maxLinesCovered: Number(r.max_lines),
    }));
  }

  getStorageStats(): StorageStats {
    const journalRow = this.db.prepare('PRAGMA journal_mode').get() as { journal_mode?: string } | undefined;
    const runsRow = this.db.prepare('SELECT COUNT(*) AS c FROM audit_runs').get() as { c: number };
    const corpusRow = this.db.prepare('SELECT COUNT(*) AS c FROM fuzz_corpus').get() as { c: number };
    const casRow = this.db.prepare('SELECT COUNT(*) AS c FROM cas_objects').get() as { c: number };

    return {
      dbPath: this.dbPath,
      casDir: this.casDir,
      journalMode: String(journalRow?.journal_mode ?? 'wal'),
      totalRuns: Number(runsRow.c),
      totalCorpusSeeds: Number(corpusRow.c),
      totalCasObjects: Number(casRow.c),
    };
  }

  // --- Unified Atlas Projects (Cartographie persistée dans SQLite) ---

  saveAtlasProject(
    project: SoftwareProject,
    codeByNodeId?: Record<string, string>,
    options?: { preserveDisplayGraph?: boolean },
  ): SoftwareProject {
    const now = new Date().toISOString();
    // Ne persiste que la vue graphe compacte (200 nœuds / 600 arêtes max, métadonnées
    // allégées) : les gros binaires produisent des payloads de plusieurs centaines de Mo
    // qui bloquaient SQLite et dépassaient la limite de réponse du client desktop.
    const stored: SoftwareProject = buildCompactAtlasProject({
      ...project,
      isCustom: true,
      storedLocally: true,
    });

    this.db
      .prepare(
        `INSERT INTO atlas_projects (
          id, name, language, binary_artifact_id, payload_json, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          name = excluded.name,
          language = excluded.language,
          binary_artifact_id = excluded.binary_artifact_id,
          payload_json = excluded.payload_json,
          updated_at = excluded.updated_at`,
      )
      .run(
        stored.id,
        stored.name,
        stored.language,
        stored.binaryArtifactId ?? null,
        JSON.stringify(stored),
        stored.createdAt || now,
        now,
      );

    if (codeByNodeId) {
      const insertCode = this.db.prepare(
        `INSERT OR REPLACE INTO atlas_node_codes (project_id, node_id, code_text) VALUES (?, ?, ?)`,
      );
      for (const [nodeId, code] of Object.entries(codeByNodeId)) {
        if (typeof code === 'string' && code.length > 0) {
          insertCode.run(stored.id, nodeId, code);
        }
      }
    }

    // Graphe d'affichage complet (tous les nœuds, métadonnées bornées) servi par
    // pages au desktop : le payload projet ci-dessus reste volontairement compact.
    // Ne pas écraser un graphe complet existant lorsqu'une mutation ré-enregistre
    // une vue compacte rechargée via getAtlasProject (ATL-03).
    const shouldRebuildDisplay =
      !options?.preserveDisplayGraph ||
      !this.db
        .prepare(`SELECT 1 FROM atlas_display_graphs WHERE project_id = ?`)
        .get(stored.id);
    if (shouldRebuildDisplay) {
      const display = buildDisplayGraph({ ...project, id: stored.id });
      this.saveAtlasDisplayGraph(stored.id, display);
    }

    return stored;
  }

  private cacheDisplayGraph(projectId: string, graph: DisplayGraph): void {
    this.displayGraphCache.delete(projectId);
    this.displayGraphCache.set(projectId, graph);
    while (this.displayGraphCache.size > 2) {
      const oldest = this.displayGraphCache.keys().next().value;
      if (oldest === undefined) break;
      this.displayGraphCache.delete(oldest);
    }
  }

  saveAtlasDisplayGraph(projectId: string, graph: DisplayGraph): void {
    this.cacheDisplayGraph(projectId, graph);
    this.db
      .prepare(
        `INSERT INTO atlas_display_graphs (project_id, payload_json, node_count, edge_count, updated_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(project_id) DO UPDATE SET
           payload_json = excluded.payload_json,
           node_count = excluded.node_count,
           edge_count = excluded.edge_count,
           updated_at = excluded.updated_at`,
      )
      .run(
        projectId,
        JSON.stringify(graph),
        graph.totalNodes,
        graph.totalEdges,
        new Date().toISOString(),
      );
  }

  getAtlasDisplayGraph(projectId: string): DisplayGraph | null {
    const cached = this.displayGraphCache.get(projectId);
    if (cached) return cached;
    const row = this.db
      .prepare(`SELECT payload_json FROM atlas_display_graphs WHERE project_id = ?`)
      .get(projectId) as { payload_json?: string } | undefined;
    if (!row?.payload_json) return null;
    try {
      const graph = JSON.parse(row.payload_json) as DisplayGraph;
      this.cacheDisplayGraph(projectId, graph);
      return graph;
    } catch {
      return null;
    }
  }

  listAtlasProjectSummaries(limit = 50): AtlasProjectSummary[] {
    const rows = this.db
      .prepare(
        `SELECT id, name, language, created_at, updated_at FROM atlas_projects ORDER BY updated_at DESC LIMIT ?`,
      )
      .all(Math.max(1, Math.min(limit, 200))) as Array<{
      id: string;
      name: string;
      language: string;
      created_at: string;
      updated_at: string;
    }>;
    return rows.map((row) => ({
      id: row.id,
      name: row.name,
      language: row.language,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    }));
  }

  listAtlasProjects(limit = 50): SoftwareProject[] {
    const rows = this.db
      .prepare(`SELECT payload_json FROM atlas_projects ORDER BY updated_at DESC LIMIT ?`)
      .all(Math.max(1, Math.min(limit, 200))) as Array<{ payload_json: string }>;

    const projects: SoftwareProject[] = [];
    for (const row of rows) {
      try {
        const proj = JSON.parse(row.payload_json) as SoftwareProject;
        const renames = this.getAtlasAiRenames(proj.id);
        if (Object.keys(renames).length > 0) {
          proj.nodes = proj.nodes.map((n) => (renames[n.id] ? { ...n, aiRename: renames[n.id] } : n));
        }
        projects.push(proj);
      } catch {
        // skip corrupted row
      }
    }
    return projects;
  }

  getAtlasProject(projectId: string): SoftwareProject | null {
    const row = this.db
      .prepare(`SELECT payload_json FROM atlas_projects WHERE id = ?`)
      .get(projectId) as { payload_json?: string } | undefined;
    if (!row?.payload_json) return null;
    try {
      const proj = JSON.parse(row.payload_json) as SoftwareProject;
      const renames = this.getAtlasAiRenames(proj.id);
      if (Object.keys(renames).length > 0) {
        proj.nodes = proj.nodes.map((n) => (renames[n.id] ? { ...n, aiRename: renames[n.id] } : n));
      }
      return proj;
    } catch {
      return null;
    }
  }

  deleteAtlasProject(projectId: string): boolean {
    this.displayGraphCache.delete(projectId);
    const info = this.db.prepare(`DELETE FROM atlas_projects WHERE id = ?`).run(projectId);
    return Number(info.changes) > 0;
  }

  getAtlasNodeCode(projectId: string, nodeId: string): string | null {
    const row = this.db
      .prepare(`SELECT code_text FROM atlas_node_codes WHERE project_id = ? AND node_id = ?`)
      .get(projectId, nodeId) as { code_text?: string } | undefined;
    return row?.code_text ?? null;
  }

  getAllAtlasProjectCode(projectId: string, maxChars = 180_000): string {
    const rows = this.db
      .prepare(`SELECT node_id, code_text FROM atlas_node_codes WHERE project_id = ?`)
      .all(projectId) as Array<{ node_id: string; code_text: string }>;
    let out = '';
    for (const r of rows) {
      const chunk = `// === ${r.node_id} ===\n${r.code_text}\n\n`;
      if (out.length + chunk.length > maxChars) break;
      out += chunk;
    }
    return out;
  }

  saveAtlasAiRenames(
    projectId: string,
    renames: Array<{
      nodeId: string;
      suggestedName: string;
      confidence: 'haute' | 'moyenne' | 'faible';
      rationale: string;
      roleTag?: string;
    }>,
  ): void {
    const stmt = this.db.prepare(
      `INSERT OR REPLACE INTO atlas_ai_renames (project_id, node_id, suggested_name, confidence, rationale, role_tag)
       VALUES (?, ?, ?, ?, ?, ?)`,
    );
    for (const r of renames) {
      if (!r.nodeId || !r.suggestedName) continue;
      stmt.run(projectId, r.nodeId, r.suggestedName.trim(), r.confidence, r.rationale, r.roleTag ?? null);
    }
  }

  getAtlasAiRenames(
    projectId: string,
  ): Record<
    string,
    {
      suggestedName: string;
      confidence: 'haute' | 'moyenne' | 'faible';
      rationale: string;
      roleTag?: string;
    }
  > {
    const rows = this.db
      .prepare(
        `SELECT node_id, suggested_name, confidence, rationale, role_tag
         FROM atlas_ai_renames WHERE project_id = ?`,
      )
      .all(projectId) as Array<{
      node_id: string;
      suggested_name: string;
      confidence: 'haute' | 'moyenne' | 'faible';
      rationale: string;
      role_tag: string | null;
    }>;
    const out: Record<
      string,
      {
        suggestedName: string;
        confidence: 'haute' | 'moyenne' | 'faible';
        rationale: string;
        roleTag?: string;
      }
    > = {};
    for (const r of rows) {
      out[r.node_id] = {
        suggestedName: r.suggested_name,
        confidence: r.confidence,
        rationale: r.rationale,
        roleTag: r.role_tag ?? undefined,
      };
    }
    return out;
  }

  clearAtlasAiRenames(projectId: string): void {
    this.db.prepare(`DELETE FROM atlas_ai_renames WHERE project_id = ?`).run(projectId);
  }

  // --- Jedi Settings (ex. Firecrawl local URL, préférences) ---

  getSetting<T = unknown>(key: string): T | null {
    const row = this.db
      .prepare(`SELECT value_json FROM jedi_settings WHERE key = ?`)
      .get(key) as { value_json?: string } | undefined;
    if (!row?.value_json) return null;
    try {
      return JSON.parse(row.value_json) as T;
    } catch {
      return null;
    }
  }

  setSetting(key: string, value: unknown): void {
    this.db
      .prepare(`INSERT OR REPLACE INTO jedi_settings (key, value_json, updated_at) VALUES (?, ?, ?)`)
      .run(key, JSON.stringify(value), new Date().toISOString());
  }

  clearFuzzCorpus(): number {
    const info = this.db.prepare(`DELETE FROM fuzz_corpus`).run();
    return Number(info.changes);
  }

  // --- Second System: Remote Heavy Worker Nodes & Job Queue ---

  upsertWorkerNode(input: {
    id: string;
    name: string;
    hostname: string;
    platform: string;
    capabilities: WorkerCapabilityId[];
    versions?: Record<string, string>;
    activeJobId?: string | null;
  }): WorkerNodeRecord {
    const now = new Date().toISOString();
    const existing = this.db
      .prepare(`SELECT registered_at FROM worker_nodes WHERE id = ?`)
      .get(input.id) as { registered_at?: string } | undefined;
    const registeredAt = existing?.registered_at || now;

    this.db
      .prepare(
        `INSERT OR REPLACE INTO worker_nodes (
          id, name, hostname, platform, capabilities_json, versions_json,
          last_heartbeat_at, registered_at, active_job_id
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        input.id,
        input.name.slice(0, 80),
        input.hostname.slice(0, 120),
        input.platform.slice(0, 80),
        JSON.stringify(input.capabilities),
        JSON.stringify(input.versions ?? {}),
        now,
        registeredAt,
        input.activeJobId ?? null,
      );

    return {
      id: input.id,
      name: input.name.slice(0, 80),
      hostname: input.hostname.slice(0, 120),
      platform: input.platform.slice(0, 80),
      status: input.activeJobId ? 'busy' : 'online',
      capabilities: input.capabilities,
      versions: input.versions ?? {},
      lastHeartbeatAt: now,
      registeredAt,
      activeJobId: input.activeJobId ?? null,
    };
  }

  listWorkerNodes(): WorkerNodeRecord[] {
    const rows = this.db
      .prepare(
        `SELECT id, name, hostname, platform, capabilities_json, versions_json,
                last_heartbeat_at, registered_at, active_job_id
         FROM worker_nodes ORDER BY last_heartbeat_at DESC`,
      )
      .all() as Array<{
      id: string;
      name: string;
      hostname: string;
      platform: string;
      capabilities_json: string;
      versions_json: string;
      last_heartbeat_at: string;
      registered_at: string;
      active_job_id: string | null;
    }>;

    const nowMs = Date.now();
    return rows.map((r) => {
      const ageMs = nowMs - Date.parse(r.last_heartbeat_at);
      const status: WorkerNodeRecord['status'] =
        Number.isFinite(ageMs) && ageMs > 45_000
          ? 'offline'
          : r.active_job_id
            ? 'busy'
            : 'online';
      return {
        id: r.id,
        name: r.name,
        hostname: r.hostname,
        platform: r.platform,
        status,
        capabilities: JediStore.safeJsonParse<WorkerCapabilityId[]>(r.capabilities_json, []),
        versions: JediStore.safeJsonParse<Record<string, string>>(r.versions_json, {}),
        lastHeartbeatAt: r.last_heartbeat_at,
        registeredAt: r.registered_at,
        activeJobId: r.active_job_id,
      };
    });
  }

  deleteWorkerNode(workerId: string): boolean {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.db
        .prepare(
          `UPDATE worker_jobs
           SET status = 'queued', assigned_worker_id = NULL, assigned_worker_name = NULL, started_at = NULL
           WHERE assigned_worker_id = ? AND status = 'running'`,
        )
        .run(workerId);
      const info = this.db.prepare(`DELETE FROM worker_nodes WHERE id = ?`).run(workerId);
      this.db.exec('COMMIT');
      return Number(info.changes) > 0;
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  private static safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
    if (!raw) return fallback;
    try {
      return JSON.parse(raw) as T;
    } catch {
      return fallback;
    }
  }

  private static readonly ARTIFACT_REF_KEY_NAMES = new Set([
    'artifactId',
    'binaryArtifactId',
    'libcArtifactId',
    'artifactIdA',
    'artifactIdB',
  ]);

  private static collectArtifactRefs(val: unknown, out: Set<string>, depth = 0): void {
    if (!val || depth > 8 || typeof val !== 'object') return;
    if (Array.isArray(val)) {
      for (const item of val) JediStore.collectArtifactRefs(item, out, depth + 1);
      return;
    }
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      if (JediStore.ARTIFACT_REF_KEY_NAMES.has(k) && typeof v === 'string' && v.trim()) {
        out.add(v.trim());
      } else if (v && typeof v === 'object') {
        JediStore.collectArtifactRefs(v, out, depth + 1);
      }
    }
  }

  isArtifactReferencedByActiveJob(artifactId: string): boolean {
    const cleanId = artifactId.trim();
    if (!cleanId) return false;
    const rows = this.db
      .prepare(`SELECT payload_json FROM worker_jobs WHERE status IN ('queued', 'running')`)
      .all() as Array<{ payload_json: string }>;
    const refs = new Set<string>();
    for (const row of rows) {
      if (!row.payload_json) continue;
      try {
        JediStore.collectArtifactRefs(JSON.parse(row.payload_json), refs);
        if (refs.has(cleanId)) return true;
      } catch {
        // ignore malformed historical row
      }
    }
    return false;
  }

  createWorkerJob(input: {
    id?: string;
    auditId: string;
    projectName: string;
    kind: WorkerJobKind;
    targetFunction: string;
    language: SupportedLanguage;
    requiredCapabilities: WorkerCapabilityId[];
    payloadSummary: string;
    stagingUrl?: string;
    executionPayload: Record<string, unknown>;
  }): WorkerJobRecord {
    const id = input.id || `WJOB-${crypto.randomUUID().replace(/-/g, '').slice(0, 16).toUpperCase()}`;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO worker_jobs (
          id, audit_id, project_name, kind, target_function, language, status,
          assigned_worker_id, assigned_worker_name, required_capabilities_json,
          payload_summary, staging_url, payload_json, result_json, error,
          created_at, started_at, finished_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'queued', NULL, NULL, ?, ?, ?, ?, NULL, NULL, ?, NULL, NULL)`,
      )
      .run(
        id,
        input.auditId,
        input.projectName,
        input.kind,
        input.targetFunction,
        input.language,
        JSON.stringify(input.requiredCapabilities),
        input.payloadSummary,
        input.stagingUrl ?? null,
        JSON.stringify(input.executionPayload),
        now,
      );

    return {
      id,
      auditId: input.auditId,
      projectName: input.projectName,
      kind: input.kind,
      targetFunction: input.targetFunction,
      language: input.language,
      status: 'queued',
      requiredCapabilities: input.requiredCapabilities,
      payloadSummary: input.payloadSummary,
      stagingUrl: input.stagingUrl,
      createdAt: now,
    };
  }

  private rowToWorkerJob(r: {
    id: string;
    audit_id: string;
    project_name: string;
    kind: string;
    target_function: string;
    language: string;
    status: string;
    assigned_worker_id: string | null;
    assigned_worker_name: string | null;
    required_capabilities_json: string;
    payload_summary: string;
    staging_url: string | null;
    result_json: string | null;
    error: string | null;
    created_at: string;
    started_at: string | null;
    finished_at: string | null;
  }): WorkerJobRecord {
    return {
      id: r.id,
      auditId: r.audit_id,
      projectName: r.project_name,
      kind: r.kind as WorkerJobKind,
      targetFunction: r.target_function,
      language: r.language as SupportedLanguage,
      status: r.status as WorkerJobStatus,
      assignedWorkerId: r.assigned_worker_id,
      assignedWorkerName: r.assigned_worker_name,
      requiredCapabilities: JediStore.safeJsonParse<WorkerCapabilityId[]>(r.required_capabilities_json, []),
      payloadSummary: r.payload_summary,
      stagingUrl: r.staging_url ?? undefined,
      createdAt: r.created_at,
      startedAt: r.started_at,
      finishedAt: r.finished_at,
      result: r.result_json
        ? JediStore.safeJsonParse<WorkerJobResult | undefined>(r.result_json, undefined)
        : undefined,
      error: r.error,
    };
  }

  getWorkerJobWithPayload(jobId: string): {
    job: WorkerJobRecord;
    executionPayload: Record<string, unknown>;
  } | null {
    const row = this.db
      .prepare(`SELECT * FROM worker_jobs WHERE id = ?`)
      .get(jobId) as Parameters<JediStore['rowToWorkerJob']>[0] & { payload_json: string } | undefined;
    if (!row) return null;
    return {
      job: this.rowToWorkerJob(row),
      executionPayload: JediStore.safeJsonParse<Record<string, unknown>>(row.payload_json, {}),
    };
  }

  pruneOrphanArtifacts(graceAgeMs = 24 * 60 * 60_000): { deletedCount: number; freedBytes: number } {
    const cutoffIso = new Date(Date.now() - Math.max(0, graceAgeMs)).toISOString();
    const candidates = this.db
      .prepare(`SELECT id, disk_path, size_bytes FROM binary_artifacts WHERE created_at <= ?`)
      .all(cutoffIso) as Array<{ id: string; disk_path: string; size_bytes: number }>;

    if (candidates.length === 0) return { deletedCount: 0, freedBytes: 0 };

    const referencedIds = new Set<string>();
    const atlasRows = this.db
      .prepare(`SELECT binary_artifact_id FROM atlas_projects WHERE binary_artifact_id IS NOT NULL`)
      .all() as Array<{ binary_artifact_id: string }>;
    for (const r of atlasRows) {
      if (r.binary_artifact_id) referencedIds.add(r.binary_artifact_id.trim());
    }

    for (const spec of [
      { table: 'audit_runs', col: 'payload_json' },
      { table: 'atlas_projects', col: 'payload_json' },
      { table: 'worker_jobs', col: 'payload_json' },
    ] as const) {
      const rows = this.db
        .prepare(`SELECT ${spec.col} AS json FROM ${spec.table} WHERE ${spec.col} IS NOT NULL`)
        .all() as Array<{ json: string }>;
      for (const r of rows) {
        try {
          JediStore.collectArtifactRefs(JSON.parse(r.json), referencedIds);
        } catch {
          // ignore malformed historical row
        }
      }
    }

    let deletedCount = 0;
    let freedBytes = 0;
    for (const art of candidates) {
      if (referencedIds.has(art.id)) continue;

      const resolved = path.resolve(art.disk_path);
      if (resolved.startsWith(this.artifactsDir + path.sep)) {
        fs.rmSync(resolved, { force: true });
      }
      this.db.prepare(`DELETE FROM binary_artifacts WHERE id = ?`).run(art.id);
      deletedCount += 1;
      freedBytes += art.size_bytes;
    }

    return { deletedCount, freedBytes };
  }

  reclaimStaleWorkerJobs(
    staleHeartbeatMs = 120_000,
    hardLeaseMs = Math.max(60_000, Number(process.env.JEDI_WORKER_JOB_LEASE_MS) || 30 * 60_000),
  ): number {
    const nowMs = Date.now();
    const hardCutoffIso = new Date(nowMs - hardLeaseMs).toISOString();
    const heartbeatCutoffIso = new Date(nowMs - staleHeartbeatMs).toISOString();

    this.db.exec('BEGIN IMMEDIATE');
    try {
      const stale = this.db
        .prepare(
          `SELECT j.id, j.assigned_worker_id
           FROM worker_jobs j
           LEFT JOIN worker_nodes w ON w.id = j.assigned_worker_id
           WHERE j.status = 'running'
             AND (
               j.started_at IS NULL
               OR j.started_at < ?
               OR w.id IS NULL
               OR w.last_heartbeat_at < ?
             )`,
        )
        .all(hardCutoffIso, heartbeatCutoffIso) as Array<{ id: string; assigned_worker_id: string | null }>;

      for (const row of stale) {
        this.db
          .prepare(
            `UPDATE worker_jobs
             SET status = 'queued', assigned_worker_id = NULL, assigned_worker_name = NULL, started_at = NULL
             WHERE id = ? AND status = 'running'`,
          )
          .run(row.id);
        if (row.assigned_worker_id) {
          this.db
            .prepare(`UPDATE worker_nodes SET active_job_id = NULL WHERE id = ? AND active_job_id = ?`)
            .run(row.assigned_worker_id, row.id);
        }
      }

      this.db.exec('COMMIT');
      return stale.length;
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  listWorkerJobs(auditId?: string, limit = 80): WorkerJobRecord[] {
    const cap = Math.max(1, Math.min(limit, 200));
    const rows = auditId
      ? (this.db
          .prepare(`SELECT * FROM worker_jobs WHERE audit_id = ? ORDER BY created_at DESC LIMIT ?`)
          .all(auditId, cap) as Array<Parameters<JediStore['rowToWorkerJob']>[0]>)
      : (this.db
          .prepare(`SELECT * FROM worker_jobs ORDER BY created_at DESC LIMIT ?`)
          .all(cap) as Array<Parameters<JediStore['rowToWorkerJob']>[0]>);
    return rows.map((r) => this.rowToWorkerJob(r));
  }

  claimNextWorkerJob(
    workerId: string,
    workerName: string,
    capabilities: WorkerCapabilityId[],
  ): { job: WorkerJobRecord; executionPayload: Record<string, unknown> } | null {
    this.reclaimStaleWorkerJobs();
    const capSet = new Set(capabilities);
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const node = this.db
        .prepare(`SELECT id FROM worker_nodes WHERE id = ?`)
        .get(workerId) as { id?: string } | undefined;
      if (!node?.id) {
        this.db.exec('COMMIT');
        return null;
      }
      let match: (Parameters<JediStore['rowToWorkerJob']>[0] & { payload_json: string }) | undefined;
      const pageSize = 50;
      let offset = 0;
      while (!match) {
        const queued = this.db
          .prepare(`SELECT * FROM worker_jobs WHERE status = 'queued' ORDER BY created_at ASC LIMIT ? OFFSET ?`)
          .all(pageSize, offset) as Array<Parameters<JediStore['rowToWorkerJob']>[0] & { payload_json: string }>;
        if (queued.length === 0) break;
        match = queued.find((row) => {
          const reqs = JediStore.safeJsonParse<WorkerCapabilityId[] | null>(row.required_capabilities_json, null);
          return Array.isArray(reqs) && reqs.every((c) => capSet.has(c));
        });
        if (queued.length < pageSize) break;
        offset += pageSize;
      }

      if (!match) {
        this.db.exec('COMMIT');
        return null;
      }

      const now = new Date().toISOString();
      this.db
        .prepare(
          `UPDATE worker_jobs
           SET status = 'running', assigned_worker_id = ?, assigned_worker_name = ?, started_at = ?
           WHERE id = ? AND status = 'queued'`,
        )
        .run(workerId, workerName, now, match.id);

      this.db
        .prepare(`UPDATE worker_nodes SET active_job_id = ?, last_heartbeat_at = ? WHERE id = ?`)
        .run(match.id, now, workerId);

      this.db.exec('COMMIT');
      const updated = this.getWorkerJobWithPayload(match.id);
      return updated;
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  completeWorkerJob(params: {
    jobId: string;
    workerId: string;
    status: 'completed' | 'failed';
    result?: WorkerJobResult;
    error?: string;
  }): WorkerJobRecord | null {
    if (params.status !== 'completed' && params.status !== 'failed') {
      throw new Error(`Statut de tâche worker invalide: ${String(params.status)}`);
    }
    const serializedResult = params.result ? JSON.stringify(params.result) : null;
    if (serializedResult && Buffer.byteLength(serializedResult, 'utf8') > 4 * 1024 * 1024) {
      throw new Error('Résultat de tâche worker trop volumineux (> 4 Mio).');
    }

    const now = new Date().toISOString();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const existing = this.getWorkerJobWithPayload(params.jobId);
      if (!existing) {
        this.db.exec('COMMIT');
        return null;
      }

      // Enforce worker ownership & running state atomically so stale/other workers cannot overwrite results.
      const scrubbedPayload = { ...existing.executionPayload };
      delete scrubbedPayload.authHeaderValue;

      const updateRes = this.db
        .prepare(
          `UPDATE worker_jobs
           SET status = ?, result_json = ?, error = ?, finished_at = ?, payload_json = ?
           WHERE id = ? AND status = 'running' AND assigned_worker_id = ?`,
        )
        .run(
          params.status,
          serializedResult,
          params.error ? String(params.error).slice(0, 4000) : null,
          now,
          JSON.stringify(scrubbedPayload),
          params.jobId,
          params.workerId,
        );

      if (updateRes.changes === 0) {
        this.db.exec('COMMIT');
        return null;
      }

      this.db
        .prepare(
          `UPDATE worker_nodes SET active_job_id = NULL, last_heartbeat_at = ? WHERE id = ? AND active_job_id = ?`,
        )
        .run(now, params.workerId, params.jobId);

      this.db.exec('COMMIT');
      return this.getWorkerJobWithPayload(params.jobId)?.job ?? null;
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  cancelWorkerJob(jobId: string): WorkerJobRecord | null {
    const now = new Date().toISOString();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const existing = this.getWorkerJobWithPayload(jobId)?.job ?? null;
      if (!existing) {
        this.db.exec('COMMIT');
        return null;
      }
      if (existing.status !== 'queued' && existing.status !== 'running') {
        this.db.exec('COMMIT');
        return existing;
      }
      this.db
        .prepare(
          `UPDATE worker_jobs
           SET status = 'cancelled', error = ?, finished_at = ?
           WHERE id = ? AND status IN ('queued', 'running')`,
        )
        .run('Annulée par l’opérateur.', now, jobId);
      if (existing.assignedWorkerId) {
        this.db
          .prepare(
            `UPDATE worker_nodes SET active_job_id = NULL WHERE id = ? AND active_job_id = ?`,
          )
          .run(existing.assignedWorkerId, jobId);
      }
      this.db.exec('COMMIT');
      return this.getWorkerJobWithPayload(jobId)?.job ?? null;
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  private static parseJsonOrNull<T>(raw: unknown): T | null {
    if (typeof raw !== 'string' || !raw.trim()) return null;
    try {
      return JSON.parse(raw) as T;
    } catch {
      return null;
    }
  }

  private static normalizeEvidenceLevel(raw: unknown): EvidenceLevel {
    return raw === 'E0' || raw === 'E1' || raw === 'E2' || raw === 'E3' || raw === 'E4'
      ? raw
      : 'E1';
  }

  private static normalizeReplayStatus(raw: unknown): EvidenceReplayStatus {
    return raw === 'not_replayed' ||
      raw === 'matched' ||
      raw === 'mismatched' ||
      raw === 'unavailable'
      ? raw
      : 'not_replayed';
  }

  saveMcpEvidence(record: {
    id: string;
    tool: string;
    command: string;
    exitCode: number | null;
    signal: string | null;
    timedOut: boolean;
    networkIsolated: boolean;
    outputSha256: string;
    normalizedOutput: string;
    createdAt: string;
    level?: EvidenceLevel;
    replayStatus?: EvidenceReplayStatus;
    manifest?: EvidenceManifest | null;
    replaySpec?: EvidenceReplaySpec | null;
    replayJustification?: string | null;
    replayedAt?: string | null;
  }): void {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO mcp_evidence (
           id, tool, command, exit_code, signal, timed_out,
           network_isolated, output_sha256, normalized_output, created_at,
           level, replay_status, manifest_json, replay_spec_json,
           replay_justification, replayed_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        record.id,
        record.tool,
        record.command,
        record.exitCode,
        record.signal,
        record.timedOut ? 1 : 0,
        record.networkIsolated ? 1 : 0,
        record.outputSha256,
        record.normalizedOutput,
        record.createdAt,
        record.level ?? 'E1',
        record.replayStatus ?? 'not_replayed',
        record.manifest ? JSON.stringify(record.manifest) : null,
        record.replaySpec ? JSON.stringify(record.replaySpec) : null,
        record.replayJustification ?? null,
        record.replayedAt ?? null,
      );
    // Keep bounded retention of the 500 most recent evidence entries.
    this.db
      .prepare(
        `DELETE FROM mcp_evidence
         WHERE id NOT IN (
           SELECT id FROM mcp_evidence ORDER BY created_at DESC LIMIT 500
         )`,
      )
      .run();
  }

  getMcpEvidence(id: string): StoredMcpEvidenceRecord | null {
    const row = this.db
      .prepare(`SELECT * FROM mcp_evidence WHERE id = ?`)
      .get(id) as
      | {
          id: string;
          tool: string;
          command: string;
          exit_code: number | null;
          signal: string | null;
          timed_out: number;
          network_isolated: number;
          output_sha256: string;
          normalized_output: string;
          created_at: string;
          level?: string | null;
          replay_status?: string | null;
          manifest_json?: string | null;
          replay_spec_json?: string | null;
          replay_justification?: string | null;
          replayed_at?: string | null;
        }
      | undefined;
    if (!row) return null;
    return {
      id: row.id,
      tool: row.tool,
      command: row.command,
      exitCode: row.exit_code,
      signal: row.signal,
      timedOut: Boolean(row.timed_out),
      networkIsolated: Boolean(row.network_isolated),
      outputSha256: row.output_sha256,
      normalizedOutput: row.normalized_output,
      createdAt: row.created_at,
      level: JediStore.normalizeEvidenceLevel(row.level),
      replayStatus: JediStore.normalizeReplayStatus(row.replay_status),
      manifest: JediStore.parseJsonOrNull<EvidenceManifest>(row.manifest_json),
      replaySpec: JediStore.parseJsonOrNull<EvidenceReplaySpec>(row.replay_spec_json),
      replayJustification: row.replay_justification ?? null,
      replayedAt: row.replayed_at ?? null,
    };
  }

  listMcpEvidence(limit = 20): StoredMcpEvidenceSummary[] {
    const cap = Math.max(1, Math.min(limit, 50));
    const rows = this.db
      .prepare(
        `SELECT id, tool, command, exit_code, signal, timed_out,
                network_isolated, output_sha256, created_at,
                level, replay_status, manifest_json,
                replay_justification, replayed_at
         FROM mcp_evidence
         ORDER BY created_at DESC
         LIMIT ?`,
      )
      .all(cap) as Array<{
      id: string;
      tool: string;
      command: string;
      exit_code: number | null;
      signal: string | null;
      timed_out: number;
      network_isolated: number;
      output_sha256: string;
      created_at: string;
      level?: string | null;
      replay_status?: string | null;
      manifest_json?: string | null;
      replay_justification?: string | null;
      replayed_at?: string | null;
    }>;
    return rows.map((row) => ({
      id: row.id,
      tool: row.tool,
      command: row.command,
      exitCode: row.exit_code,
      signal: row.signal,
      timedOut: Boolean(row.timed_out),
      networkIsolated: Boolean(row.network_isolated),
      outputSha256: row.output_sha256,
      createdAt: row.created_at,
      level: JediStore.normalizeEvidenceLevel(row.level),
      replayStatus: JediStore.normalizeReplayStatus(row.replay_status),
      manifest: JediStore.parseJsonOrNull<EvidenceManifest>(row.manifest_json),
      replayJustification: row.replay_justification ?? null,
      replayedAt: row.replayed_at ?? null,
    }));
  }

  createTriageSession(input: {
    id: string;
    targetName: string;
    targetPath?: string | null;
    method: 'A' | 'B' | 'C';
    phase: 'trust_mapping' | 'parallel_analysis' | 'pivoted' | 'closed_clean';
    batchSize: number;
    budgetMinutes: number;
    modelName?: string | null;
    entryPoints?: Array<{ name: string; trustSignal: string; batch?: number }>;
  }): TriageSessionRecord {
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO triage_sessions (
           id, target_name, target_path, method, phase, batch_size, budget_minutes,
           model_name, entry_points_json, covered_zones_json, pivot_history_json,
           started_at, phase_started_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', '[]', ?, ?, ?)`,
      )
      .run(
        input.id,
        input.targetName,
        input.targetPath ?? null,
        input.method,
        input.phase,
        input.batchSize,
        input.budgetMinutes,
        input.modelName ?? null,
        JSON.stringify(input.entryPoints ?? []),
        now,
        now,
        now,
      );
    return this.getTriageSession(input.id)!;
  }

  getTriageSession(id: string): TriageSessionRecord | null {
    const row = this.db
      .prepare(`SELECT * FROM triage_sessions WHERE id = ?`)
      .get(id) as
      | {
          id: string;
          target_name: string;
          target_path: string | null;
          method: 'A' | 'B' | 'C';
          phase: 'trust_mapping' | 'parallel_analysis' | 'pivoted' | 'closed_clean';
          batch_size: number;
          budget_minutes: number;
          model_name: string | null;
          entry_points_json: string;
          covered_zones_json: string;
          sast_evidence_id: string | null;
          sast_summary: string | null;
          sast_findings_count: number | null;
          pivot_history_json: string;
          started_at: string;
          phase_started_at: string;
          updated_at: string;
          closed_at: string | null;
        }
      | undefined;
    if (!row) return null;
    return {
      id: row.id,
      targetName: row.target_name,
      targetPath: row.target_path,
      method: row.method,
      phase: row.phase,
      batchSize: row.batch_size,
      budgetMinutes: row.budget_minutes,
      modelName: row.model_name,
      entryPoints: JediStore.safeJsonParse<Array<{ name: string; trustSignal: string; batch?: number }>>(
        row.entry_points_json,
        [],
      ),
      coveredZones: JediStore.safeJsonParse<string[]>(row.covered_zones_json, []),
      sastEvidenceId: row.sast_evidence_id,
      sastSummary: row.sast_summary,
      sastFindingsCount: row.sast_findings_count,
      pivotHistory: JediStore.safeJsonParse<Array<{ from: string; to: string; reason: string; at: string }>>(
        row.pivot_history_json,
        [],
      ),
      startedAt: row.started_at,
      phaseStartedAt: row.phase_started_at,
      updatedAt: row.updated_at,
      closedAt: row.closed_at,
    };
  }

  updateTriageSession(
    id: string,
    patch: {
      method?: 'A' | 'B' | 'C';
      phase?: 'trust_mapping' | 'parallel_analysis' | 'pivoted' | 'closed_clean';
      budgetMinutes?: number;
      entryPoints?: Array<{ name: string; trustSignal: string; batch?: number }>;
      coveredZones?: string[];
      sastEvidenceId?: string | null;
      sastSummary?: string | null;
      sastFindingsCount?: number | null;
      pivotHistory?: Array<{ from: string; to: string; reason: string; at: string }>;
      phaseStartedAt?: string;
      closedAt?: string | null;
    },
  ): TriageSessionRecord | null {
    const existing = this.getTriageSession(id);
    if (!existing) return null;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `UPDATE triage_sessions
         SET method = ?, phase = ?, budget_minutes = ?,
             entry_points_json = ?, covered_zones_json = ?,
             sast_evidence_id = ?, sast_summary = ?, sast_findings_count = ?,
             pivot_history_json = ?, phase_started_at = ?, updated_at = ?, closed_at = ?
         WHERE id = ?`,
      )
      .run(
        patch.method ?? existing.method,
        patch.phase ?? existing.phase,
        patch.budgetMinutes ?? existing.budgetMinutes,
        JSON.stringify(patch.entryPoints ?? existing.entryPoints),
        JSON.stringify(patch.coveredZones ?? existing.coveredZones),
        patch.sastEvidenceId !== undefined ? patch.sastEvidenceId : existing.sastEvidenceId,
        patch.sastSummary !== undefined ? patch.sastSummary : existing.sastSummary,
        patch.sastFindingsCount !== undefined ? patch.sastFindingsCount : existing.sastFindingsCount,
        JSON.stringify(patch.pivotHistory ?? existing.pivotHistory),
        patch.phaseStartedAt ?? existing.phaseStartedAt,
        now,
        patch.closedAt !== undefined ? patch.closedAt : existing.closedAt,
        id,
      );
    return this.getTriageSession(id);
  }

  addTriageLog(input: {
    id: string;
    sessionId: string;
    method: 'A' | 'B' | 'C';
    phase: string;
    modelName?: string | null;
    zone?: string | null;
    inputSummary: string;
    rawOutcome: string;
    preRagNote?: string | null;
    postRagDelta?: string | null;
    evidenceId?: string | null;
  }): TriageLogRecord {
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO triage_logs (
           id, session_id, method, phase, model_name, zone,
           input_summary, raw_outcome, pre_rag_note, post_rag_delta, evidence_id, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        input.id,
        input.sessionId,
        input.method,
        input.phase,
        input.modelName ?? null,
        input.zone ?? null,
        input.inputSummary.slice(0, 1000),
        input.rawOutcome.slice(0, 2000),
        input.preRagNote ? input.preRagNote.slice(0, 500) : null,
        input.postRagDelta ? input.postRagDelta.slice(0, 500) : null,
        input.evidenceId ?? null,
        now,
      );
    return {
      id: input.id,
      sessionId: input.sessionId,
      method: input.method,
      phase: input.phase,
      modelName: input.modelName ?? null,
      zone: input.zone ?? null,
      inputSummary: input.inputSummary.slice(0, 1000),
      rawOutcome: input.rawOutcome.slice(0, 2000),
      preRagNote: input.preRagNote ? input.preRagNote.slice(0, 500) : null,
      postRagDelta: input.postRagDelta ? input.postRagDelta.slice(0, 500) : null,
      evidenceId: input.evidenceId ?? null,
      createdAt: now,
    };
  }

  listTriageLogs(sessionId: string, limit = 50): TriageLogRecord[] {
    const cap = Math.max(1, Math.min(limit, 200));
    const rows = this.db
      .prepare(`SELECT * FROM triage_logs WHERE session_id = ? ORDER BY created_at ASC LIMIT ?`)
      .all(sessionId, cap) as Array<{
      id: string;
      session_id: string;
      method: 'A' | 'B' | 'C';
      phase: string;
      model_name: string | null;
      zone: string | null;
      input_summary: string;
      raw_outcome: string;
      pre_rag_note: string | null;
      post_rag_delta: string | null;
      evidence_id: string | null;
      created_at: string;
    }>;
    return rows.map((r) => ({
      id: r.id,
      sessionId: r.session_id,
      method: r.method,
      phase: r.phase,
      modelName: r.model_name,
      zone: r.zone,
      inputSummary: r.input_summary,
      rawOutcome: r.raw_outcome,
      preRagNote: r.pre_rag_note,
      postRagDelta: r.post_rag_delta,
      evidenceId: r.evidence_id,
      createdAt: r.created_at,
    }));
  }

  addTriageFpFn(input: {
    id: string;
    kind: 'fp' | 'fn';
    targetName: string;
    pattern: string;
    reason: string;
    playbookId?: string | null;
    playbookVersion?: string | null;
    evidenceId?: string | null;
  }): TriageFpFnRecord {
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO triage_fp_fn (
           id, kind, target_name, pattern, reason, playbook_id, playbook_version, evidence_id, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        input.id,
        input.kind,
        input.targetName.slice(0, 160),
        input.pattern.slice(0, 300),
        input.reason.slice(0, 1000),
        input.playbookId ?? null,
        input.playbookVersion ?? null,
        input.evidenceId ?? null,
        now,
      );
    // Keep bounded retention of the 500 newest entries.
    this.db
      .prepare(
        `DELETE FROM triage_fp_fn
         WHERE id NOT IN (SELECT id FROM triage_fp_fn ORDER BY created_at DESC LIMIT 500)`,
      )
      .run();
    return {
      id: input.id,
      kind: input.kind,
      targetName: input.targetName.slice(0, 160),
      pattern: input.pattern.slice(0, 300),
      reason: input.reason.slice(0, 1000),
      playbookId: input.playbookId ?? null,
      playbookVersion: input.playbookVersion ?? null,
      evidenceId: input.evidenceId ?? null,
      createdAt: now,
    };
  }

  listTriageFpFn(options: { kind?: 'fp' | 'fn'; query?: string; limit?: number } = {}): TriageFpFnRecord[] {
    const cap = Math.max(1, Math.min(options.limit ?? 20, 100));
    const clauses: string[] = [];
    const params: Array<string | number> = [];
    if (options.kind) {
      clauses.push('kind = ?');
      params.push(options.kind);
    }
    const q = (options.query ?? '').trim();
    if (q) {
      clauses.push('(pattern LIKE ? OR reason LIKE ? OR target_name LIKE ?)');
      const like = `%${q}%`;
      params.push(like, like, like);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    params.push(cap);
    const rows = this.db
      .prepare(`SELECT * FROM triage_fp_fn ${where} ORDER BY created_at DESC LIMIT ?`)
      .all(...params) as Array<{
      id: string;
      kind: 'fp' | 'fn';
      target_name: string;
      pattern: string;
      reason: string;
      playbook_id: string | null;
      playbook_version: string | null;
      evidence_id: string | null;
      created_at: string;
    }>;
    return rows.map((r) => ({
      id: r.id,
      kind: r.kind,
      targetName: r.target_name,
      pattern: r.pattern,
      reason: r.reason,
      playbookId: r.playbook_id,
      playbookVersion: r.playbook_version,
      evidenceId: r.evidence_id,
      createdAt: r.created_at,
    }));
  }

  saveTriageCleanClosure(input: {
    id: string;
    sessionId: string;
    targetName: string;
    targetPath?: string | null;
    methodsUsed: string[];
    coveredZones: string[];
    sastEvidenceId: string;
    sastFindingsCount: number;
    sastDisposition: string;
    humanReviewPoints: string[];
    unknowns: string[];
    coverage: TriageCoverage;
    budgetSpent: TriageBudgetSpent;
    notes?: string | null;
    exportPath?: string | null;
  }): TriageCleanClosureRecord {
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO triage_clean_closures (
           id, session_id, target_name, target_path, methods_used_json, covered_zones_json,
           sast_evidence_id, sast_findings_count, sast_disposition, human_review_points_json,
           unknowns_json, coverage_json, budget_spent_json,
           notes, export_path, closed_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        input.id,
        input.sessionId,
        input.targetName,
        input.targetPath ?? null,
        JSON.stringify(input.methodsUsed),
        JSON.stringify(input.coveredZones),
        input.sastEvidenceId,
        input.sastFindingsCount,
        input.sastDisposition,
        JSON.stringify(input.humanReviewPoints),
        JSON.stringify(input.unknowns),
        JSON.stringify(input.coverage),
        JSON.stringify(input.budgetSpent),
        input.notes ?? null,
        input.exportPath ?? null,
        now,
      );
    return {
      id: input.id,
      sessionId: input.sessionId,
      targetName: input.targetName,
      targetPath: input.targetPath ?? null,
      methodsUsed: input.methodsUsed,
      coveredZones: input.coveredZones,
      sastEvidenceId: input.sastEvidenceId,
      sastFindingsCount: input.sastFindingsCount,
      sastDisposition: input.sastDisposition,
      humanReviewPoints: input.humanReviewPoints,
      unknowns: input.unknowns,
      coverage: input.coverage,
      budgetSpent: input.budgetSpent,
      notes: input.notes ?? null,
      exportPath: input.exportPath ?? null,
      closedAt: now,
    };
  }

  listTriageCleanClosures(options: { targetName?: string; limit?: number } = {}): TriageCleanClosureRecord[] {
    const cap = Math.max(1, Math.min(options.limit ?? 20, 100));
    const t = (options.targetName ?? '').trim();
    const rows = (
      t
        ? this.db
            .prepare(
              `SELECT * FROM triage_clean_closures WHERE target_name LIKE ? ORDER BY closed_at DESC LIMIT ?`,
            )
            .all(`%${t}%`, cap)
        : this.db
            .prepare(`SELECT * FROM triage_clean_closures ORDER BY closed_at DESC LIMIT ?`)
            .all(cap)
    ) as Array<{
      id: string;
      session_id: string;
      target_name: string;
      target_path: string | null;
      methods_used_json: string;
      covered_zones_json: string;
      sast_evidence_id: string;
      sast_findings_count: number;
      sast_disposition: string;
      human_review_points_json: string;
      unknowns_json?: string | null;
      coverage_json?: string | null;
      budget_spent_json?: string | null;
      notes: string | null;
      export_path: string | null;
      closed_at: string;
    }>;
    return rows.map((r) => ({
      id: r.id,
      sessionId: r.session_id,
      targetName: r.target_name,
      targetPath: r.target_path,
      methodsUsed: JediStore.safeJsonParse<string[]>(r.methods_used_json, []),
      coveredZones: JediStore.safeJsonParse<string[]>(r.covered_zones_json, []),
      sastEvidenceId: r.sast_evidence_id,
      sastFindingsCount: r.sast_findings_count,
      sastDisposition: r.sast_disposition,
      humanReviewPoints: JediStore.safeJsonParse<string[]>(r.human_review_points_json, []),
      unknowns: JediStore.decodeUnknowns(r.unknowns_json),
      coverage: JediStore.decodeCoverage(r.coverage_json),
      budgetSpent: JediStore.decodeBudgetSpent(r.budget_spent_json),
      notes: r.notes,
      exportPath: r.export_path,
      closedAt: r.closed_at,
    }));
  }

  private static decodeUnknowns(raw: string | null | undefined): string[] {
    const parsed = JediStore.safeJsonParse<unknown>(raw, null);
    if (!Array.isArray(parsed)) return ['non déclarés'];
    const out = parsed
      .filter((item): item is string => typeof item === 'string')
      .map((item) => item.trim())
      .filter(Boolean);
    return out.length > 0 ? out : ['non déclarés'];
  }

  private static decodeCoverage(raw: string | null | undefined): TriageCoverage {
    const parsed = JediStore.safeJsonParse<Record<string, unknown> | null>(raw, null);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { functionsCovered: 0, method: 'non mesurée' };
    }
    const functionsCovered =
      typeof parsed.functionsCovered === 'number' && Number.isFinite(parsed.functionsCovered)
        ? Math.max(0, parsed.functionsCovered)
        : 0;
    const method =
      typeof parsed.method === 'string' && parsed.method.trim()
        ? parsed.method.slice(0, 160)
        : 'non mesurée';
    const out: TriageCoverage = { functionsCovered, method };
    if (
      typeof parsed.blocksCovered === 'number' &&
      Number.isFinite(parsed.blocksCovered) &&
      parsed.blocksCovered >= 0
    ) {
      out.blocksCovered = parsed.blocksCovered;
    }
    if (
      typeof parsed.branchesPct === 'number' &&
      Number.isFinite(parsed.branchesPct) &&
      parsed.branchesPct >= 0 &&
      parsed.branchesPct <= 100
    ) {
      out.branchesPct = parsed.branchesPct;
    }
    return out;
  }

  private static decodeBudgetSpent(raw: string | null | undefined): TriageBudgetSpent {
    const parsed = JediStore.safeJsonParse<Record<string, unknown> | null>(raw, null);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { minutes: 0 };
    }
    const minutes =
      typeof parsed.minutes === 'number' && Number.isFinite(parsed.minutes)
        ? Math.max(0, parsed.minutes)
        : 0;
    const out: TriageBudgetSpent = { minutes };
    if (
      typeof parsed.executions === 'number' &&
      Number.isFinite(parsed.executions) &&
      parsed.executions >= 0
    ) {
      out.executions = parsed.executions;
    }
    if (
      typeof parsed.symbolicQueries === 'number' &&
      Number.isFinite(parsed.symbolicQueries) &&
      parsed.symbolicQueries >= 0
    ) {
      out.symbolicQueries = parsed.symbolicQueries;
    }
    return out;
  }

  close(): void {
    this.db.close();
  }
}

export interface TriageSessionRecord {
  id: string;
  targetName: string;
  targetPath: string | null;
  method: 'A' | 'B' | 'C';
  phase: 'trust_mapping' | 'parallel_analysis' | 'pivoted' | 'closed_clean';
  batchSize: number;
  budgetMinutes: number;
  modelName: string | null;
  entryPoints: Array<{ name: string; trustSignal: string; batch?: number }>;
  coveredZones: string[];
  sastEvidenceId: string | null;
  sastSummary: string | null;
  sastFindingsCount: number | null;
  pivotHistory: Array<{ from: string; to: string; reason: string; at: string }>;
  startedAt: string;
  phaseStartedAt: string;
  updatedAt: string;
  closedAt: string | null;
}

export interface TriageLogRecord {
  id: string;
  sessionId: string;
  method: 'A' | 'B' | 'C';
  phase: string;
  modelName: string | null;
  zone: string | null;
  inputSummary: string;
  rawOutcome: string;
  preRagNote: string | null;
  postRagDelta: string | null;
  evidenceId: string | null;
  createdAt: string;
}

export interface TriageFpFnRecord {
  id: string;
  kind: 'fp' | 'fn';
  targetName: string;
  pattern: string;
  reason: string;
  playbookId: string | null;
  playbookVersion: string | null;
  evidenceId: string | null;
  createdAt: string;
}

export interface TriageCoverage {
  functionsCovered: number;
  blocksCovered?: number;
  branchesPct?: number;
  method: string;
}

export interface TriageBudgetSpent {
  minutes: number;
  executions?: number;
  symbolicQueries?: number;
}

export interface TriageCleanClosureRecord {
  id: string;
  sessionId: string;
  targetName: string;
  targetPath: string | null;
  methodsUsed: string[];
  coveredZones: string[];
  sastEvidenceId: string;
  sastFindingsCount: number;
  sastDisposition: string;
  humanReviewPoints: string[];
  unknowns: string[];
  coverage: TriageCoverage;
  budgetSpent: TriageBudgetSpent;
  notes: string | null;
  exportPath: string | null;
  closedAt: string;
}

let defaultStore: JediStore | null = null;

export function getJediStore(): JediStore {
  if (!defaultStore) {
    defaultStore = new JediStore();
  }
  return defaultStore;
}
