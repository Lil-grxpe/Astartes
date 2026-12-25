/**
 * Évaluation hors-ligne de la récupération des skills (sans LLM, sans réseau).
 *
 * Ouvre la base locale (JEDI_STORE_DIR ou .jedi-store/jedi.sqlite), charge le
 * jeu de requêtes curaté (bench/skill-queries.real.json : requêtes pertinentes
 * + requêtes hors-sujet), calcule Recall@K, MRR@K et le taux de faux
 * déclenchement pour les modes bm25, frontmatter, names et hybride, écrit
 * artifacts/skill-retrieval-report.json et affiche un tableau avec la décision
 * « garder le catalogue frontmatter comme défaut » (Recall@3 >= 0.90).
 * Si la base ne contient aucun skill, la limitation est affichée clairement et
 * une évaluation de secours en lecture seule sur les bundles Markdown locaux
 * peut être utilisée (source=auto).
 */

import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { formatMarkdownTable, formatMetric } from '../server/benchmarkMetrics.ts';
import { getReKnowledgeBase, ReKnowledgeBase, type CyberSkillCatalogItem } from '../server/reKnowledgeBase.ts';
import {
  falseTriggerRate,
  mrrAtK,
  qualifiesAsHit,
  rankSkillsForQuery,
  recallAtK,
  type OffTopicCase,
  type RankableSkill,
  type SkillRankingMode,
} from '../server/skillRetrievalEval.ts';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const MODES: SkillRankingMode[] = ['bm25', 'frontmatter', 'names', 'hybride'];
const DECISION_CRITERION = 0.9;

interface SeedQuery {
  id: string;
  task: string;
  context?: string;
  expectedSkills: string[];
  notes?: string;
}

interface SeedFile {
  curation?: unknown;
  queries: SeedQuery[];
}

interface BundleSkill {
  name: string;
  subdomain: string;
  description: string;
  body: string;
  source: string;
}

interface QueryResult {
  queryId: string;
  recallAtK: number;
  mrrAtK: number;
  recallAtKMrr: number;
  firstRelevantRank: number | null;
  topK: string[];
  rankedCount: number;
}

interface OffTopicResult {
  queryId: string;
  triggered: boolean;
  topK: string[];
  rankedCount: number;
}

interface ModeAggregate {
  recallAtK: number | null;
  mrrAtK: number | null;
  recallAtKMrr: number | null;
  falseTriggerRate: number | null;
  perQuery: QueryResult[];
  offTopic: OffTopicResult[];
}

function round(value: number, digits = 4): number {
  const factor = 10 ** digits;
  return Math.round(value * factor) / factor;
}

function mean(values: number[]): number {
  if (values.length === 0) return 0;
  return values.reduce((acc, v) => acc + v, 0) / values.length;
}

function parseArgs(argv: string[]): {
  queriesFile: string;
  outFile: string;
  source: 'auto' | 'db' | 'bundles';
  kRecall: number;
  kMrr: number;
} {
  let queriesFile = path.join(ROOT, 'bench', 'skill-queries.real.json');
  let outFile = path.join(ROOT, 'artifacts', 'skill-retrieval-report.json');
  let source: 'auto' | 'db' | 'bundles' = 'auto';
  let kRecall = 3;
  let kMrr = 10;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const next = (): string => {
      const value = argv[++i];
      if (value === undefined) throw new Error(`Valeur manquante pour ${arg}`);
      return value;
    };
    if (arg === '--queries') {
      const value = next();
      queriesFile = path.isAbsolute(value) ? value : path.resolve(process.cwd(), value);
    } else if (arg === '--out') {
      const value = next();
      outFile = path.isAbsolute(value) ? value : path.resolve(process.cwd(), value);
    } else if (arg === '--source') {
      const value = next();
      if (value !== 'auto' && value !== 'db' && value !== 'bundles') {
        throw new Error('--source doit valoir auto, db ou bundles');
      }
      source = value;
    } else if (arg === '--k-recall') {
      const parsed = Number.parseInt(next(), 10);
      if (!Number.isFinite(parsed) || parsed < 1) throw new Error('--k-recall doit être >= 1');
      kRecall = Math.min(parsed, 100);
    } else if (arg === '--k-mrr') {
      const parsed = Number.parseInt(next(), 10);
      if (!Number.isFinite(parsed) || parsed < 1) throw new Error('--k-mrr doit être >= 1');
      kMrr = Math.min(parsed, 100);
    } else if (arg === '--help' || arg === '-h') {
      console.log(
        'Usage: npm run bench:skills -- [--queries file] [--out file] [--source auto|db|bundles] [--k-recall 3] [--k-mrr 10]',
      );
      process.exit(0);
    } else {
      throw new Error(`Option inconnue: ${arg}`);
    }
  }
  return { queriesFile, outFile, source, kRecall, kMrr };
}

/** Parse les bundles Markdown exportés (lecture seule, sans modifier .jedi-store). */
async function loadBundleSkills(bundleDir: string): Promise<{ skills: BundleSkill[]; files: string[]; warnings: string[] }> {
  const warnings: string[] = [];
  let fileNames: string[];
  try {
    fileNames = (await fs.readdir(bundleDir)).filter((f) => f.endsWith('.md') && f !== 'index.md').sort();
  } catch (err: unknown) {
    warnings.push(`Bundles illisibles (${bundleDir}): ${err instanceof Error ? err.message : String(err)}`);
    return { skills: [], files: [], warnings };
  }
  const skills: BundleSkill[] = [];
  const files: string[] = [];
  for (const fileName of fileNames) {
    let text: string;
    try {
      text = await fs.readFile(path.join(bundleDir, fileName), 'utf8');
    } catch (err: unknown) {
      warnings.push(`Bundle ${fileName} illisible: ${err instanceof Error ? err.message : String(err)}`);
      continue;
    }
    const blocks = text.split(/^=== skill: /m).slice(1);
    let parsedInFile = 0;
    for (const block of blocks) {
      const lines = block.split(/\r?\n/);
      const header = lines[0]?.match(/^(.+?)\s*\|\s*subdomain:\s*([^|]+?)(?:\s*\|\s*license:\s*(.*))?$/);
      if (!header) continue;
      const name = header[1].trim();
      const subdomain = header[2].trim();
      let source = `${fileName}`;
      let sourceIndex = -1;
      let description = '';
      for (let i = 1; i < lines.length; i++) {
        const line = lines[i];
        if (line.startsWith('source:')) {
          source = line.slice('source:'.length).trim();
          sourceIndex = i;
        }
        const descMatch = line.match(/^Quand l[’']utiliser\s*:\s*(.*)$/);
        if (descMatch) {
          description = descMatch[1].trim();
          if (!description) {
            const parts: string[] = [];
            for (let j = i + 1; j < lines.length && lines[j].trim() !== ''; j++) parts.push(lines[j].trim());
            description = parts.join(' ');
          }
          if (sourceIndex < 0) sourceIndex = i;
        }
      }
      const bodyStart = sourceIndex >= 0 ? sourceIndex + 1 : 1;
      const body = lines.slice(bodyStart).join('\n').trim();
      if (!name || body.length === 0) continue;
      skills.push({
        name,
        subdomain,
        description,
        body,
        source,
      });
      parsedInFile++;
    }
    if (parsedInFile > 0) files.push(fileName);
  }
  return { skills, files, warnings };
}

async function main(): Promise<void> {
  let options;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (err: unknown) {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  }
  const { queriesFile, outFile, source, kRecall, kMrr } = options;
  const limitations: string[] = [];
  const addLimitation = (message: string): void => {
    if (!limitations.includes(message)) limitations.push(message);
  };

  let seed: SeedFile;
  try {
    seed = JSON.parse(await fs.readFile(queriesFile, 'utf8')) as SeedFile;
    if (!Array.isArray(seed?.queries)) throw new Error('champ "queries" absent ou invalide');
  } catch (err: unknown) {
    console.error(`Requêtes illisibles (${queriesFile}): ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
  const queries = seed.queries.filter(
    (q) => q && typeof q.id === 'string' && typeof q.task === 'string' && Array.isArray(q.expectedSkills),
  );
  if (queries.length !== seed.queries.length) {
    addLimitation(`${seed.queries.length - queries.length} requête(s) ignorée(s) car champs id/task/expectedSkills invalides.`);
  }
  const relevantQueries = queries.filter((q) => q.expectedSkills.length > 0);
  const offTopicQueries = queries.filter((q) => q.expectedSkills.length === 0);
  if (queries.length === 0) addLimitation('Aucune requête exploitable : métriques non calculables.');
  if (relevantQueries.length === 0) addLimitation('Aucune requête pertinente (expectedSkills non vide) : Recall@K et MRR@K non calculables.');
  if (offTopicQueries.length === 0) addLimitation('Aucune requête hors-sujet (expectedSkills vide) : taux de faux déclenchement non calculable.');

  const storeDirRaw = process.env.JEDI_STORE_DIR || path.join(ROOT, '.jedi-store');
  const storeDir = path.resolve(storeDirRaw);
  const bundlesDir = path.join(storeDir, 'skill-bundles');

  let effectiveSource: 'db' | 'bundles-fallback' | 'bundles' | 'none' = 'none';
  let kb: ReKnowledgeBase | null = null;
  let tempKb: ReKnowledgeBase | null = null;
  let tempDir: string | null = null;
  let dbSkillCount = 0;
  let bundleSkillCount = 0;
  let catalogTruncated = false;
  let skills: RankableSkill[] = [];
  let bundleFiles: string[] = [];

  try {
    if (source === 'db' || source === 'auto') {
      try {
        const localKb = getReKnowledgeBase();
        const catalog = localKb.listCyberSkills({ limit: 300 });
        dbSkillCount = catalog.totalSkills;
        catalogTruncated = catalog.truncated;
        if (dbSkillCount > 0) {
          kb = localKb;
          effectiveSource = 'db';
          skills = catalog.skills.map(toRankableSkill);
          if (catalog.truncated) {
            addLimitation(
              `Catalogue tronqué : ${catalog.skills.length} skills évalués sur ${dbSkillCount} indexés (plafond de listCyberSkills).`,
            );
          }
        } else {
          addLimitation(
            `La base locale (${path.join(storeDir, 'jedi.sqlite')}) ne contient aucun skill de catégorie "cyber-skill" (listCyberSkills.totalSkills=0).`,
          );
        }
      } catch (err: unknown) {
        addLimitation(`Ouverture/catalogue de la base locale impossible: ${err instanceof Error ? err.message : String(err)}`);
      }
    }

    if ((effectiveSource === 'none' && source !== 'db') || source === 'bundles') {
      const bundles = await loadBundleSkills(bundlesDir);
      for (const warning of bundles.warnings) addLimitation(warning);
      bundleFiles = bundles.files;
      bundleSkillCount = bundles.skills.length;
      if (bundleSkillCount > 0) {
        tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-skill-eval-'));
        tempKb = new ReKnowledgeBase(path.join(tempDir, 'eval-skills.sqlite'));
        for (const bundleSkill of bundles.skills) {
          tempKb.upsertEntry({
            id: `skill-${bundleSkill.name}`,
            title: bundleSkill.name,
            category: 'cyber-skill',
            tags: [bundleSkill.subdomain, 'cyber-skill'],
            source: bundleSkill.source,
            body: bundleSkill.body.slice(0, 16_000),
          });
        }
        kb = tempKb;
        effectiveSource = source === 'bundles' ? 'bundles' : 'bundles-fallback';
        skills = bundles.skills.map((s) => ({
          name: s.name,
          description: s.description,
          tags: [s.subdomain, 'cyber-skill'],
          subdomain: s.subdomain,
        }));
        if (source !== 'bundles') {
          addLimitation(
            `Évaluation de secours en lecture seule sur ${bundleSkillCount} skills extraits de ${bundles.files.length} bundles Markdown (${path.relative(ROOT, bundlesDir)}), car la base SQLite ne contient aucun skill. Les tags des skills de secours sont réduits au sous-domaine.`,
          );
        } else {
          addLimitation('Source forcée bundles : tags réduits au sous-domaine, corps tronqué à 16 000 caractères pour l’index BM25 temporaire.');
        }
      }
    }

    if (effectiveSource === 'none') {
      addLimitation(
        `Aucun skill disponible dans la base ni dans les bundles (${bundlesDir}) : Recall@K et MRR@K non calculables.`,
      );
    }

    addLimitation(
      'Jeu de requêtes « à réviser par un humain » (champ curation) : 30 requêtes pertinentes + 5 hors-sujet rédigées à partir du catalogue réel ; les attendus sont subjectifs et l’échantillon reste trop petit pour une conclusion statistique.',
    );
    addLimitation(
      'Requêtes en français face à un catalogue majoritairement en anglais : les modes lexicaux (frontmatter, names) ne peuvent pas rapprocher les traductions (mémoire/memory, journaux/logs) et sont donc pénalisés par construction.',
    );
    addLimitation(
      'ReKnowledgeBase.search plafonne à 12 résultats : suffisant pour Recall@3 et MRR@10, mais le classement au-delà de la 12e position est complété par score BM25 nul (ordre alphabétique).',
    );

    const modes: Record<SkillRankingMode, ModeAggregate> = {
      bm25: { recallAtK: null, mrrAtK: null, recallAtKMrr: null, falseTriggerRate: null, perQuery: [], offTopic: [] },
      frontmatter: { recallAtK: null, mrrAtK: null, recallAtKMrr: null, falseTriggerRate: null, perQuery: [], offTopic: [] },
      names: { recallAtK: null, mrrAtK: null, recallAtKMrr: null, falseTriggerRate: null, perQuery: [], offTopic: [] },
      hybride: { recallAtK: null, mrrAtK: null, recallAtKMrr: null, falseTriggerRate: null, perQuery: [], offTopic: [] },
    };
    const offTopicCases: Record<SkillRankingMode, OffTopicCase[]> = {
      bm25: [],
      frontmatter: [],
      names: [],
      hybride: [],
    };

    if (effectiveSource !== 'none' && kb && skills.length > 0 && queries.length > 0) {
      let searchFailureLogged = false;
      for (const query of queries) {
        const queryText = [query.task, query.context ?? ''].join(' ').trim();
        const expected = Array.isArray(query.expectedSkills) ? query.expectedSkills : [];
        let bm25Scores = new Map<string, number>();
        try {
          const hits = kb.search({ query: queryText, category: 'cyber-skill', limit: 12 });
          for (const hit of hits) {
            const baseId = hit.id.startsWith('skill-') ? hit.id.slice('skill-'.length) : hit.id;
            const name = baseId.split('#')[0];
            const relevance = -Number(hit.score || 0);
            const previous = bm25Scores.get(name);
            if (previous === undefined || relevance > previous) bm25Scores.set(name, relevance);
          }
        } catch (err: unknown) {
          if (!searchFailureLogged) {
            addLimitation(`Recherche BM25 en échec sur la requête ${query.id}: ${err instanceof Error ? err.message : String(err)}`);
            searchFailureLogged = true;
          }
        }
        const enriched = skills.map((skill) => ({ ...skill, bm25Score: bm25Scores.get(skill.name) ?? 0 }));
        for (const mode of MODES) {
          const ranked = rankSkillsForQuery(queryText, enriched, mode);
          const rankedNames = ranked.map((s) => s.name);
          if (expected.length === 0) {
            offTopicCases[mode].push({ query: queryText, ranked });
            modes[mode].offTopic.push({
              queryId: query.id,
              triggered: qualifiesAsHit(queryText, ranked, mode),
              topK: rankedNames.slice(0, kRecall),
              rankedCount: rankedNames.length,
            });
            continue;
          }
          const recall = recallAtK(rankedNames, expected, kRecall);
          const rr = mrrAtK(rankedNames, expected, kMrr);
          const recallAtMrr = recallAtK(rankedNames, expected, kMrr);
          let firstRelevantRank: number | null = null;
          const wanted = new Set(expected.map((name) => String(name).trim().toLowerCase()));
          for (let i = 0; i < Math.min(kMrr, rankedNames.length); i++) {
            if (wanted.has(rankedNames[i].trim().toLowerCase())) {
              firstRelevantRank = i + 1;
              break;
            }
          }
          modes[mode].perQuery.push({
            queryId: query.id,
            recallAtK: round(recall),
            mrrAtK: round(rr),
            recallAtKMrr: round(recallAtMrr),
            firstRelevantRank,
            topK: rankedNames.slice(0, kRecall),
            rankedCount: rankedNames.length,
          });
        }
      }
      for (const mode of MODES) {
        const perQuery = modes[mode].perQuery;
        if (perQuery.length > 0) {
          modes[mode].recallAtK = round(mean(perQuery.map((r) => r.recallAtK)));
          modes[mode].mrrAtK = round(mean(perQuery.map((r) => r.mrrAtK)));
          modes[mode].recallAtKMrr = round(mean(perQuery.map((r) => r.recallAtKMrr)));
        }
        const rate = falseTriggerRate(offTopicCases[mode], mode);
        modes[mode].falseTriggerRate = rate === null ? null : round(rate);
      }
    }

    const frontmatterRecall = modes.frontmatter.recallAtK;
    const keepFrontmatter = frontmatterRecall !== null && frontmatterRecall >= DECISION_CRITERION;
    const decisionLabel = keepFrontmatter
      ? 'DÉCISION : garder le catalogue frontmatter comme défaut'
      : 'DÉCISION : ne pas garder';

    const generatedAt = new Date().toISOString();
    const report = {
      generatedAt,
      curation: seed.curation ?? null,
      limitations,
      corpus: {
        requestedSource: source,
        effectiveSource,
        storeDir,
        dbSkillCount,
        bundleSkillCount,
        bundleFiles,
        evaluatedSkills: skills.length,
        catalogTruncated,
        mode: 'offline sans LLM ni réseau',
      },
      queries: {
        file: path.relative(ROOT, queriesFile),
        declared: seed.queries.length,
        evaluated: effectiveSource === 'none' ? 0 : queries.length,
        relevant: relevantQueries.length,
        offTopic: offTopicQueries.length,
      },
      evaluation: {
        kRecall,
        kMrr,
        metrics: ['Recall@K', 'MRR@K', 'Recall@KMrr', 'Taux de faux déclenchement'],
        falseTriggerRule:
          'Requête hors-sujet comptée si au moins 1 hit : bm25 = score FTS > 0 ; frontmatter/names = au moins 2 termes distincts en commun ; hybride = hit bm25 ou 2 termes frontmatter.',
      },
      decision: {
        criterion: `frontmatter Recall@${kRecall} >= ${DECISION_CRITERION.toFixed(2)}`,
        frontmatterRecallAtK: frontmatterRecall,
        keepFrontmatterDefault: keepFrontmatter,
        label: decisionLabel,
      },
      modes,
    };

    await fs.mkdir(path.dirname(outFile), { recursive: true });
    await fs.writeFile(outFile, `${JSON.stringify(report, null, 2)}\n`, 'utf8');

    console.log('=== Évaluation de la récupération des skills (hors ligne) ===');
    console.log(
      `Source effective: ${effectiveSource} | skills évalués: ${skills.length}` +
        ` | requêtes: ${effectiveSource === 'none' ? 0 : queries.length}/${seed.queries.length}` +
        ` (${relevantQueries.length} pertinentes, ${offTopicQueries.length} hors-sujet)` +
        ` | Recall@${kRecall} / MRR@${kMrr}`,
    );
    const modeRows = MODES.map((mode) => [
      mode,
      formatMetric(modes[mode].recallAtK),
      formatMetric(modes[mode].mrrAtK),
      formatMetric(modes[mode].recallAtKMrr),
      formatMetric(modes[mode].falseTriggerRate),
    ]);
    console.log(
      formatMarkdownTable(
        ['Mode', `Recall@${kRecall}`, `MRR@${kMrr}`, `Recall@${kMrr}`, `Faux déclenchement (${offTopicQueries.length} hors-sujet)`],
        modeRows,
      ),
    );
    console.log(decisionLabel);
    if (frontmatterRecall !== null) {
      console.log(
        `Critère : frontmatter Recall@${kRecall} = ${frontmatterRecall.toFixed(2)} ${
          keepFrontmatter ? '≥' : '<'
        } ${DECISION_CRITERION.toFixed(2)}`,
      );
    }
    if (limitations.length > 0) {
      console.log('Limitations :');
      for (const limitation of limitations) console.log(`- ${limitation}`);
    }
    console.log(`Rapport JSON : ${outFile}`);
  } finally {
    if (tempKb) {
      try {
        tempKb.close();
      } catch {
        // fermeture best-effort
      }
    }
    if (tempDir) await fs.rm(tempDir, { recursive: true, force: true }).catch(() => undefined);
  }
}

function toRankableSkill(item: CyberSkillCatalogItem): RankableSkill {
  return {
    name: item.name,
    description: item.description,
    tags: item.tags,
    subdomain: item.subdomain,
  };
}

main().catch((err: unknown) => {
  console.error(`Erreur inattendue de l’évaluation skills : ${err instanceof Error ? err.stack || err.message : String(err)}`);
  process.exitCode = 1;
});
