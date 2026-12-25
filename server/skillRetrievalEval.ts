/**
 * Évaluation hors-ligne de la récupération de skills (aucun LLM, aucun réseau).
 * Fournit les métriques Recall@K / MRR@K et quatre classificateurs :
 *   - bm25 : scores fournis par l'appelant (issus de ReKnowledgeBase.search) ;
 *   - frontmatter : recouvrement de termes sur nom + description + tags ;
 *   - names : recouvrement de termes sur le nom seul (baseline sans description) ;
 *   - hybride : normalisation BM25 + recouvrement frontmatter, rerank simple.
 * Fournit aussi le taux de faux déclenchement sur des requêtes hors-sujet.
 */

export interface RankableSkill {
  name: string;
  description?: string;
  tags?: string[];
  subdomain?: string;
  /** Pertinence BM25 fournie par l'appelant (plus grand = plus pertinent). */
  bm25Score?: number;
}

export type SkillRankingMode = 'bm25' | 'frontmatter' | 'names' | 'hybride';

const STOPWORDS = new Set([
  'the', 'and', 'for', 'with', 'from', 'that', 'this', 'into', 'using', 'use', 'when', 'how', 'what', 'why',
  'are', 'was', 'were', 'has', 'have', 'had', 'not', 'but', 'can', 'will', 'all', 'any', 'its', 'their',
  'de', 'la', 'le', 'les', 'des', 'du', 'au', 'aux', 'un', 'une', 'et', 'en', 'ou', 'ne', 'pas', 'ce', 'ces',
  'cette', 'comme', 'plus', 'sans', 'ses', 'son', 'sa', 'est', 'sont', 'que', 'qui', 'pour', 'avec', 'dans',
  'sur', 'par', 'comment', 'quel', 'quelle',
]);

function normalizeSkillName(name: string): string {
  return String(name ?? '').trim().toLowerCase();
}

/** Tokenisation simple : minuscules, sans accents, alphanumérique, sans mots vides. */
export function tokenizeForRetrieval(text: string): string[] {
  const normalized = String(text ?? '')
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase();
  const raw = normalized.split(/[^a-z0-9]+/).filter(Boolean);
  const tokens: string[] = [];
  for (const token of raw) {
    if (token.length < 2 || STOPWORDS.has(token)) continue;
    tokens.push(token);
  }
  return tokens;
}

/**
 * Recall@K : fraction des skills attendus présents dans le top K.
 * Retourne 0 si K <= 0, si la liste attendue est vide ou si le classement est vide.
 */
export function recallAtK(ranked: readonly string[], expected: readonly string[], k: number): number {
  if (!Number.isFinite(k) || k <= 0) return 0;
  const limit = Math.floor(k);
  const top = new Set(ranked.slice(0, limit).map(normalizeSkillName).filter(Boolean));
  const wanted = new Set(expected.map(normalizeSkillName).filter(Boolean));
  if (wanted.size === 0 || top.size === 0) return 0;
  let hits = 0;
  for (const name of wanted) {
    if (top.has(name)) hits++;
  }
  return hits / wanted.size;
}

/**
 * MRR@K par requête : rang réciproque du premier skill attendu dans le top K.
 * Retourne 0 si aucun attendu n'est trouvé (ou attendu vide / K <= 0).
 */
export function mrrAtK(ranked: readonly string[], expected: readonly string[], k: number): number {
  if (!Number.isFinite(k) || k <= 0) return 0;
  const limit = Math.floor(k);
  const wanted = new Set(expected.map(normalizeSkillName).filter(Boolean));
  if (wanted.size === 0) return 0;
  const end = Math.min(limit, ranked.length);
  for (let index = 0; index < end; index++) {
    if (wanted.has(normalizeSkillName(ranked[index]))) return 1 / (index + 1);
  }
  return 0;
}

function tokenSet(text: string): Set<string> {
  return new Set(tokenizeForRetrieval(text));
}

function hasToken(fieldTokens: Set<string>, queryToken: string): boolean {
  if (fieldTokens.has(queryToken)) return true;
  if (queryToken.length < 4) return false;
  for (const token of fieldTokens) {
    if (token.length < 4) continue;
    if (token.startsWith(queryToken) || queryToken.startsWith(token)) return true;
  }
  return false;
}

function buildIdfFromDocuments(documents: readonly string[]): Map<string, number> {
  const df = new Map<string, number>();
  for (const document of documents) {
    for (const token of new Set(tokenizeForRetrieval(document))) {
      df.set(token, (df.get(token) ?? 0) + 1);
    }
  }
  const idf = new Map<string, number>();
  const total = documents.length;
  for (const [token, count] of df) {
    idf.set(token, Math.log(1 + (total - count + 0.5) / (count + 0.5)));
  }
  return idf;
}

function buildIdf(skills: readonly RankableSkill[]): Map<string, number> {
  return buildIdfFromDocuments(
    skills.map((skill) =>
      [skill.name, skill.subdomain ?? '', ...(skill.tags ?? []), skill.description ?? ''].join(' '),
    ),
  );
}

function buildNameIdf(skills: readonly RankableSkill[]): Map<string, number> {
  return buildIdfFromDocuments(skills.map((skill) => skill.name));
}

/** Score de recouvrement hors-ligne sur le nom seul (mode names), sans description ni tags. */
export function nameOnlyRelevance(
  query: string,
  skill: RankableSkill,
  idf?: ReadonlyMap<string, number>,
): number {
  const queryTokens = Array.from(new Set(tokenizeForRetrieval(query)));
  if (queryTokens.length === 0) return 0;
  const nameTokens = tokenSet(skill.name);
  let score = 0;
  for (const token of queryTokens) {
    if (hasToken(nameTokens, token)) score += idf?.get(token) ?? 1;
  }
  return score;
}

/** Score de recouvrement hors-ligne sur nom (poids 4), tags/sous-domaine (3), description (1). */
export function frontmatterRelevance(
  query: string,
  skill: RankableSkill,
  idf?: ReadonlyMap<string, number>,
): number {
  const queryTokens = Array.from(new Set(tokenizeForRetrieval(query)));
  if (queryTokens.length === 0) return 0;
  const nameTokens = tokenSet(skill.name);
  const tagTokens = tokenSet([skill.subdomain ?? '', ...(skill.tags ?? [])].join(' '));
  const descriptionTokens = tokenSet(skill.description ?? '');
  let score = 0;
  for (const token of queryTokens) {
    const weight = idf?.get(token) ?? 1;
    let fieldWeight = 0;
    if (hasToken(nameTokens, token)) fieldWeight = 4;
    else if (hasToken(tagTokens, token)) fieldWeight = 3;
    else if (hasToken(descriptionTokens, token)) fieldWeight = 1;
    if (fieldWeight > 0) score += weight * fieldWeight;
  }
  const queryPhrase = queryTokens.join(' ');
  const namePhrase = tokenizeForRetrieval(skill.name).join(' ');
  if (namePhrase && queryPhrase.includes(namePhrase)) score += 3;
  else if (queryPhrase && namePhrase.includes(queryPhrase)) score += 2;
  return score;
}

function compareName(a: RankableSkill, b: RankableSkill): number {
  return a.name.localeCompare(b.name);
}

function finiteScore(value: number | undefined): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : 0;
}

/**
 * Classe des skills pour une requête selon le mode demandé.
 * Ne mute jamais le tableau d'entrée. En mode `bm25`, les scores `bm25Score`
 * doivent être fournis par l'appelant (par ex. `-hit.score` de FTS5 bm25()).
 */
export function rankSkillsForQuery(
  query: string,
  skills: readonly RankableSkill[],
  mode: SkillRankingMode,
): RankableSkill[] {
  const list = [...skills];
  if (list.length === 0) return [];

  if (mode === 'bm25') {
    return list.sort((a, b) => {
      const diff = finiteScore(b.bm25Score) - finiteScore(a.bm25Score);
      return diff !== 0 ? diff : compareName(a, b);
    });
  }

  if (mode === 'names') {
    const nameIdf = buildNameIdf(list);
    const scored = list.map((skill) => ({ skill, score: nameOnlyRelevance(query, skill, nameIdf) }));
    scored.sort((a, b) => {
      const diff = b.score - a.score;
      return diff !== 0 ? diff : compareName(a.skill, b.skill);
    });
    return scored.map((entry) => entry.skill);
  }

  const idf = buildIdf(list);
  if (mode === 'frontmatter') {
    const scored = list.map((skill) => ({ skill, score: frontmatterRelevance(query, skill, idf) }));
    scored.sort((a, b) => {
      const diff = b.score - a.score;
      return diff !== 0 ? diff : compareName(a.skill, b.skill);
    });
    return scored.map((entry) => entry.skill);
  }

  const frontmatterScores = list.map((skill) => frontmatterRelevance(query, skill, idf));
  const maxFrontmatter = Math.max(0, ...frontmatterScores);
  const bm25Scores = list.map((skill) => Math.max(0, finiteScore(skill.bm25Score)));
  const maxBm25 = Math.max(0, ...bm25Scores);
  const scored = list.map((skill, index) => {
    const bm25Norm = maxBm25 > 0 ? bm25Scores[index] / maxBm25 : 0;
    const fmNorm = maxFrontmatter > 0 ? frontmatterScores[index] / maxFrontmatter : 0;
    return { skill, score: 0.6 * bm25Norm + 0.4 * fmNorm };
  });
  scored.sort((a, b) => {
    const diff = b.score - a.score;
    return Math.abs(diff) > 1e-12 ? diff : compareName(a.skill, b.skill);
  });
  return scored.map((entry) => entry.skill);
}

export type HitField = 'names' | 'frontmatter';

/**
 * Nombre de termes distincts de la requête retrouvés dans le nom seul (`names`)
 * ou dans tout le frontmatter nom + sous-domaine + tags + description.
 */
export function countSharedTerms(query: string, skill: RankableSkill, field: HitField): number {
  const queryTokens = new Set(tokenizeForRetrieval(query));
  if (queryTokens.size === 0) return 0;
  const fieldTokens =
    field === 'names'
      ? tokenSet(skill.name)
      : tokenSet(
          [skill.name, skill.subdomain ?? '', ...(skill.tags ?? []), skill.description ?? ''].join(' '),
        );
  let shared = 0;
  for (const token of queryTokens) {
    if (hasToken(fieldTokens, token)) shared++;
  }
  return shared;
}

export interface HitPredicateOptions {
  /** Nombre minimal de termes distincts partagés pour frontmatter/names (défaut : 2). */
  minSharedTerms?: number;
}

/**
 * Vrai si le classement contient au moins un « hit » pour une requête :
 * - bm25 : au moins un skill avec un score FTS strictement positif ;
 * - names : au moins `minSharedTerms` termes distincts partagés avec un nom ;
 * - frontmatter : au moins `minSharedTerms` termes distincts partagés avec un frontmatter ;
 * - hybride : hit bm25 ou `minSharedTerms` termes frontmatter (union des deux signaux).
 */
export function qualifiesAsHit(
  query: string,
  ranked: readonly RankableSkill[],
  mode: SkillRankingMode,
  options: HitPredicateOptions = {},
): boolean {
  const minSharedTerms = Math.max(1, Math.floor(options.minSharedTerms ?? 2));
  if (mode === 'bm25') return ranked.some((skill) => finiteScore(skill.bm25Score) > 0);
  if (mode === 'names') {
    return ranked.some((skill) => countSharedTerms(query, skill, 'names') >= minSharedTerms);
  }
  if (mode === 'frontmatter') {
    return ranked.some((skill) => countSharedTerms(query, skill, 'frontmatter') >= minSharedTerms);
  }
  return (
    ranked.some((skill) => finiteScore(skill.bm25Score) > 0) ||
    ranked.some((skill) => countSharedTerms(query, skill, 'frontmatter') >= minSharedTerms)
  );
}

export interface OffTopicCase {
  query: string;
  ranked: readonly RankableSkill[];
}

/** Nombre de requêtes hors-sujet qui déclenchent au moins un hit. */
export function countFalseTriggers(
  cases: readonly OffTopicCase[],
  mode: SkillRankingMode,
  options?: HitPredicateOptions,
): number {
  return cases.filter((entry) => qualifiesAsHit(entry.query, entry.ranked, mode, options)).length;
}

/**
 * Taux de faux déclenchement (0..1) : fraction des requêtes hors-sujet qui
 * retournent au moins un hit. Retourne null s'il n'y a aucune requête hors-sujet.
 */
export function falseTriggerRate(
  cases: readonly OffTopicCase[],
  mode: SkillRankingMode,
  options?: HitPredicateOptions,
): number | null {
  if (cases.length === 0) return null;
  return countFalseTriggers(cases, mode, options) / cases.length;
}
