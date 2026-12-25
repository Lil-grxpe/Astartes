import test from 'node:test';
import assert from 'node:assert/strict';
import {
  countFalseTriggers,
  countSharedTerms,
  falseTriggerRate,
  frontmatterRelevance,
  mrrAtK,
  nameOnlyRelevance,
  qualifiesAsHit,
  rankSkillsForQuery,
  recallAtK,
  tokenizeForRetrieval,
  type RankableSkill,
} from './skillRetrievalEval';

const ranked = ['alpha', 'beta', 'gamma', 'delta'];

test('recallAtK calcule le rappel dans le top K et gère les cas limites', () => {
  assert.equal(recallAtK(ranked, ['beta'], 3), 1);
  assert.equal(recallAtK(ranked, ['delta'], 3), 0);
  assert.equal(recallAtK(ranked, ['beta', 'gamma'], 3), 1);
  assert.ok(Math.abs(recallAtK(ranked, ['beta', 'delta'], 3) - 0.5) < 1e-12);
  assert.ok(Math.abs(recallAtK(ranked, ['beta', 'BETA', 'absent'], 4) - 0.5) < 1e-12);
  assert.equal(recallAtK(ranked, ['beta'], 0), 0);
  assert.equal(recallAtK([], ['beta'], 3), 0);
  assert.equal(recallAtK(ranked, [], 3), 0);
  assert.equal(recallAtK(ranked, ['BETA'], 3), 1);
});

test('mrrAtK renvoie le rang réciproque du premier attendu dans le top K', () => {
  assert.equal(mrrAtK(ranked, ['alpha'], 10), 1);
  assert.equal(mrrAtK(ranked, ['beta'], 10), 0.5);
  assert.equal(mrrAtK(ranked, ['gamma'], 10), 1 / 3);
  assert.equal(mrrAtK(ranked, ['delta'], 3), 0);
  assert.equal(mrrAtK(ranked, ['delta'], 4), 0.25);
  assert.equal(mrrAtK(ranked, ['absent'], 10), 0);
  assert.equal(mrrAtK(ranked, [], 10), 0);
  assert.equal(mrrAtK(ranked, ['beta'], 0), 0);
  assert.equal(mrrAtK([], ['beta'], 10), 0);
});

test('tokenizeForRetrieval normalise accents, casse et mots vides', () => {
  assert.deepEqual(tokenizeForRetrieval('Déobfusquer un malware PowerShell'), [
    'deobfusquer',
    'malware',
    'powershell',
  ]);
  assert.deepEqual(tokenizeForRetrieval(''), []);
});

test('mode bm25 classe uniquement par score fourni, sans muter l’entrée et avec départage alphabétique', () => {
  const skills: RankableSkill[] = [
    { name: 'zeta', bm25Score: 1 },
    { name: 'alpha', bm25Score: 5 },
    { name: 'beta', bm25Score: 5 },
    { name: 'gamma' },
  ];
  const originalOrder = skills.map((s) => s.name);
  const result = rankSkillsForQuery('peu importe', skills, 'bm25');
  assert.deepEqual(result.map((s) => s.name), ['alpha', 'beta', 'zeta', 'gamma']);
  assert.deepEqual(skills.map((s) => s.name), originalOrder);
  assert.deepEqual(rankSkillsForQuery('q', [], 'bm25'), []);
});

test('mode frontmatter privilégie les correspondances nom/tags et gère vide/aucun terme', () => {
  const skills: RankableSkill[] = [
    {
      name: 'generic-report',
      description: 'Write a generic report about many security topics.',
      tags: ['reporting'],
      subdomain: 'misc',
    },
    {
      name: 'deobfuscating-powershell-obfuscated-malware',
      description: 'Déobfusque un malware PowerShell multi-couches.',
      tags: ['malware-analysis', 'powershell'],
      subdomain: 'malware-analysis',
    },
    {
      name: 'analyzing-linux-elf-malware',
      description: 'Analyse un binaire ELF Linux malveillant.',
      tags: ['malware-analysis', 'linux'],
      subdomain: 'malware-analysis',
    },
  ];
  const result = rankSkillsForQuery('déobfusquer malware powershell obfusqué', skills, 'frontmatter');
  assert.equal(result[0].name, 'deobfuscating-powershell-obfuscated-malware');
  assert.ok(frontmatterRelevance('powershell malware', skills[1]) > frontmatterRelevance('powershell malware', skills[0]));
  assert.equal(frontmatterRelevance('', skills[0]), 0);
  const emptyQuery = rankSkillsForQuery('', skills, 'frontmatter');
  assert.deepEqual(emptyQuery.map((s) => s.name), [...skills.map((s) => s.name)].sort((a, b) => a.localeCompare(b)));
  assert.deepEqual(rankSkillsForQuery('malware', [], 'frontmatter'), []);
});

test('mode hybride combine BM25 et frontmatter et retombe proprement sur un signal seul', () => {
  const query = 'powershell malware obfuscation';
  const skills: RankableSkill[] = [
    {
      name: 'unrelated-bm25-winner',
      description: 'Something completely different about networking.',
      tags: ['network'],
      bm25Score: 10,
    },
    {
      name: 'deobfuscating-powershell-obfuscated-malware',
      description: 'Déobfusque un malware PowerShell obfusqué.',
      tags: ['powershell', 'malware-analysis'],
      bm25Score: 5,
    },
  ];
  const hybrid = rankSkillsForQuery(query, skills, 'hybride');
  assert.equal(hybrid[0].name, 'deobfuscating-powershell-obfuscated-malware');
  const bm25Only = rankSkillsForQuery(query, skills, 'bm25');
  assert.equal(bm25Only[0].name, 'unrelated-bm25-winner');

  const withoutBm25 = skills.map(({ bm25Score: _ignored, ...rest }) => rest);
  const hybridFallback = rankSkillsForQuery(query, withoutBm25, 'hybride');
  const frontmatterOnly = rankSkillsForQuery(query, withoutBm25, 'frontmatter');
  assert.deepEqual(hybridFallback.map((s) => s.name), frontmatterOnly.map((s) => s.name));
  assert.deepEqual(rankSkillsForQuery(query, [], 'hybride'), []);
});

test('mode names classe uniquement sur le nom et ignore description/tags', () => {
  const skills: RankableSkill[] = [
    { name: 'alpha-beta-analyzer', description: 'rien', tags: ['x'] },
    { name: 'gamma-tool', description: 'alpha beta partout', tags: ['alpha', 'beta'] },
    { name: 'delta-runner', description: 'autre chose' },
  ];
  const originalOrder = skills.map((s) => s.name);
  const result = rankSkillsForQuery('alpha beta', skills, 'names');
  assert.equal(result[0].name, 'alpha-beta-analyzer');
  // gamma-tool ne partage aucun terme avec le nom : score 0, départagé alphabétiquement après delta-runner.
  assert.deepEqual(result.map((s) => s.name), ['alpha-beta-analyzer', 'delta-runner', 'gamma-tool']);
  assert.equal(nameOnlyRelevance('alpha beta', skills[1]), 0);
  assert.ok(nameOnlyRelevance('alpha beta', skills[0]) > 0);
  assert.deepEqual(skills.map((s) => s.name), originalOrder);
  assert.deepEqual(rankSkillsForQuery('alpha', [], 'names'), []);
});

test('countSharedTerms distingue nom seul et frontmatter complet', () => {
  const skill: RankableSkill = {
    name: 'powershell-deobfuscator',
    description: 'Analyse malware obfusqué en couches',
    tags: ['malware-analysis', 'scripting'],
  };
  assert.equal(countSharedTerms('powershell malware', skill, 'names'), 1);
  assert.equal(countSharedTerms('powershell malware', skill, 'frontmatter'), 2);
  assert.equal(countSharedTerms('', skill, 'frontmatter'), 0);
  assert.equal(countSharedTerms('terminal couleur', skill, 'frontmatter'), 0);
});

test('qualifiesAsHit applique les seuils par mode', () => {
  const oneNameTerm: RankableSkill[] = [{ name: 'powershell-tool', description: 'malware' }];
  const twoNameTerms: RankableSkill[] = [{ name: 'powershell-malware-tool' }];
  assert.equal(qualifiesAsHit('powershell malware', oneNameTerm, 'names'), false);
  assert.equal(qualifiesAsHit('powershell malware', twoNameTerms, 'names'), true);
  assert.equal(qualifiesAsHit('powershell malware', oneNameTerm, 'frontmatter'), true);
  assert.equal(qualifiesAsHit('powershell malware', [{ name: 'x', bm25Score: 0 }], 'bm25'), false);
  assert.equal(qualifiesAsHit('powershell malware', [{ name: 'x', bm25Score: 2 }], 'bm25'), true);
  assert.equal(qualifiesAsHit('powershell malware', [{ name: 'powershell', bm25Score: 2 }], 'hybride'), true);
  assert.equal(qualifiesAsHit('powershell malware', oneNameTerm, 'hybride'), true);
  assert.equal(
    qualifiesAsHit('powershell malware', oneNameTerm, 'hybride', { minSharedTerms: 3 }),
    false,
  );
});

test('falseTriggerRate compte les requêtes hors-sujet avec hit et gère le cas vide', () => {
  const cases = [
    { query: 'changer la couleur du terminal', ranked: [{ name: 'terminal-forensics' }] },
    { query: 'powershell malware', ranked: [{ name: 'powershell-malware-tool' }] },
  ];
  assert.equal(countFalseTriggers(cases, 'names'), 1);
  assert.equal(countFalseTriggers(cases, 'bm25'), 0);
  assert.equal(falseTriggerRate(cases, 'names'), 0.5);
  assert.equal(falseTriggerRate(cases, 'bm25'), 0);
  assert.equal(falseTriggerRate([], 'names'), null);
});
