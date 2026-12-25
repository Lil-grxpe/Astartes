import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  DEFAULT_CYBER_SKILL_SUBDOMAINS,
  parseCyberSkillDocument,
  parseSkillFrontmatter,
  ReKnowledgeBase,
} from './reKnowledgeBase.ts';

const SKILL_A = `---
name: testing-ghidra-symbol-resolution
description: 'Resolve Windows imports under Ghidra headless to find callers of suspicious APIs.
  Use when a PE calls CreateNamedPipeW or WinExec and you need the caller function.

  '
domain: cybersecurity
subdomain: malware-analysis
tags:
- malware
- ghidra
- windows
version: 1.0.0
license: Apache-2.0
mitre_attack:
- T1106
nist_csf:
- DE.CM-01
---
# Testing Ghidra Symbol Resolution

## Overview

This skill explains how to resolve imported symbols and their callers in Ghidra headless on Windows PE samples.
This text is long enough to be indexed as a real knowledge entry about Ghidra and CreateNamedPipeW.

## Workflow

Run analyzeHeadless, then query references to the import thunk. Every attempt must be justified by real output.
`;

const SKILL_B = `---
name: analyzing-cloudtrail-with-athena
description: Query AWS CloudTrail logs with Athena for cloud incident response.
domain: cybersecurity
subdomain: cloud-security
tags:
- aws
- cloudtrail
license: Apache-2.0
---
# Analyzing CloudTrail With Athena

## Overview

CloudTrail logs are queried with Athena to detect suspicious API calls in AWS accounts during an incident response.
`;

const SKILL_C = `---
name: extracting-prefetch-artifacts
description: Parse Windows Prefetch files to reconstruct execution history.
domain: cybersecurity
subdomain: digital-forensics
tags:
- prefetch
- windows
mitre_attack:
- T1059
license: Apache-2.0
---
# Extracting Prefetch Artifacts

## Overview

Prefetch parsing shows process execution history with timestamps and loaded modules for forensic timelines.
`;

const SKILL_BROKEN = `---
name: broken-skill
description: missing body
domain: cybersecurity
subdomain: malware-analysis
---
short
`;

const OVERLONG_CAPABILITY = `cap-${'x'.repeat(240)}`;

const SKILL_WITH_MANIFEST = `---
name: manifest-approved-ghidra-script
description: Inspecter les imports PE sous Ghidra headless et vérifier les appels sensibles.
domain: cybersecurity
subdomain: malware-analysis
tags:
- ghidra
- pe
required_capabilities:
- ${OVERLONG_CAPABILITY}
${Array.from({ length: 29 }, (_, i) => `- capability-${i + 1}`).join('\n')}
input_types: PE
allowed_tools:
- analyze_ghidra
- triage_binary
success_oracle: 'Une sortie réelle
  OracleOnlyTokenUnique

  confirme le hash du binaire.'
known_failure_modes:
- pdb absent
- import inliné
license: Apache-2.0
---
# Manifest Approved Ghidra Script

## Overview

Ce skill décrit une procédure de vérification des imports PE et de leurs appelants sous Ghidra headless.
Marqueur de corps : ManifestBodyTokenUnique.
`;

const SKILL_WITHOUT_MANIFEST = `---
name: plain-catalog-skill
description: Triage malware simple sans manifeste déclaratif.
domain: cybersecurity
subdomain: malware-analysis
tags:
- triage
license: Apache-2.0
---
# Plain Catalog Skill

## Overview

Ce skill de triage malware n'a aucun manifeste déclaratif et sert de témoin négatif pour le catalogue.
Marqueur de corps : PlainBodyTokenUnique.
`;

async function makeFixture(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-cyber-skills-'));
  for (const [name, content] of [
    ['testing-ghidra-symbol-resolution', SKILL_A],
    ['analyzing-cloudtrail-with-athena', SKILL_B],
    ['extracting-prefetch-artifacts', SKILL_C],
    ['broken-skill', SKILL_BROKEN],
  ]) {
    const skillDir = path.join(dir, 'skills', name);
    await fs.mkdir(skillDir, { recursive: true });
    await fs.writeFile(path.join(skillDir, 'SKILL.md'), content, 'utf8');
  }
  return dir;
}

test('parseSkillFrontmatter gère scalaires multi-lignes quotés, listes et champs simples', () => {
  const fields = parseSkillFrontmatter(
    [
      "description: 'Ligne un",
      '  ligne deux',
      '',
      "  '",
      'subdomain: malware-analysis',
      'tags:',
      '- malware',
      '- ghidra',
      'mitre_attack:',
      '- T1106',
    ].join('\n'),
  );
  assert.equal(fields.description, 'Ligne un ligne deux');
  assert.equal(fields.subdomain, 'malware-analysis');
  assert.deepEqual(fields.tags, ['malware', 'ghidra']);
  assert.deepEqual(fields.mitre_attack, ['T1106']);
});

test('parseCyberSkillDocument sépare frontmatter et corps Markdown', () => {
  const { frontmatter, body } = parseCyberSkillDocument(SKILL_A);
  assert.equal(frontmatter.name, 'testing-ghidra-symbol-resolution');
  assert.equal(frontmatter.subdomain, 'malware-analysis');
  assert.match(frontmatter.description, /CreateNamedPipeW/);
  assert.deepEqual(frontmatter.tags, ['malware', 'ghidra', 'windows']);
  assert.deepEqual(frontmatter.mitreAttack, ['T1106']);
  assert.deepEqual(frontmatter.nistCsf, ['DE.CM-01']);
  assert.equal(frontmatter.license, 'Apache-2.0');
  assert.ok(!body.includes('domain: cybersecurity'));
  assert.ok(body.startsWith('# Testing Ghidra Symbol Resolution'));
});

test('importCyberSkills sélectionne dynamiquement par sous-domaine et indexe dans FTS5', async () => {
  const dir = await makeFixture();
  const tmpDb = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-cyber-kb-'));
  const kb = new ReKnowledgeBase(path.join(tmpDb, 'kb.sqlite'));
  try {
    const list = kb.importCyberSkills(dir, { listOnly: true, sourcePrefix: 'repo@abc1234' });
    assert.equal(list.scanned, 4);
    assert.equal(list.selected, 2);
    assert.equal(list.skippedBySubdomain, 1); // cloud-security absent des sous-domaines par défaut
    assert.equal(list.skippedUnparsed, 1); // body trop court
    assert.deepEqual(
      list.skills.map((s) => s.name).sort(),
      ['extracting-prefetch-artifacts', 'testing-ghidra-symbol-resolution'],
    );
    assert.equal(kb.count(), 16); // rien n'a été écrit (seed uniquement)

    const res = kb.importCyberSkills(dir, { sourcePrefix: 'repo@abc1234' });
    assert.equal(res.selected, 2);
    assert.ok(res.entries >= 3);
    assert.equal(kb.count(), 16 + res.entries);

    const entries = res.skills.find((s) => s.name === 'testing-ghidra-symbol-resolution');
    assert.ok(entries && entries.entries >= 2);

    const hits = kb.search({ query: 'CreateNamedPipeW', category: 'cyber-skill', limit: 5 });
    assert.ok(hits.length >= 1);
    assert.ok(hits[0].id.startsWith('skill-testing-ghidra-symbol-resolution'));
    assert.equal(hits[0].category, 'cyber-skill');
    assert.ok(hits[0].source.startsWith('repo@abc1234:skills/'));
    assert.ok(hits[0].tags.includes('malware-analysis'));
    assert.ok(hits[0].tags.includes('T1106'));
    assert.ok(hits[0].tags.includes('cyber-skill'));

    // Aucun hit cloud tant que --all n'est pas utilisé.
    const cloudHits = kb.search({ query: 'CloudTrail Athena', category: 'cyber-skill', limit: 5 });
    assert.equal(cloudHits.length, 0);

    const all = kb.importCyberSkills(dir, { all: true, sourcePrefix: 'repo@abc1234' });
    assert.equal(all.selected, 3);
    const cloudHitsAll = kb.search({ query: 'CloudTrail Athena', category: 'cyber-skill', limit: 5 });
    assert.ok(cloudHitsAll.length >= 1);
    assert.ok(cloudHitsAll[0].id.startsWith('skill-analyzing-cloudtrail-with-athena'));

    // Filtre regex optionnel.
    const matched = kb.importCyberSkills(dir, { match: 'prefetch', listOnly: true });
    assert.equal(matched.selected, 1);
    assert.equal(matched.skills[0].name, 'extracting-prefetch-artifacts');

    // prune : une nouvelle sélection ne garde que les skills sélectionnés.
    const pruned = kb.importCyberSkills(dir, {
      subdomains: ['digital-forensics'],
      sourcePrefix: 'repo@abc1234',
      prune: true,
    });
    assert.equal(pruned.selected, 1);
    assert.ok(pruned.pruned >= 1);
    const afterPrune = kb.search({ query: 'CreateNamedPipeW', category: 'cyber-skill', limit: 5 });
    assert.equal(afterPrune.length, 0);
  } finally {
    kb.close();
    await fs.rm(dir, { recursive: true, force: true });
    await fs.rm(tmpDb, { recursive: true, force: true });
  }
});

test('search filtre réellement par tags (ET, casse ignorée) et listCyberSkills catalogue les skills', async () => {
  const dir = await makeFixture();
  const tmpDb = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-cyber-kb-'));
  const kb = new ReKnowledgeBase(path.join(tmpDb, 'kb.sqlite'));
  try {
    const res = kb.importCyberSkills(dir, { all: true, sourcePrefix: 'repo@abc1234' });
    assert.equal(res.selected, 3);

    // Filtre exact par sous-domaine / tag
    const malware = kb.search({ query: 'Ghidra', category: 'cyber-skill', tags: ['malware-analysis'], limit: 5 });
    assert.ok(malware.length >= 1);
    assert.ok(malware.every((h) => h.tags.includes('malware-analysis')));

    // Vrai filtre : un tag absent donne zéro hit (l'ancien code l'aurait ajouté en OR FTS)
    const wrongSub = kb.search({ query: 'Ghidra', category: 'cyber-skill', tags: ['cloud-security'], limit: 5 });
    assert.equal(wrongSub.length, 0);

    // ET logique + insensible à la casse
    const multi = kb.search({ query: 'Ghidra', category: 'cyber-skill', tags: ['Malware-Analysis', 'T1106'], limit: 5 });
    assert.ok(multi.length >= 1);
    const missingTag = kb.search({
      query: 'Ghidra',
      category: 'cyber-skill',
      tags: ['malware-analysis', 'tag-inexistant'],
      limit: 5,
    });
    assert.equal(missingTag.length, 0);

    // Catalogue : métadonnées seules, comptes par sous-domaine
    const cat = kb.listCyberSkills();
    assert.equal(cat.totalSkills, 3);
    assert.equal(cat.matchedSkills, 3);
    assert.deepEqual(
      cat.subdomains.map((s) => s.subdomain),
      ['cloud-security', 'digital-forensics', 'malware-analysis'],
    );
    assert.equal(cat.truncated, false);

    const catMalware = kb.listCyberSkills({ subdomain: 'malware-analysis' });
    assert.equal(catMalware.skills.length, 1);
    assert.equal(catMalware.skills[0].name, 'testing-ghidra-symbol-resolution');
    assert.equal(catMalware.skills[0].subdomain, 'malware-analysis');
    assert.match(catMalware.skills[0].description, /Ghidra headless/);
    assert.ok(catMalware.skills[0].entries >= 2);
    assert.ok(catMalware.skills[0].tags.includes('ghidra'));
    assert.ok(catMalware.skills[0].source.includes('repo@abc1234:skills/testing-ghidra-symbol-resolution/SKILL.md'));

    const catQuery = kb.listCyberSkills({ query: 'prefetch' });
    assert.equal(catQuery.skills.length, 1);
    assert.equal(catQuery.skills[0].name, 'extracting-prefetch-artifacts');

    const catLimit = kb.listCyberSkills({ limit: 1 });
    assert.equal(catLimit.skills.length, 1);
    assert.equal(catLimit.truncated, true);
  } finally {
    kb.close();
    await fs.rm(dir, { recursive: true, force: true });
    await fs.rm(tmpDb, { recursive: true, force: true });
  }
});

test('champs manifeste optionnels : parsing borné, catalogue conditionnel et import FTS inchangé', async () => {
  const parsed = parseCyberSkillDocument(SKILL_WITH_MANIFEST).frontmatter;
  assert.equal(parsed.requiredCapabilities?.length, 24);
  assert.equal(parsed.requiredCapabilities?.[0].length, 200);
  assert.ok(parsed.requiredCapabilities?.[0].startsWith('cap-'));
  assert.deepEqual(parsed.inputTypes, ['PE']); // scalaire normalisé en tableau
  assert.deepEqual(parsed.allowedTools, ['analyze_ghidra', 'triage_binary']);
  assert.equal(parsed.successOracle, 'Une sortie réelle OracleOnlyTokenUnique confirme le hash du binaire.');
  assert.deepEqual(parsed.knownFailureModes, ['pdb absent', 'import inliné']);

  const plainParsed = parseCyberSkillDocument(SKILL_WITHOUT_MANIFEST).frontmatter;
  for (const key of [
    'requiredCapabilities',
    'inputTypes',
    'allowedTools',
    'successOracle',
    'knownFailureModes',
  ] as const) {
    assert.equal(plainParsed[key], undefined);
    assert.ok(!Object.hasOwn(plainParsed, key));
  }

  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-cyber-skills-manifest-'));
  const tmpDb = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-cyber-kb-manifest-'));
  const kb = new ReKnowledgeBase(path.join(tmpDb, 'kb.sqlite'));
  try {
    for (const [name, content] of [
      ['manifest-approved-ghidra-script', SKILL_WITH_MANIFEST],
      ['plain-catalog-skill', SKILL_WITHOUT_MANIFEST],
    ]) {
      const skillDir = path.join(dir, 'skills', name);
      await fs.mkdir(skillDir, { recursive: true });
      await fs.writeFile(path.join(skillDir, 'SKILL.md'), content, 'utf8');
    }

    const res = kb.importCyberSkills(dir, { all: true, sourcePrefix: 'repo@abc1234' });
    assert.equal(res.selected, 2);
    assert.ok(res.entries >= 2);

    // L'import FTS continue de fonctionner sur le corps du document.
    const bodyHits = kb.search({ query: 'ManifestBodyTokenUnique', category: 'cyber-skill', limit: 5 });
    assert.ok(bodyHits.length >= 1);
    assert.ok(bodyHits[0].id.startsWith('skill-manifest-approved-ghidra-script'));
    assert.ok(!bodyHits.some((h) => h.body.includes('OracleOnlyTokenUnique')));
    assert.ok(!bodyHits.some((h) => h.body.includes('required_capabilities')));
    // Les métadonnées ne sont pas injectées dans le corps indexé.
    const metadataHits = kb.search({ query: 'OracleOnlyTokenUnique', category: 'cyber-skill', limit: 5 });
    assert.equal(metadataHits.length, 0);

    const catalog = kb.listCyberSkills();
    assert.equal(catalog.totalSkills, 2);
    assert.deepEqual(
      catalog.skills.map((s) => s.name),
      ['manifest-approved-ghidra-script', 'plain-catalog-skill'],
    );

    const withManifest = catalog.skills.find((s) => s.name === 'manifest-approved-ghidra-script');
    assert.ok(withManifest);
    assert.deepEqual(withManifest.requiredCapabilities, parsed.requiredCapabilities);
    assert.deepEqual(withManifest.inputTypes, ['PE']);
    assert.deepEqual(withManifest.allowedTools, ['analyze_ghidra', 'triage_binary']);
    assert.equal(withManifest.successOracle, parsed.successOracle);
    assert.deepEqual(withManifest.knownFailureModes, ['pdb absent', 'import inliné']);
    assert.equal(withManifest.requiredCapabilities?.length, 24);
    assert.equal(withManifest.requiredCapabilities?.[0].length, 200);

    const withoutManifest = catalog.skills.find((s) => s.name === 'plain-catalog-skill');
    assert.ok(withoutManifest);
    for (const key of [
      'requiredCapabilities',
      'inputTypes',
      'allowedTools',
      'successOracle',
      'knownFailureModes',
    ] as const) {
      assert.equal(withoutManifest[key], undefined);
      assert.ok(!Object.hasOwn(withoutManifest, key));
    }
    // Les champs existants du catalogue restent inchangés.
    assert.equal(withoutManifest.subdomain, 'malware-analysis');
    assert.ok(withoutManifest.entries >= 1);
    assert.ok(withoutManifest.source.includes('repo@abc1234:skills/plain-catalog-skill/SKILL.md'));
  } finally {
    kb.close();
    await fs.rm(dir, { recursive: true, force: true });
    await fs.rm(tmpDb, { recursive: true, force: true });
  }
});

test('exportCyberSkillBundles écrit un bundle par sous-domaine + index, filtrable', async () => {
  const dir = await makeFixture();
  const outBase = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-skill-bundles-'));
  const outDir = path.join(outBase, 'bundles');
  try {
    const res = kbExport(dir, { outDir, sourcePrefix: 'repo@abc1234' });
    assert.equal(res.totalSkills, 2); // malware-analysis + digital-forensics par défaut
    assert.deepEqual(res.bundles.map((b) => b.subdomain), ['digital-forensics', 'malware-analysis']);
    assert.deepEqual(res.unparsed, ['broken-skill']);

    const malwareFile = path.join(outDir, 'malware-analysis.md');
    const malwareBundle = await fs.readFile(malwareFile, 'utf8');
    assert.match(malwareBundle, /=== skill: testing-ghidra-symbol-resolution \| subdomain: malware-analysis \| license: Apache-2\.0/);
    assert.match(malwareBundle, /source: repo@abc1234:skills\/testing-ghidra-symbol-resolution\/SKILL\.md/);
    assert.match(malwareBundle, /Quand l’utiliser : Resolve Windows imports/);
    assert.match(malwareBundle, /CreateNamedPipeW/);
    assert.doesNotMatch(malwareBundle, /CloudTrail/);

    const index = await fs.readFile(path.join(outDir, 'index.md'), 'utf8');
    assert.match(index, /\| malware-analysis \| 1 \|/);
    assert.match(index, /\| digital-forensics \| 1 \|/);
    assert.doesNotMatch(index, /cloud-security/);

    // --all inclut cloud-security
    const all = kbExport(dir, { outDir: path.join(outBase, 'all'), all: true, sourcePrefix: 'repo@abc1234' });
    assert.equal(all.totalSkills, 3);
    assert.ok(all.bundles.some((b) => b.subdomain === 'cloud-security'));
    const cloudBundle = await fs.readFile(path.join(outBase, 'all', 'cloud-security.md'), 'utf8');
    assert.match(cloudBundle, /Athena/);

    // Filtre explicite
    const only = kbExport(dir, { outDir: path.join(outBase, 'only'), subdomains: ['digital-forensics'] });
    assert.equal(only.totalSkills, 1);
    assert.equal(only.bundles[0].subdomain, 'digital-forensics');

    // Ré-export plus étroit : le bundle devenu hors sélection est supprimé.
    const narrowedDir = path.join(outBase, 'narrowed');
    kbExport(dir, { outDir: narrowedDir, sourcePrefix: 'repo@abc1234' });
    assert.ok((await fs.stat(path.join(narrowedDir, 'digital-forensics.md'))) && true);
    kbExport(dir, { outDir: narrowedDir, subdomains: ['malware-analysis'], sourcePrefix: 'repo@abc1234' });
    await assert.rejects(fs.stat(path.join(narrowedDir, 'digital-forensics.md')), /ENOENT/);
    assert.ok((await fs.stat(path.join(narrowedDir, 'malware-analysis.md'))).isFile());

    // Dossier inexistant
    assert.throws(() => kbExport('/tmp/does-not-exist-jedi-skills', { outDir }), /introuvable/);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
    await fs.rm(outBase, { recursive: true, force: true });
  }
});

function kbExport(
  skillsDir: string,
  opts: { outDir: string; subdomains?: string[]; all?: boolean; sourcePrefix?: string },
) {
  // DB temporaire dans le dossier parent de la sortie (nettoyé avec lui).
  const kb = new ReKnowledgeBase(path.join(path.dirname(opts.outDir), 'kb-export.sqlite'));
  try {
    return kb.exportCyberSkillBundles(skillsDir, opts);
  } finally {
    kb.close();
  }
}

test('importCyberSkills refuse un dossier inexistant ou une regex invalide', async () => {
  const tmpDb = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-cyber-kb-'));
  const kb = new ReKnowledgeBase(path.join(tmpDb, 'kb.sqlite'));
  try {
    assert.throws(() => kb.importCyberSkills('/tmp/does-not-exist-jedi-skills'), /introuvable/);
    assert.throws(() => kb.importCyberSkills(os.tmpdir(), { match: '(' }), /Expression régulière invalide/);
  } finally {
    kb.close();
    await fs.rm(tmpDb, { recursive: true, force: true });
  }
});

test('DEFAULT_CYBER_SKILL_SUBDOMAINS couvre les domaines RE/forensics/exploitation sans doubler', () => {
  assert.ok(DEFAULT_CYBER_SKILL_SUBDOMAINS.includes('malware-analysis'));
  assert.ok(DEFAULT_CYBER_SKILL_SUBDOMAINS.includes('digital-forensics'));
  assert.ok(DEFAULT_CYBER_SKILL_SUBDOMAINS.includes('hardware-firmware-security'));
  assert.equal(new Set(DEFAULT_CYBER_SKILL_SUBDOMAINS).size, DEFAULT_CYBER_SKILL_SUBDOMAINS.length);
});
