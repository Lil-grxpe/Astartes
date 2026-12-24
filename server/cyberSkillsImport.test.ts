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
