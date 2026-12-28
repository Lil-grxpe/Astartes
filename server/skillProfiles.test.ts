import assert from 'node:assert/strict';
import test from 'node:test';
import {
  CYBER_SKILL_PROFILES,
  expandBilingualReQuery,
  isOffensiveExcludedSubdomain,
  normalizeSkillSubdomain,
  resolveSkillProfileSubdomains,
} from './skillProfiles.ts';

test('skillProfiles normalizes real subdomain aliases and blocks offensive subdomains', () => {
  assert.equal(normalizeSkillSubdomain('firmware-analysis'), 'hardware-firmware-security');
  assert.equal(normalizeSkillSubdomain('firmware-security'), 'hardware-firmware-security');
  assert.equal(normalizeSkillSubdomain('red-team'), 'red-teaming');
  assert.equal(normalizeSkillSubdomain('ot-security'), 'ot-ics-security');
  assert.equal(isOffensiveExcludedSubdomain('red-team'), true);
  assert.equal(isOffensiveExcludedSubdomain('penetration-testing'), true);
  assert.equal(isOffensiveExcludedSubdomain('malware-analysis'), false);

  const full = resolveSkillProfileSubdomains(['full-defensive']);
  assert.ok(!full.subdomains.includes('red-teaming'));
  assert.ok(!full.subdomains.includes('red-team'));
  assert.ok(!full.subdomains.includes('penetration-testing'));
  assert.ok(full.subdomains.includes('mobile-security'));
  assert.ok(full.subdomains.includes('endpoint-security'));
  assert.ok(CYBER_SKILL_PROFILES.some((p) => p.id === 're-core' && p.defaultEnabled));
});

test('expandBilingualReQuery enriches French queries with English RE terms', () => {
  const res = expandBilingualReQuery('débordement mémoire binaire');
  assert.ok(res.addedTerms.includes('overflow'));
  assert.ok(res.addedTerms.includes('memory'));
  assert.ok(res.addedTerms.includes('binary'));
  assert.ok(res.expanded.includes('débordement'));
});
