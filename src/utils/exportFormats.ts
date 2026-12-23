import type { AuditRunResult, BugReportItem, BugSeverity } from '../types/audit';
import { isCppSourceCode, severityWeight } from './auditLogic';

function mapSeverityToSarifLevel(severity: BugSeverity): 'error' | 'warning' | 'note' {
  switch (severity) {
    case 'critique':
    case 'elevee':
      return 'error';
    case 'moyenne':
      return 'warning';
    case 'faible':
      return 'note';
  }
}

export function formatSarifReport(audit: AuditRunResult): string {
  const sorted = [...audit.bugReports].sort(
    (a, b) => severityWeight(b.severity) - severityWeight(a.severity),
  );

  const rules = sorted.map((bug) => ({
    id: bug.id,
    name: bug.category.replace(/\s+/g, ''),
    shortDescription: { text: bug.title },
    fullDescription: { text: bug.rootCause },
    defaultConfiguration: {
      level: mapSeverityToSarifLevel(bug.severity),
    },
    properties: {
      severity: bug.severity,
      targetFunction: bug.affectedFunction,
      dependencyImpact: bug.dependencyImpact,
    },
  }));

  const isCpp = audit.language === 'c' && isCppSourceCode(audit.sourceCode);
  const artifactUri =
    audit.language === 'python'
      ? 'target_module.py'
      : audit.language === 'c'
        ? isCpp
          ? 'target.cpp'
          : 'target.c'
        : audit.language === 'binary'
          ? audit.binaryInspection?.fileName || 'target.elf'
          : audit.language === 'javascript'
            ? 'target.mjs'
            : 'target.ts';

  const results = sorted.map((bug) => ({
    ruleId: bug.id,
    level: mapSeverityToSarifLevel(bug.severity),
    message: {
      text: `${bug.title} — Entrée déclenchante: ${bug.failingInput}. Observé: ${bug.observedBehavior}. Attendu: ${bug.expectedBehavior}.`,
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: artifactUri },
        },
        logicalLocations: [
          {
            name: bug.affectedFunction || audit.targetFunction,
            kind: 'function',
          },
        ],
      },
    ],
    fixes: bug.recommendedPatch
      ? [
          {
            description: { text: `Correctif recommandé (${bug.id})` },
          },
        ]
      : undefined,
    properties: {
      testId: bug.testId,
      confidenceNote: bug.confidenceNote,
      verifiedPatch: Boolean(audit.patchVerifications?.[bug.id]?.verified),
    },
  }));

  const sarif = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'Jedi',
            informationUri: 'https://jedi.local',
            version: '1.1.0',
            rules,
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            properties: {
              projectName: audit.projectName,
              language: audit.language,
              profile: audit.profile,
              model: `${audit.providerId}/${audit.modelId}`,
              isolation: audit.isolation ?? null,
              coverageLinePct: audit.coverage?.linePct ?? null,
              mutationScorePct: audit.mutationReport?.mutationScorePct ?? null,
              fuzzExecutions: audit.fuzzReport?.totalExecutions ?? null,
              fuzzCounterExamples: audit.fuzzReport?.counterExamples.length ?? null,
              astCyclomaticComplexity: audit.astSlice?.cyclomaticComplexity ?? null,
              webProbeReport: audit.webProbeReport ?? null,
              cveScanMeta: audit.cveScanMeta ?? null,
              limitations: audit.limitations ?? [],
              workerJobs: audit.workerJobs ?? [],
              consolidatedVerdict: audit.consolidatedVerdict ?? null,
            },
          },
        ],
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}

function escapeXml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

export function formatJUnitXmlReport(audit: AuditRunResult): string {
  const tests = audit.testResults.length;
  const failures = audit.testResults.filter((r) => r.status === 'failed').length;
  const errors = audit.testResults.filter((r) => r.status === 'error' || r.status === 'timeout').length;
  const timeSec = (audit.totalDurationMs / 1000).toFixed(3);

  const casesXml = audit.testResults
    .map((r) => {
      const dur = (r.durationMs / 1000).toFixed(3);
      const name = escapeXml(`[${r.id}] ${r.title}`);
      const classname = escapeXml(`${audit.projectName}.${audit.targetFunction}`);
      if (r.status === 'passed') {
        return `    <testcase classname="${classname}" name="${name}" time="${dur}" />`;
      }
      const tag = r.status === 'failed' ? 'failure' : 'error';
      const msg = escapeXml(r.errorMessage || r.stderr || 'Échec sandbox');
      const body = escapeXml(r.stackTrace || r.stderr || msg);
      return `    <testcase classname="${classname}" name="${name}" time="${dur}">\n      <${tag} message="${msg}" type="${escapeXml(r.category)}">${body}</${tag}>\n    </testcase>`;
    })
    .join('\n');

  return `<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="Jedi" tests="${tests}" failures="${failures}" errors="${errors}" time="${timeSec}">
  <testsuite name="${escapeXml(audit.projectName)}" tests="${tests}" failures="${failures}" errors="${errors}" time="${timeSec}" timestamp="${escapeXml(audit.createdAt)}">
${casesXml}
  </testsuite>
</testsuites>
`;
}

export function formatReproducerScript(audit: AuditRunResult, bug: BugReportItem): string {
  const isCpp = audit.language === 'c' && isCppSourceCode(audit.sourceCode);
  const filename =
    audit.language === 'python'
      ? 'target_module.py'
      : audit.language === 'c'
        ? isCpp
          ? 'target.cpp'
          : 'target.c'
        : audit.language === 'binary'
          ? 'target_disasm.asm'
          : audit.language === 'javascript'
            ? 'target.mjs'
            : 'target.ts';
  const testFile =
    audit.language === 'python'
      ? 'test_target.py'
      : audit.language === 'c'
        ? isCpp
          ? 'test_target.cpp'
          : 'test_target.c'
        : audit.language === 'binary'
          ? 'test_target.c'
          : audit.language === 'javascript'
            ? 'target.test.mjs'
            : 'target.test.ts';

  const runCmd =
    audit.language === 'python'
      ? 'python3 -m unittest test_target.py -v'
      : audit.language === 'c'
        ? isCpp
          ? 'g++ -std=c++17 -Wall -Wextra -g -fsanitize=address,undefined test_target.cpp -o repro_bin -lm && ./repro_bin'
          : 'gcc -Wall -Wextra -g -fsanitize=address,undefined test_target.c -o repro_bin -lm && ./repro_bin'
        : audit.language === 'binary'
          ? 'echo "Monter le binaire ELF RO (chmod 0444) et exécuter le harnais C ASan/UBSan:" && gcc -Wall -g -fsanitize=address,undefined test_target.c -ldl -o repro_bin && ./repro_bin'
          : `node --test --test-name-pattern="${bug.testId}" ${testFile}`;

  const seed = audit.sandboxOptions?.randomSeed ?? 42;
  const clock = audit.sandboxOptions?.deterministicClockIso ?? '2026-01-01T00:00:00Z';

  return `#!/usr/bin/env bash
set -euo pipefail
# Jedi Reproducer Bundle — ${bug.id} (${bug.title})
# Projet : ${audit.projectName}
# Cible  : ${bug.affectedFunction} | Langage : ${audit.language}
# Entrée déclenchante : ${bug.failingInput.replace(/\n/g, ' ')}

WORKDIR="$(mktemp -d /tmp/jedi-repro-${bug.id.toLowerCase()}-XXXXXX)"
trap 'rm -rf "$WORKDIR"' EXIT
cd "$WORKDIR"

export JEDI_RANDOM_SEED="${seed}"
export JEDI_FAKETIME="${clock}"

cat <<'__JEDI_SRC_EOF__' > "${filename}"
${audit.sourceCode}
__JEDI_SRC_EOF__
chmod 0444 "${filename}"

cat <<'__JEDI_TEST_EOF__' > "${testFile}"
${audit.generatedTestCode}
__JEDI_TEST_EOF__

echo "[Jedi] Reproduction isolée de ${bug.id} (${bug.testId}) dans $WORKDIR..."
${audit.language === 'binary' ? 'echo "Note: copiez votre binaire ELF cible en lecture seule dans $WORKDIR avant exécution."\n' : ''}${runCmd}
`;
}

export function formatMarkdownReport(audit: AuditRunResult): string {
  const lines: string[] = [];
  lines.push(`# Dossier Verdict Jedi — ${audit.projectName}`);
  lines.push('');
  lines.push(`- **Cible** : \`${audit.targetFunction}\``);
  lines.push(`- **Langage** : ${audit.language}`);
  lines.push(`- **Date** : ${audit.createdAt}`);
  lines.push(`- **Modèle orchestrateur** : ${audit.providerId}/${audit.modelId}`);
  if (audit.suspicionNotes) {
    lines.push(`- **Intuition / Soupçon** : ${audit.suspicionNotes}`);
  }
  lines.push('');

  lines.push('## Synthèse exécutive');
  lines.push(audit.executiveSummary || 'Aucun résumé disponible.');
  lines.push('');

  if (audit.coverage || audit.mutationReport || audit.fuzzReport) {
    lines.push('## Couverture, Fuzzing & Mutation');
    if (audit.coverage) {
      lines.push(`- **Couverture lignes** : ${audit.coverage.linePct}%`);
    }
    if (audit.fuzzReport) {
      lines.push(
        `- **Fuzzing greybox** : ${audit.fuzzReport.totalExecutions} exécutions (pic ${audit.fuzzReport.peakLineCoveragePct}%), ${audit.fuzzReport.counterExamples.length} contre-exemple(s)`,
      );
    }
    if (audit.mutationReport) {
      lines.push(`- **Score de mutation** : ${audit.mutationReport.mutationScorePct}%`);
    }
    lines.push('');
  }

  lines.push(`## Failles prouvées (${audit.bugReports.length})`);
  if (audit.bugReports.length === 0) {
    lines.push('Aucune anomalie déclenchée sur l’enveloppe testée.');
    lines.push('');
  } else {
    for (const bug of audit.bugReports) {
      const verif = audit.patchVerifications?.[bug.id];
      lines.push(`### [${bug.severity.toUpperCase()}] ${bug.id} — ${bug.title}`);
      lines.push(`- **Fonction** : \`${bug.affectedFunction}\` (${bug.category})`);
      lines.push(`- **Entrée déclenchante** : \`${bug.failingInput}\``);
      lines.push(`- **Observé** : ${bug.observedBehavior}`);
      lines.push(`- **Attendu** : ${bug.expectedBehavior}`);
      lines.push(`- **Cause racine** : ${bug.rootCause}`);
      if (verif) {
        const totalAfter = verif.afterPassed + verif.afterFailed;
        lines.push(
          `- **Vérification correctif (Triple Barrière)** : ${verif.verified ? 'VALIDÉ EN SANDBOX' : 'NON VALIDÉ'} (${verif.afterPassed}/${totalAfter} tests)`,
        );
      }
      if (bug.recommendedPatch) {
        lines.push('```');
        lines.push(bug.recommendedPatch);
        lines.push('```');
      }
      lines.push('');
    }
  }

  if (audit.cveFindings && audit.cveFindings.length > 0) {
    lines.push(`## Reconnaissance CVE & CWE (${audit.cveFindings.length})`);
    for (const cve of audit.cveFindings) {
      lines.push(
        `- **${cve.cveId}** (${cve.packageName} / ${cve.ecosystem}) — ${cve.severity.toUpperCase()}${typeof cve.cvssScore === 'number' ? ` (CVSS ${cve.cvssScore})` : ''} [${cve.certainty} · ${cve.sourceEngine}] : ${cve.summary}`,
      );
      if (cve.codeComparison) {
        lines.push(`  - *Comparaison code* : ${cve.codeComparison}`);
      }
    }
    lines.push('');
  }

  if (audit.diagrams && audit.diagrams.length > 0) {
    lines.push('## Schémas d’analyse (Mermaid)');
    for (const d of audit.diagrams) {
      lines.push(`### ${d.title}`);
      lines.push('```mermaid');
      lines.push(d.mermaidCode);
      lines.push('```');
      lines.push('');
    }
  }

  if (audit.webProbeReport) {
    lines.push('## Sondes HTTP Loopback (Web / OpenAPI)');
    lines.push(
      `- **Serveur démarré** : ${audit.webProbeReport.booted ? 'Oui' : 'Non'} (${audit.webProbeReport.framework}) · ${audit.webProbeReport.routesDiscovered} route(s), ${audit.webProbeReport.probesExecuted} sonde(s)`,
    );
    lines.push(`- **Note** : ${audit.webProbeReport.honestNote}`);
    for (const f of audit.webProbeReport.findings) {
      lines.push(`  - [${f.vulnerable ? 'VULNÉRABLE' : 'OK'}] \`${f.method} ${f.path}\` (${f.probeKind}, HTTP ${f.statusCode}) : ${f.detail}`);
    }
    lines.push('');
  }

  if (audit.workerJobs && audit.workerJobs.length > 0) {
    lines.push(`## Système 2 — Worker Lourd Externe (${audit.workerJobs.length} tâche(s))`);
    if (audit.consolidatedVerdict) {
      lines.push(
        `- **Verdict consolidé (Système 1 + Système 2)** : ${audit.consolidatedVerdict.combinedPassed} réussi(s) / ${audit.consolidatedVerdict.combinedFailed} échec(s) · Ghidra=${audit.consolidatedVerdict.ghidraDecompiledCount} fn · Playwright=${audit.consolidatedVerdict.playwrightFindingsCount} sonde(s)`,
      );
    }
    for (const wj of audit.workerJobs) {
      lines.push(`### [${wj.status.toUpperCase()}] ${wj.id} — ${wj.kind}`);
      lines.push(`- **Résumé** : ${wj.result?.summary || wj.payloadSummary}`);
      if (wj.result?.decompiledFunctions && wj.result.decompiledFunctions.length > 0) {
        lines.push(`- **Fonctions décompilées Ghidra** : ${wj.result.decompiledFunctions.map((f) => `${f.name}@${f.address}`).join(', ')}`);
      }
      if (wj.error) {
        lines.push(`- **Erreur** : ${wj.error}`);
      }
      lines.push('');
    }
  }

  if (audit.limitations && audit.limitations.length > 0) {
    const resolvedSet = new Set(audit.consolidatedVerdict?.resolvedLimitationIds ?? []);
    lines.push('## Périmètre réel & Limites techniques honnêtes');
    for (const lim of audit.limitations) {
      const resolvedTag = resolvedSet.has(lim.id) ? ' · RÉSOLU PAR SYSTÈME 2' : '';
      lines.push(`### [${lim.severity.toUpperCase()} · ${lim.scope}${resolvedTag}] ${lim.title}`);
      lines.push(`- **Ce qui a été fait** : ${lim.whatWasDone}`);
      lines.push(`- **Ce qui n’a pas pu être fait** : ${lim.whatCouldNotBeDone}`);
      lines.push(`- **Raison** : ${lim.reason}`);
      if (lim.suggestedWorkaround) {
        lines.push(`- **Contournement recommandé** : ${lim.suggestedWorkaround}`);
      }
      lines.push('');
    }
  }

  if (audit.deepWebSources && audit.deepWebSources.length > 0) {
    lines.push('## Sources Deep Web & Advisories');
    for (const src of audit.deepWebSources) {
      const href = src.url || src.uri;
      lines.push(`- [${src.title || href}](${href})`);
    }
    lines.push('');
  }

  return lines.join('\n');
}

export function downloadTextFile(filename: string, content: string, mimeType = 'text/plain;charset=utf-8'): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

