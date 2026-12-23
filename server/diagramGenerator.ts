import type {
  AuditDiagram,
  AuditDiagramEdge,
  AuditDiagramNode,
  AuditDiagramSequenceStep,
  AuditRunResult,
} from '../src/types/audit.ts';
import { isSandboxNetworkIsolationEnabled } from './sandboxNetworkPolicy.ts';

function safeMermaidId(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9_]/g, '_').replace(/^(\d)/, 'n_$1') || 'node';
}

function escapeMermaidLabel(raw: string): string {
  return raw.replace(/["`<>]/g, "'").replace(/\n/g, ' ').slice(0, 64);
}

/**
 * Génère automatiquement des schémas factuels à partir des résultats réels d'épreuve :
 * 1. Source-to-Sink (chemin d'appel & impact)
 * 2. Diagramme de séquence (Entrée / Loopback / Sandbox / Défaillance)
 * 3. Comparatif d'états Avant / Après Correctif
 */
export function generateAuditDiagrams(run: AuditRunResult): AuditDiagram[] {
  const diagrams: AuditDiagram[] = [];
  const target = run.targetFunction || 'cible';
  const primaryBug = run.bugReports[0];
  const failingTests = run.testResults.filter((t) => t.status !== 'passed');

  // 1. Source-to-Sink Architecture Diagram
  const s2sNodes: AuditDiagramNode[] = [];
  const s2sEdges: AuditDiagramEdge[] = [];
  const seenIds = new Set<string>();

  const addNode = (n: AuditDiagramNode) => {
    if (seenIds.has(n.id)) return;
    seenIds.add(n.id);
    s2sNodes.push(n);
  };

  addNode({
    id: 'entry_input',
    label: primaryBug ? `Entrée fautive (${primaryBug.failingInput.slice(0, 28)})` : 'Entrée / Appelant externe',
    kind: 'entry',
    status: 'entry',
    detail: run.suspicionNotes ? `Intuition : ${run.suspicionNotes.slice(0, 80)}` : 'Vecteur d’entrée sandbox',
  });

  // Upstream callers from parsedArchitecture
  const archEdges = run.parsedArchitecture?.edges ?? [];
  const archNodes = run.parsedArchitecture?.nodes ?? [];
  const targetArchNode = archNodes.find(
    (n) => n.name.toLowerCase().includes(target.toLowerCase()) || n.id.toLowerCase().includes(target.toLowerCase()),
  );

  const upstreamCallers = targetArchNode
    ? archEdges
        .filter((e) => e.to === targetArchNode.id)
        .map((e) => archNodes.find((n) => n.id === e.from))
        .filter((n): n is NonNullable<typeof n> => Boolean(n))
        .slice(0, 2)
    : [];

  let prevId = 'entry_input';
  for (const caller of upstreamCallers) {
    const cid = `caller_${safeMermaidId(caller.id)}`;
    addNode({
      id: cid,
      label: caller.name,
      kind: caller.kind,
      status: 'hop',
      detail: caller.file || caller.riskNote,
    });
    s2sEdges.push({ from: prevId, to: cid, label: 'transmet', critical: false });
    prevId = cid;
  }

  const targetId = 'target_fn';
  addNode({
    id: targetId,
    label: target,
    kind: run.language,
    status: primaryBug ? 'vulnerable' : 'guarded',
    detail: primaryBug ? primaryBug.rootCause.slice(0, 100) : 'Aucune anomalie déclenchée sur l’enveloppe testée',
    lineRef: run.astSlice ? `L${run.astSlice.startLine}-L${run.astSlice.endLine}` : undefined,
  });
  s2sEdges.push({
    from: prevId,
    to: targetId,
    label: primaryBug ? 'déclenche' : 'exécute',
    critical: Boolean(primaryBug),
  });

  const downstreamSinks = targetArchNode
    ? archEdges
        .filter((e) => e.from === targetArchNode.id)
        .map((e) => ({
          edge: e,
          node: archNodes.find((n) => n.id === e.to),
        }))
        .filter((x): x is { edge: typeof x.edge; node: NonNullable<typeof x.node> } => Boolean(x.node))
        .slice(0, 3)
    : [];

  if (downstreamSinks.length > 0) {
    for (const sink of downstreamSinks) {
      const sid = `sink_${safeMermaidId(sink.node.id)}`;
      addNode({
        id: sid,
        label: sink.node.name,
        kind: sink.node.kind,
        status: primaryBug ? 'sink' : 'hop',
        detail: sink.node.riskNote || sink.edge.relation,
      });
      s2sEdges.push({
        from: targetId,
        to: sid,
        label: sink.edge.relation || 'impacte',
        critical: Boolean(primaryBug || sink.edge.critical),
      });
    }
  } else {
    addNode({
      id: 'outcome_sink',
      label: primaryBug ? `Crash / Violation (${primaryBug.category})` : 'Sortie conforme & invariants OK',
      kind: 'outcome',
      status: primaryBug ? 'sink' : 'fixed',
      detail: primaryBug ? primaryBug.observedBehavior.slice(0, 100) : `${run.testResults.length} test(s) passés`,
    });
    s2sEdges.push({
      from: targetId,
      to: 'outcome_sink',
      label: primaryBug ? 'produit' : 'valide',
      critical: Boolean(primaryBug),
    });
  }

  const mermaidS2S = [
    'flowchart LR',
    ...s2sNodes.map((n) => `  ${safeMermaidId(n.id)}["${escapeMermaidLabel(n.label)}"]`),
    ...s2sEdges.map(
      (e) =>
        `  ${safeMermaidId(e.from)} ${e.critical ? '==>' : '-->'}|"${escapeMermaidLabel(e.label)}"| ${safeMermaidId(e.to)}`,
    ),
  ].join('\n');

  diagrams.push({
    id: 'diag-source-to-sink',
    kind: 'source_to_sink',
    title: 'Chemin Source-to-Sink & Impact Architectural',
    subtitle: primaryBug
      ? `Chaîne d'exploitation prouvée vers ${primaryBug.affectedFunction}`
      : `Flux d'exécution vérifié autour de ${target}`,
    mermaidCode: mermaidS2S,
    nodes: s2sNodes,
    edges: s2sEdges,
  });

  // 2. Sequence Diagram (Sandbox, Loopback, Fuzz/Tests, Failure)
  const seqSteps: AuditDiagramSequenceStep[] = [
    {
      from: 'Intuition / Harnais',
      to: 'Sandbox RO (0444)',
      label: `Monte ${run.projectName} (${run.language}) sous ${isSandboxNetworkIsolationEnabled() ? 'CLONE_NEWNET' : 'unshare + réseau hôte complet'}`,
      kind: 'call',
    },
  ];

  if (run.fuzzReport && run.fuzzReport.totalExecutions > 0) {
    seqSteps.push({
      from: 'Fuzzer Greybox',
      to: target,
      label: `${run.fuzzReport.totalExecutions} exécutions (pic ${run.fuzzReport.peakLineCoveragePct}% lignes)`,
      kind: 'call',
    });
  }

  if (run.isolation?.networkMockHits?.length) {
    const hit = run.isolation.networkMockHits[0];
    seqSteps.push({
      from: target,
      to: 'Loopback 127.0.0.1',
      label: `${hit.method} ${hit.path} -> HTTP ${hit.statusCode} (${hit.mode})`,
      kind: hit.statusCode >= 500 ? 'fault' : 'response',
    });
  }

  if (primaryBug) {
    seqSteps.push({
      from: 'Harnais',
      to: target,
      label: `Envoie contre-exemple minimal : ${primaryBug.failingInput.slice(0, 48)}`,
      kind: 'call',
    });
    seqSteps.push({
      from: target,
      to: 'Oracle / Sanitizer',
      label: `Défaillance prouvée : ${primaryBug.observedBehavior.slice(0, 60)}`,
      kind: 'crash',
    });
  } else {
    seqSteps.push({
      from: target,
      to: 'Oracle / Assertions',
      label: `${run.testResults.length - failingTests.length}/${run.testResults.length} scénarios réussis`,
      kind: 'response',
    });
  }

  const patchVerif = primaryBug ? run.patchVerifications?.[primaryBug.id] : undefined;
  if (patchVerif?.verified) {
    const totalAfter = patchVerif.afterPassed + patchVerif.afterFailed;
    seqSteps.push({
      from: 'Correctif Vérifié',
      to: 'Triple Barrière',
      label: `Contre-exemple OK + ${patchVerif.afterPassed}/${totalAfter} tests OK`,
      kind: 'guard',
    });
  }

  const mermaidSeq = [
    'sequenceDiagram',
    ...seqSteps.map((s) => {
      const arrow = s.kind === 'crash' || s.kind === 'fault' ? '--x' : s.kind === 'response' ? '-->>' : '->>';
      return `  ${safeMermaidId(s.from)}${arrow}${safeMermaidId(s.to)}: ${escapeMermaidLabel(s.label)}`;
    }),
  ].join('\n');

  diagrams.push({
    id: 'diag-sequence',
    kind: 'sequence',
    title: 'Diagramme de Séquence d’Épreuve en Sandbox',
    subtitle: 'Chronologie exacte des appels confinés, injections et observations',
    mermaidCode: mermaidSeq,
    nodes: [],
    edges: [],
    sequenceSteps: seqSteps,
  });

  // 3. State Comparison (Before / After Patch)
  if (primaryBug) {
    const patchVerified = Boolean(patchVerif?.verified);
    const stNodes: AuditDiagramNode[] = [
      { id: 'st_input', label: `Entrée : ${primaryBug.failingInput.slice(0, 32)}`, kind: 'entry', status: 'entry' },
      { id: 'st_before', label: `Avant Patch (${target})`, kind: 'state', status: 'vulnerable', detail: primaryBug.observedBehavior.slice(0, 80) },
      { id: 'st_crash', label: `Faille : ${primaryBug.severity.toUpperCase()}`, kind: 'sink', status: 'sink' },
      {
        id: 'st_after',
        label: patchVerified ? 'Après Patch (Vérifié Sandbox)' : 'Correctif proposé (Non vérifié)',
        kind: 'guard',
        status: patchVerified ? 'fixed' : 'guarded',
        detail: primaryBug.expectedBehavior.slice(0, 80),
      },
      { id: 'st_ok', label: 'Invariant préservé / Rejet propre', kind: 'outcome', status: 'fixed' },
    ];
    const stEdges: AuditDiagramEdge[] = [
      { from: 'st_input', to: 'st_before', label: 'sans garde', critical: true },
      { from: 'st_before', to: 'st_crash', label: 'viole invariant', critical: true },
      { from: 'st_input', to: 'st_after', label: 'avec garde / validation', critical: false },
      { from: 'st_after', to: 'st_ok', label: patchVerified ? 'prouvé OK' : 'attendu', critical: false },
    ];
    const mermaidState = [
      'flowchart TB',
      ...stNodes.map((n) => `  ${n.id}["${escapeMermaidLabel(n.label)}"]`),
      ...stEdges.map((e) => `  ${e.from} ${e.critical ? '==>' : '-->'}|"${escapeMermaidLabel(e.label)}"| ${e.to}`),
    ].join('\n');

    diagrams.push({
      id: 'diag-state-comparison',
      kind: 'state_comparison',
      title: 'Comparatif Avant / Après Correctif',
      subtitle: patchVerified ? 'Triple barrière validée en sandbox' : 'Transition fautive vs garde proposée',
      mermaidCode: mermaidState,
      nodes: stNodes,
      edges: stEdges,
    });
  }

  return diagrams;
}
