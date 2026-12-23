import type { ArchNode, SoftwareProject } from '../types/architecture';
import type { ArchitectureContext, DependencyEdge, DependencyNode, SupportedLanguage } from '../types/audit';

/**
 * Converts any Atlas SoftwareProject into Jedi's canonical ArchitectureContext
 * so the GPS index and LLM subagents can explore it without manual JSON copy-paste.
 */
export function softwareProjectToArchitectureContext(project: SoftwareProject): ArchitectureContext {
  const nodes: DependencyNode[] = project.nodes.map((n: ArchNode) => {
    let kind: DependencyNode['kind'] = 'module';
    if (n.kind === 'gateway' || n.kind === 'ui') kind = 'external';
    else if (n.kind === 'storage') kind = 'datastore';
    else if (n.carteMeta || n.exports.length > 0) kind = 'function';

    const riskParts: string[] = [];
    if (n.carteMeta?.fragmentePossible) riskParts.push('fragmenté/obfusqué possible');
    if (n.carteMeta?.cffDetected) riskParts.push('Control-Flow Flattening');
    const indirectCount =
      (n.carteMeta as { indirectSiteCount?: number } | undefined)?.indirectSiteCount ??
      n.carteMeta?.indirectSites?.length ??
      0;
    if (indirectCount > 0) riskParts.push(`${indirectCount} appel(s) indirect(s)`);
    if (n.complexity && n.complexity >= 15) riskParts.push(`complexité=${n.complexity}`);

    return {
      id: n.id,
      name: n.aiRename?.suggestedName ? `${n.aiRename.suggestedName} (${n.name})` : n.name,
      kind,
      riskNote: riskParts.length > 0 ? riskParts.join(' · ') : undefined,
      address: n.carteMeta?.debut,
      sizeBytes: n.carteMeta?.taille,
      section: n.carteMeta?.sectionName,
      file: n.path,
    };
  });

  const edges: DependencyEdge[] = project.edges.map((e) => ({
    from: e.source,
    to: e.target,
    relation: e.kind,
    critical: e.carteMeta?.callType === 'indirect' || e.weight >= 3,
  }));

  return {
    rawInput: JSON.stringify({ projectId: project.id, name: project.name, nodes, edges }),
    nodes,
    edges,
    summary: `${project.name} (${project.language}) — ${nodes.length} nœuds, ${edges.length} arêtes`,
  };
}

export function inferJediLanguageFromProject(project: SoftwareProject, node?: ArchNode): SupportedLanguage {
  if (project.binaryArtifactId || project.carteMeta?.binaire?.format && project.carteMeta.binaire.format !== 'SOURCE') {
    return 'binary';
  }
  const lang = `${node?.codeLanguage || ''} ${project.language}`.toLowerCase();
  if (lang.includes('python')) return 'python';
  if (lang.includes('c++') || /\bc\b/.test(lang)) return 'c';
  if (lang.includes('javascript') && !lang.includes('typescript')) return 'javascript';
  if (lang.includes('asm') || lang.includes('elf') || lang.includes('pe32') || lang.includes('mach') || lang.includes('wasm') || lang.includes('apk')) {
    return 'binary';
  }
  return 'typescript';
}
