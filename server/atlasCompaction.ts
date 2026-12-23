import type {
  ArchEdge,
  ArchNode,
  CarteEdgeMeta,
  CarteNodeMeta,
  SoftwareProject,
} from '../src/types/architecture.ts';

/**
 * Limites du graphe compact persisté et renvoyé aux clients.
 * La vue compacte charge au plus 200 nœuds et 600 arêtes ;
 * persister le payload complet de très gros binaires (plusieurs centaines de Mo) bloque
 * SQLite/JSON et dépasse la limite de réponse HTTP/MCP du client.
 */
export const ATLAS_COMPACT_NODE_LIMIT = 200;
export const ATLAS_COMPACT_EDGE_LIMIT = 600;

const MAX_NODE_EXPORTS = 32;
const MAX_NODE_SUMMARY_CHARS = 800;
const MAX_INDIRECT_SITES = 16;
const MAX_INDIRECT_TARGETS = 16;
const MAX_DATA_REFERENCES = 16;
const MAX_REFERENCED_STRINGS = 16;
const MAX_EDGE_CALL_BINDINGS = 8;

function compactNodeMeta(meta: CarteNodeMeta): CarteNodeMeta {
  const {
    indirectSites,
    referencesDonnees,
    referencedStrings,
    dynamicResolution,
    ...rest
  } = meta;

  const compact: Record<string, unknown> = { ...rest };
  if (Array.isArray(indirectSites) && indirectSites.length > 0) {
    compact.indirectSites = indirectSites.slice(0, MAX_INDIRECT_SITES).map((site) => ({
      ...site,
      cibles: Array.isArray(site.cibles)
        ? site.cibles.slice(0, MAX_INDIRECT_TARGETS)
        : [],
    }));
    compact.indirectSiteCount = indirectSites.length;
  }
  if (Array.isArray(referencesDonnees) && referencesDonnees.length > 0) {
    compact.referencesDonnees = referencesDonnees.slice(0, MAX_DATA_REFERENCES);
  }
  if (Array.isArray(referencedStrings) && referencedStrings.length > 0) {
    compact.referencedStrings = referencedStrings.slice(0, MAX_REFERENCED_STRINGS);
  }
  if (dynamicResolution) {
    compact.dynamicResolution = {
      ...dynamicResolution,
      resolvedStrings: Array.isArray(dynamicResolution.resolvedStrings)
        ? dynamicResolution.resolvedStrings.slice(0, 40)
        : [],
      resolvedApis: Array.isArray(dynamicResolution.resolvedApis)
        ? dynamicResolution.resolvedApis.slice(0, 40)
        : [],
    };
  }
  return compact as unknown as CarteNodeMeta;
}

export function compactAtlasNode(node: ArchNode): ArchNode {
  const compact: ArchNode = {
    ...node,
    exports: Array.isArray(node.exports) ? node.exports.slice(0, MAX_NODE_EXPORTS) : [],
    summary:
      typeof node.summary === 'string' && node.summary.length > MAX_NODE_SUMMARY_CHARS
        ? node.summary.slice(0, MAX_NODE_SUMMARY_CHARS)
        : (node.summary ?? ''),
  };
  if (node.carteMeta) {
    compact.carteMeta = compactNodeMeta(node.carteMeta);
  } else {
    delete compact.carteMeta;
  }
  return compact;
}

function compactEdgeMeta(meta: CarteEdgeMeta): CarteEdgeMeta {
  return { ...meta };
}

export function compactAtlasEdge(edge: ArchEdge): ArchEdge {
  const compact: ArchEdge = {
    id: edge.id,
    source: edge.source,
    target: edge.target,
    kind: edge.kind,
    weight: edge.weight,
  };
  if (Array.isArray(edge.callBindings) && edge.callBindings.length > 0) {
    compact.callBindings = edge.callBindings.slice(0, MAX_EDGE_CALL_BINDINGS);
  }
  if (edge.carteMeta) {
    compact.carteMeta = compactEdgeMeta(edge.carteMeta);
  }
  return compact;
}

export function compactProjectCarteMeta(
  meta: SoftwareProject['carteMeta'],
): SoftwareProject['carteMeta'] {
  if (!meta) return undefined;
  const compact = { ...meta };
  if (Array.isArray(compact.zonesNonCartographiees) && compact.zonesNonCartographiees.length > 200) {
    compact.zonesNonCartographiees = compact.zonesNonCartographiees.slice(0, 200);
  }
  if (Array.isArray(compact.desaccordsMoteurs) && compact.desaccordsMoteurs.length > 200) {
    compact.desaccordsMoteurs = compact.desaccordsMoteurs.slice(0, 200);
  }
  if (Array.isArray(compact.obfuscationSignals) && compact.obfuscationSignals.length > 100) {
    compact.obfuscationSignals = compact.obfuscationSignals.slice(0, 100);
  }
  return compact;
}

/**
 * Produit une vue compacte et auto-suffisante d'un projet Atlas :
 * - au plus ATLAS_COMPACT_NODE_LIMIT nœuds (les plus connectés, ordre d'origine conservé) ;
 * - au plus ATLAS_COMPACT_EDGE_LIMIT arêtes dont les deux extrémités sont conservées ;
 * - métadonnées de nœuds débarrassées des tableaux massifs (indirectSites, références).
 */
export function buildCompactAtlasProject(project: SoftwareProject): SoftwareProject {
  let selectedNodes: ArchNode[];

  if (project.nodes.length <= ATLAS_COMPACT_NODE_LIMIT) {
    selectedNodes = project.nodes;
  } else {
    const degree = new Map<string, number>();
    for (const edge of project.edges) {
      degree.set(edge.source, (degree.get(edge.source) ?? 0) + 1);
      degree.set(edge.target, (degree.get(edge.target) ?? 0) + 1);
    }
    const ranked = [...project.nodes].sort(
      (a, b) => (degree.get(b.id) ?? 0) - (degree.get(a.id) ?? 0),
    );
    const keep = new Set(ranked.slice(0, ATLAS_COMPACT_NODE_LIMIT).map((node) => node.id));
    selectedNodes = project.nodes.filter((node) => keep.has(node.id));
  }

  const keptIds = new Set(selectedNodes.map((node) => node.id));
  const edges: ArchEdge[] = [];
  for (const edge of project.edges) {
    if (edges.length >= ATLAS_COMPACT_EDGE_LIMIT) break;
    if (keptIds.has(edge.source) && keptIds.has(edge.target)) {
      edges.push(compactAtlasEdge(edge));
    }
  }

  return {
    ...project,
    strata: project.strata ?? [],
    nodes: selectedNodes.map(compactAtlasNode),
    edges,
    carteMeta: compactProjectCarteMeta(project.carteMeta),
  };
}
