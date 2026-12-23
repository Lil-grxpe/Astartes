import type {
  ArchEdge,
  ArchNode,
  ArchStratum,
  CarteConfidence,
  CarteIndirectSiteMeta,
  CarteProjectMeta,
  NodeKind,
  SoftwareProject,
} from '../types/architecture';

export interface CarteRawFunction {
  debut: string;
  fin: string;
  taille: number;
  nom: string;
  type: 'interne' | 'externe' | string;
  confiance: CarteConfidence | string;
  fragmente_possible: boolean;
  moteurs: string[];
  references_donnees?: string[];
}

export interface CarteRawCall {
  depuis: string;
  depuis_fonction: string | null;
  type: 'direct' | 'queue' | string;
  cible: string;
  confiance: CarteConfidence | string;
}

export interface CarteRawIndirectCall {
  depuis: string;
  depuis_fonction: string | null;
  type: 'indirect' | string;
  genre: 'appel' | 'saut' | string;
  resolution: 'ghidra_ref' | 'relocation_candidates' | 'non_resolu' | string;
  cibles: string[];
  confiance: CarteConfidence | string;
}

export interface CarteJsonDocument {
  schema: number;
  binaire: {
    nom: string;
    sha256: string;
    taille: number;
    format: string;
    machine: string;
    image_base: string;
  };
  moteurs?: {
    primaire?: string;
    secondaire?: string | null;
    versions?: Record<string, string | null>;
  };
  confiance_definition?: Record<string, string>;
  couverture?: {
    instructions_dans_fonctions: number;
    instructions_total: number;
    pct: number;
  };
  compteurs?: {
    fonctions: number;
    appels_directs: number;
    appels_queue: number;
    sites_indirects: number;
    desaccords: number;
    fragmente_possible: number;
    zones_non_cartographiees: number;
    pointeurs_donnees: number;
    fonctions_symboles_ajoutees: number;
  };
  fonctions: CarteRawFunction[];
  appels?: CarteRawCall[];
  appels_indirects?: CarteRawIndirectCall[];
  zones_non_cartographiees?: Array<{ debut: string; fin: string; taille: number }>;
  desaccords_moteurs?: Array<{ debut: string; present: 'retdec_seul' | 'ghidra_seul' | string }>;
}

export const CARTE_CONFIDENCE_LABELS: Record<CarteConfidence, string> = {
  confirme: 'confirmé',
  confirme_dynamique: 'confirmé (dynamique)',
  analyse: 'analysé (sans symbole)',
  moyenne: 'moyenne (réf. Ghidra)',
  basse: 'basse (relocations)',
  nulle: 'nulle (non résolu)',
  desaccord_moteurs: 'désaccord moteurs',
};

const VALID_CONFIDENCES = new Set<string>([
  'confirme',
  'confirme_dynamique',
  'analyse',
  'moyenne',
  'basse',
  'nulle',
  'desaccord_moteurs',
]);

function normalizeConfidence(raw: string | undefined, fallback: CarteConfidence): CarteConfidence {
  if (raw && VALID_CONFIDENCES.has(raw)) {
    return raw as CarteConfidence;
  }
  return fallback;
}

/**
 * Normalizes hexadecimal address strings (including 64-bit addresses) deterministically.
 */
export function normalizeHexAddress(addr: string): string {
  const cleaned = String(addr ?? '').trim().toLowerCase();
  if (!cleaned) return '0x0';
  try {
    const val = BigInt(cleaned.startsWith('0x') ? cleaned : `0x${cleaned}`);
    return `0x${val.toString(16)}`;
  } catch {
    return cleaned;
  }
}

export function isCarteJson(data: unknown): data is CarteJsonDocument {
  if (!data || typeof data !== 'object') return false;
  const obj = data as Record<string, unknown>;
  return (
    obj.schema === 1 &&
    typeof obj.binaire === 'object' &&
    obj.binaire !== null &&
    Array.isArray(obj.fonctions)
  );
}

const MAX_RENDERED_BINARY_FUNCTIONS = 100000;
const MAX_RELOCATION_EDGES_PER_CALLER = 8;

const STRATA_TEMPLATES = {
  entries: {
    id: 'carte-entries',
    label: 'Entrées & Symboles',
    order: 0,
    description:
      'Points d’entrée et fonctions nommées par symboles ou table d’exports (confiance confirmée).',
  },
  internal: {
    id: 'carte-internal',
    label: 'Logique interne',
    order: 1,
    description:
      'Sous-routines internes découvertes par analyse statique Ghidra sans symbole public.',
  },
  externes: {
    id: 'carte-externes',
    label: 'Externes & Thunks',
    order: 2,
    description: 'Stubs PLT/IAT, importations dynamiques et fonctions externes.',
  },
  anomalies: {
    id: 'carte-anomalies',
    label: 'Fragments & Désaccords',
    order: 3,
    description:
      'Fonctions marquées fragmente_possible ou présentant un désaccord entre moteurs (Ghidra / RetDec).',
  },
} as const;

function classifyStratumKey(
  fn: CarteRawFunction,
  conf: CarteConfidence
): keyof typeof STRATA_TEMPLATES {
  if (fn.fragmente_possible || conf === 'desaccord_moteurs') {
    return 'anomalies';
  }
  if (fn.type === 'externe' || fn.nom.startsWith('thunk_') || fn.nom.startsWith('__imp_')) {
    return 'externes';
  }
  if (conf === 'confirme') {
    return 'entries';
  }
  return 'internal';
}

function deriveBinaryNodeKind(
  fn: CarteRawFunction,
  conf: CarteConfidence,
  inDeg: number,
  outDeg: number,
  hasIndirect: boolean
): NodeKind {
  if (fn.fragmente_possible || conf === 'desaccord_moteurs') return 'pipeline';
  if (fn.type === 'externe' || fn.nom.startsWith('thunk_') || fn.nom.startsWith('__imp_')) {
    return 'storage';
  }
  if (
    fn.nom === '_start' ||
    fn.nom === '_EntryPoint' ||
    fn.nom === 'main' ||
    fn.nom === 'WinMain' ||
    fn.nom === 'wWinMain' ||
    fn.nom === 'DllMain' ||
    fn.nom === 'ServiceMain' ||
    fn.nom.startsWith('TlsCallback') ||
    (inDeg === 0 && outDeg > 0 && conf === 'confirme')
  ) {
    return 'gateway';
  }
  if (hasIndirect || (fn.references_donnees && fn.references_donnees.length > 0)) {
    return 'domain';
  }
  if (conf === 'confirme') return 'service';
  return 'utility';
}

/**
 * Converts a deterministic `carte.json` (schema: 1) binary analysis artifact into a Jedi SoftwareProject.
 */
export function parseCarteJson(
  rawInput: string | CarteJsonDocument,
  customName?: string
): SoftwareProject {
  const doc: unknown =
    typeof rawInput === 'string' ? JSON.parse(rawInput) : rawInput;

  if (!isCarteJson(doc)) {
    throw new Error('Document carte.json invalide (schema 1 avec binaire et fonctions attendu).');
  }

  if (doc.fonctions.length === 0) {
    throw new Error('Le fichier carte.json ne contient aucune fonction cartographiée.');
  }

  const allFuncs = doc.fonctions;
  const calls = Array.isArray(doc.appels) ? doc.appels : [];
  const indirects = Array.isArray(doc.appels_indirects) ? doc.appels_indirects : [];
  const zones = Array.isArray(doc.zones_non_cartographiees)
    ? doc.zones_non_cartographiees
    : [];
  const desaccords = Array.isArray(doc.desaccords_moteurs) ? doc.desaccords_moteurs : [];

  // Map normalized start address -> function object
  const fnByAddr = new Map<string, CarteRawFunction>();
  for (const fn of allFuncs) {
    fnByAddr.set(normalizeHexAddress(fn.debut), fn);
  }

  // Track degree & indirect sites per function address for prioritization & metadata
  const inDegByAddr = new Map<string, number>();
  const outDegByAddr = new Map<string, number>();
  const indirectSitesByAddr = new Map<string, CarteIndirectSiteMeta[]>();

  for (const fn of allFuncs) {
    const k = normalizeHexAddress(fn.debut);
    inDegByAddr.set(k, 0);
    outDegByAddr.set(k, 0);
  }

  for (const call of calls) {
    if (!call.depuis_fonction) continue;
    const src = normalizeHexAddress(call.depuis_fonction);
    const tgt = normalizeHexAddress(call.cible);
    if (fnByAddr.has(src) && fnByAddr.has(tgt) && src !== tgt) {
      outDegByAddr.set(src, (outDegByAddr.get(src) ?? 0) + 1);
      inDegByAddr.set(tgt, (inDegByAddr.get(tgt) ?? 0) + 1);
    }
  }

  for (const ind of indirects) {
    if (!ind.depuis_fonction) continue;
    const src = normalizeHexAddress(ind.depuis_fonction);
    if (!fnByAddr.has(src)) continue;
    const siteMeta: CarteIndirectSiteMeta = {
      depuis: normalizeHexAddress(ind.depuis),
      genre: ind.genre === 'saut' ? 'saut' : 'appel',
      resolution:
        ind.resolution === 'ghidra_ref' ||
        ind.resolution === 'relocation_candidates' ||
        ind.resolution === 'switch_table' ||
        ind.resolution === 'trace_dynamique'
          ? ind.resolution
          : 'non_resolu',
      confiance: normalizeConfidence(ind.confiance, 'nulle'),
      cibles: Array.isArray(ind.cibles) ? ind.cibles.map(normalizeHexAddress) : [],
    };
    const arr = indirectSitesByAddr.get(src) ?? [];
    arr.push(siteMeta);
    indirectSitesByAddr.set(src, arr);
  }

  // Keep full graph up to MAX_RENDERED_BINARY_FUNCTIONS; focus large binaries deterministically
  let selectedFuncs = allFuncs;
  let wasTruncated = false;
  if (allFuncs.length > MAX_RENDERED_BINARY_FUNCTIONS) {
    wasTruncated = true;
    selectedFuncs = [...allFuncs]
      .sort((a, b) => {
        const ka = normalizeHexAddress(a.debut);
        const kb = normalizeHexAddress(b.debut);
        const score = (fn: CarteRawFunction, addr: string) => {
          let s = (inDegByAddr.get(addr) ?? 0) * 3 + (outDegByAddr.get(addr) ?? 0) * 4;
          if (fn.fragmente_possible) s += 120;
          if (fn.confiance === 'desaccord_moteurs') s += 110;
          if (indirectSitesByAddr.has(addr)) s += 80;
          if (fn.nom === '_start' || fn.nom === '_EntryPoint' || fn.nom === 'main' || fn.nom === 'DllMain') s += 200;
          if (fn.confiance === 'confirme') s += 20;
          if (fn.type === 'externe') s -= 10;
          return s;
        };
        const diff = score(b, kb) - score(a, ka);
        if (diff !== 0) return diff;
        return a.debut.localeCompare(b.debut);
      })
      .slice(0, MAX_RENDERED_BINARY_FUNCTIONS);
  }

  const keptAddrs = new Set(selectedFuncs.map((f) => normalizeHexAddress(f.debut)));
  const addrToNodeId = new Map<string, string>();
  selectedFuncs.forEach((fn) => {
    const addr = normalizeHexAddress(fn.debut);
    addrToNodeId.set(addr, `fn-${addr}`);
  });

  // Track used strata and dense-order them
  const usedStratumKeys = new Set<keyof typeof STRATA_TEMPLATES>();
  const funcStratumMap = new Map<string, keyof typeof STRATA_TEMPLATES>();
  for (const fn of selectedFuncs) {
    const addr = normalizeHexAddress(fn.debut);
    const conf = normalizeConfidence(fn.confiance, 'analyse');
    const sKey = classifyStratumKey(fn, conf);
    usedStratumKeys.add(sKey);
    funcStratumMap.set(addr, sKey);
  }

  const orderedStratumTemplates = (
    Object.keys(STRATA_TEMPLATES) as Array<keyof typeof STRATA_TEMPLATES>
  )
    .filter((k) => usedStratumKeys.has(k))
    .sort((a, b) => STRATA_TEMPLATES[a].order - STRATA_TEMPLATES[b].order);

  const strata: ArchStratum[] = orderedStratumTemplates.map((k, idx) => ({
    id: STRATA_TEMPLATES[k].id,
    label: STRATA_TEMPLATES[k].label,
    order: idx,
    description: STRATA_TEMPLATES[k].description,
  }));

  // Build nodes
  const nodes: ArchNode[] = selectedFuncs.map((fn) => {
    const addr = normalizeHexAddress(fn.debut);
    const finAddr = normalizeHexAddress(fn.fin);
    const conf = normalizeConfidence(fn.confiance, 'analyse');
    const sKey = funcStratumMap.get(addr)!;
    const inDeg = inDegByAddr.get(addr) ?? 0;
    const outDeg = outDegByAddr.get(addr) ?? 0;
    const indirectSites = indirectSitesByAddr.get(addr);

    const moteursText = Array.isArray(fn.moteurs) && fn.moteurs.length > 0
      ? fn.moteurs.join(' + ')
      : 'ghidra';

    const flags: string[] = [];
    if (fn.fragmente_possible) flags.push('fragmentation possible détectée');
    if (fn.references_donnees && fn.references_donnees.length > 0) {
      flags.push(`${fn.references_donnees.length} pointeur(s) données`);
    }
    if (indirectSites && indirectSites.length > 0) {
      flags.push(`${indirectSites.length} site(s) indirect(s)`);
    }

    const summaryParts = [
      `Fonction ${fn.type === 'externe' ? 'externe' : 'interne'} à ${addr} (${fn.taille} octets).`,
      `Confiance : ${CARTE_CONFIDENCE_LABELS[conf]} · Moteur(s) : ${moteursText}.`,
    ];
    if (flags.length > 0) {
      summaryParts.push(`Signaux : ${flags.join(', ')}.`);
    }

    return {
      id: addrToNodeId.get(addr)!,
      name: fn.nom || addr,
      path: `${addr} (${fn.taille} o)`,
      stratumId: STRATA_TEMPLATES[sKey].id,
      kind: deriveBinaryNodeKind(fn, conf, inDeg, outDeg, Boolean(indirectSites?.length)),
      loc: Math.max(8, Math.round((fn.taille || 32) / 3)),
      exports: [fn.nom || addr],
      summary: summaryParts.join(' '),
      carteMeta: {
        debut: addr,
        fin: finAddr,
        taille: fn.taille,
        fnType: fn.type === 'externe' ? 'externe' : 'interne',
        confiance: conf,
        fragmentePossible: Boolean(fn.fragmente_possible),
        moteurs: Array.isArray(fn.moteurs) ? fn.moteurs : ['ghidra'],
        referencesDonnees: fn.references_donnees?.map(normalizeHexAddress),
        indirectSites,
      },
    };
  });

  // Build direct & tail edges (deduplicated per source/target/callType)
  const edges: ArchEdge[] = [];
  const edgeIndexByKey = new Map<string, number>();

  for (const call of calls) {
    if (!call.depuis_fonction) continue;
    const srcAddr = normalizeHexAddress(call.depuis_fonction);
    const tgtAddr = normalizeHexAddress(call.cible);
    if (!keptAddrs.has(srcAddr) || !keptAddrs.has(tgtAddr) || srcAddr === tgtAddr) {
      continue;
    }

    const callType = call.type === 'queue' ? 'queue' : 'direct';
    const key = `${srcAddr}->${tgtAddr}|${callType}`;
    const existingIdx = edgeIndexByKey.get(key);
    if (existingIdx !== undefined) {
      edges[existingIdx].weight += 1;
      continue;
    }

    edgeIndexByKey.set(key, edges.length);
    edges.push({
      id: `carte-edge-${edges.length + 1}`,
      source: addrToNodeId.get(srcAddr)!,
      target: addrToNodeId.get(tgtAddr)!,
      kind: callType === 'queue' ? 'rpc' : 'import',
      weight: 1,
      carteMeta: {
        callType,
        confiance: normalizeConfidence(call.confiance, 'confirme'),
        depuis: normalizeHexAddress(call.depuis),
      },
    });
  }

  // Build indirect edges with sensible relocation deduplication/capping
  const relocEdgesByCaller = new Map<string, number>();
  for (const ind of indirects) {
    if (!ind.depuis_fonction || !Array.isArray(ind.cibles)) continue;
    const srcAddr = normalizeHexAddress(ind.depuis_fonction);
    if (!keptAddrs.has(srcAddr)) continue;

    const resolution =
      ind.resolution === 'ghidra_ref' ||
      ind.resolution === 'relocation_candidates' ||
      ind.resolution === 'switch_table' ||
      ind.resolution === 'trace_dynamique'
        ? ind.resolution
        : 'non_resolu';
    const conf = normalizeConfidence(ind.confiance, 'basse');
    const genre = ind.genre === 'saut' ? 'saut' : 'appel';

    const allValidTargets = [...ind.cibles]
      .map(normalizeHexAddress)
      .filter((tgt) => keptAddrs.has(tgt) && tgt !== srcAddr);

    // Contextual noise reduction for relocation_candidates: if internal targets exist,
    // skip external PLT/thunk stubs from visible graph edges (raw targets remain in carteMeta).
    const hasInternalRelocTarget =
      resolution === 'relocation_candidates' &&
      allValidTargets.some((tgt) => fnByAddr.get(tgt)?.type !== 'externe');

    const orderedTargets = allValidTargets
      .filter((tgt) => {
        if (!hasInternalRelocTarget) return true;
        const f = fnByAddr.get(tgt);
        return f?.type !== 'externe' && !f?.nom.startsWith('thunk_');
      })
      .sort((a, b) => {
        const fa = fnByAddr.get(a);
        const fb = fnByAddr.get(b);
        const ptrDiff =
          (fb?.references_donnees?.length ? 1 : 0) -
          (fa?.references_donnees?.length ? 1 : 0);
        if (ptrDiff !== 0) return ptrDiff;
        const extDiff = (fa?.type === 'externe' ? 1 : 0) - (fb?.type === 'externe' ? 1 : 0);
        if (extDiff !== 0) return extDiff;
        return a.localeCompare(b);
      });

    for (const tgtAddr of orderedTargets) {
      if (resolution === 'relocation_candidates') {
        const currentRelocs = relocEdgesByCaller.get(srcAddr) ?? 0;
        if (currentRelocs >= MAX_RELOCATION_EDGES_PER_CALLER) break;
      }

      const key = `${srcAddr}->${tgtAddr}|indirect`;
      const existingIdx = edgeIndexByKey.get(key);
      if (existingIdx !== undefined) {
        edges[existingIdx].weight += 1;
        continue;
      }

      if (resolution === 'relocation_candidates') {
        relocEdgesByCaller.set(srcAddr, (relocEdgesByCaller.get(srcAddr) ?? 0) + 1);
      }

      edgeIndexByKey.set(key, edges.length);
      edges.push({
        id: `carte-edge-${edges.length + 1}`,
        source: addrToNodeId.get(srcAddr)!,
        target: addrToNodeId.get(tgtAddr)!,
        kind: 'event',
        weight: 1,
        carteMeta: {
          callType: 'indirect',
          confiance: conf,
          depuis: normalizeHexAddress(ind.depuis),
          resolution,
          genre,
          candidateCount: ind.cibles.length,
        },
      });
    }
  }

  const couv = doc.couverture ?? {
    instructions_dans_fonctions: 0,
    instructions_total: 0,
    pct: 0,
  };
  const cnt = doc.compteurs ?? {
    fonctions: allFuncs.length,
    appels_directs: calls.filter((c) => c.type !== 'queue').length,
    appels_queue: calls.filter((c) => c.type === 'queue').length,
    sites_indirects: indirects.length,
    desaccords: desaccords.length,
    fragmente_possible: allFuncs.filter((f) => f.fragmente_possible).length,
    zones_non_cartographiees: zones.length,
    pointeurs_donnees: allFuncs.reduce(
      (s, f) => s + (f.references_donnees?.length ?? 0),
      0
    ),
    fonctions_symboles_ajoutees: 0,
  };

  const carteMeta: CarteProjectMeta = {
    schema: doc.schema,
    binaire: {
      nom: doc.binaire.nom,
      sha256: doc.binaire.sha256 ?? '00000000',
      taille: doc.binaire.taille ?? 0,
      format: doc.binaire.format,
      machine: doc.binaire.machine,
      imageBase: normalizeHexAddress(doc.binaire.image_base ?? '0x0'),
    },
    moteurs: {
      primaire: doc.moteurs?.primaire ?? 'ghidra',
      secondaire: doc.moteurs?.secondaire ?? null,
      versions: doc.moteurs?.versions ?? {},
    },
    couverture: {
      instructionsDansFonctions: couv.instructions_dans_fonctions,
      instructionsTotal: couv.instructions_total,
      pct: couv.pct,
    },
    compteurs: {
      fonctions: cnt.fonctions,
      appelsDirects: cnt.appels_directs,
      appelsQueue: cnt.appels_queue,
      sitesIndirects: cnt.sites_indirects,
      desaccords: cnt.desaccords,
      fragmentePossible: cnt.fragmente_possible,
      zonesNonCartographiees: cnt.zones_non_cartographiees,
      pointeursDonnees: cnt.pointeurs_donnees,
      fonctionsSymbolesAjoutees: cnt.fonctions_symboles_ajoutees,
    },
    zonesNonCartographiees: zones.map((z) => ({
      debut: normalizeHexAddress(z.debut),
      fin: normalizeHexAddress(z.fin),
      taille: z.taille,
    })),
    desaccordsMoteurs: desaccords.map((d) => ({
      debut: normalizeHexAddress(d.debut),
      present: d.present === 'retdec_seul' ? 'retdec_seul' : 'ghidra_seul',
    })),
    obfuscationSignals: (() => {
      const sigs: NonNullable<CarteProjectMeta['obfuscationSignals']> = [];
      if (cnt.fragmente_possible > 0) {
        sigs.push({
          category: 'Fragmentation / sauts inter-fonctions',
          detail: `${cnt.fragmente_possible} fonction(s) marquée(s) fragmente_possible suite à des sauts contigus non standards.`,
          severity: 'attention',
          remediation:
            'Inspecter les transitions directes en queue de fonction ou utiliser l’Assistant IA pour identifier un éventuel dispatch aplati.',
        });
      }
      if (cnt.zones_non_cartographiees > 0 || (couv.pct > 0 && couv.pct < 92)) {
        sigs.push({
          category: 'Zones orphelines / code hors frontières',
          detail: `${cnt.zones_non_cartographiees} plage(s) hors fonctions (couverture ${couv.pct.toFixed(2)}%).`,
          severity: couv.pct < 80 ? 'critique' : 'attention',
          remediation:
            'Vérifier la présence de stubs déchiffreurs, tables de données embarquées dans .text ou routines appelées dynamiquement.',
        });
      }
      const unresolvedCount = indirects.filter((i) => i.confiance === 'nulle').length;
      if (unresolvedCount > 0) {
        sigs.push({
          category: 'Appels ou sauts indirects opaques',
          detail: `${unresolvedCount} site(s) indirect(s) sans aucune cible statique (confiance nulle).`,
          severity: 'attention',
          remediation:
            'Corréler les pointeurs de données ou tracer dynamiquement le registre cible lors de l’exécution en bac à sable.',
        });
      }
      if (cnt.desaccords > 0) {
        sigs.push({
          category: 'Désaccord entre décompilateurs',
          detail: `${cnt.desaccords} divergence(s) de frontières entre Ghidra et RetDec.`,
          severity: 'info',
          remediation:
            'Comparer les deux graphes de contrôle dans Ghidra/RetDec avant de renommer ou fusionner ces routines.',
        });
      }
      return sigs;
    })(),
  };

  const enginesDesc = carteMeta.moteurs.secondaire
    ? `${carteMeta.moteurs.primaire} + ${carteMeta.moteurs.secondaire}`
    : carteMeta.moteurs.primaire;

  const focusNote = wasTruncated
    ? ` Sous-graphe focalisé sur ${selectedFuncs.length} fonctions prioritaires (${allFuncs.length} au total).`
    : '';

  return {
    id: `carte-${carteMeta.binaire.nom.replace(/[^a-zA-Z0-9_-]+/g, '-').toLowerCase()}-${carteMeta.binaire.sha256.slice(0, 8)}`,
    name: customName?.trim() || `${doc.binaire.nom} (${doc.binaire.format} ${doc.binaire.machine})`,
    language: `${doc.binaire.format} · ${doc.binaire.machine}`,
    description: `Cartographie binaire déterministe (${enginesDesc}) : ${cnt.fonctions} fonctions, couverture ${couv.pct.toFixed(
      2
    )}%, confiance élément par élément.${focusNote}`,
    strata,
    nodes,
    edges,
    createdAt: '2026-12-12T00:00:00Z',
    isCustom: Boolean(customName),
    carteMeta,
  };
}

/**
 * Deterministic sample `carte.json` (schema: 1) modeled on real `t1_dispatch` / `babys` / `guarded_copy`
 * acceptance scenarios from the `carte` engine.
 */
export const SAMPLE_CARTE_JSON: CarteJsonDocument = {
  schema: 1,
  binaire: {
    nom: 't1_dispatch-stripped',
    sha256: '4f8d2b9c71e304a18c2a65f901b4e2d7a9c310f82c1d9e04ab772f14c8903e12',
    taille: 24960,
    format: 'ELF',
    machine: 'x86-64',
    image_base: '0x100000',
  },
  moteurs: {
    primaire: 'ghidra',
    secondaire: 'retdec',
    versions: {
      ghidra: 'ghidra_11.4.2_PUBLIC',
      retdec: 'retdec-v5',
    },
  },
  couverture: {
    instructions_dans_fonctions: 1418,
    instructions_total: 1464,
    pct: 96.8579,
  },
  compteurs: {
    fonctions: 12,
    appels_directs: 11,
    appels_queue: 2,
    sites_indirects: 3,
    desaccords: 2,
    fragmente_possible: 2,
    zones_non_cartographiees: 1,
    pointeurs_donnees: 5,
    fonctions_symboles_ajoutees: 1,
  },
  fonctions: [
    {
      debut: '0x101040',
      fin: '0x101066',
      taille: 38,
      nom: '_start',
      type: 'interne',
      confiance: 'confirme',
      fragmente_possible: false,
      moteurs: ['ghidra', 'retdec', 'symboles'],
    },
    {
      debut: '0x101070',
      fin: '0x10110a',
      taille: 154,
      nom: 'main',
      type: 'interne',
      confiance: 'confirme',
      fragmente_possible: false,
      moteurs: ['ghidra', 'retdec', 'symboles'],
    },
    {
      debut: '0x101110',
      fin: '0x10120c',
      taille: 252,
      nom: 'dispatch_request',
      type: 'interne',
      confiance: 'confirme',
      fragmente_possible: false,
      moteurs: ['ghidra', 'retdec'],
      references_donnees: ['0x103fe0'],
    },
    {
      debut: '0x101210',
      fin: '0x101264',
      taille: 84,
      nom: 'handler_auth',
      type: 'interne',
      confiance: 'confirme',
      fragmente_possible: false,
      moteurs: ['ghidra', 'retdec'],
      references_donnees: ['0x104010'],
    },
    {
      debut: '0x101270',
      fin: '0x1012ba',
      taille: 74,
      nom: 'handler_status',
      type: 'interne',
      confiance: 'confirme',
      fragmente_possible: false,
      moteurs: ['ghidra', 'retdec'],
      references_donnees: ['0x104018'],
    },
    {
      debut: '0x1012c0',
      fin: '0x101308',
      taille: 72,
      nom: 'handler_metrics',
      type: 'interne',
      confiance: 'confirme',
      fragmente_possible: false,
      moteurs: ['ghidra', 'retdec'],
      references_donnees: ['0x104020'],
    },
    {
      debut: '0x101310',
      fin: '0x101358',
      taille: 72,
      nom: 'handler_fallback',
      type: 'interne',
      confiance: 'confirme',
      fragmente_possible: false,
      moteurs: ['ghidra', 'retdec', 'symboles'],
      references_donnees: ['0x104028'],
    },
    {
      debut: '0x101360',
      fin: '0x1013c8',
      taille: 104,
      nom: 'FUN_00101360',
      type: 'interne',
      confiance: 'analyse',
      fragmente_possible: false,
      moteurs: ['ghidra', 'retdec'],
    },
    {
      debut: '0x1013d0',
      fin: '0x101412',
      taille: 66,
      nom: 'FUN_001013d0',
      type: 'interne',
      confiance: 'analyse',
      fragmente_possible: true,
      moteurs: ['ghidra', 'retdec'],
    },
    {
      debut: '0x101414',
      fin: '0x101460',
      taille: 76,
      nom: 'FUN_00101414',
      type: 'interne',
      confiance: 'analyse',
      fragmente_possible: true,
      moteurs: ['ghidra'],
    },
    {
      debut: '0x101490',
      fin: '0x1014d0',
      taille: 64,
      nom: 'fcn_101490',
      type: 'interne',
      confiance: 'desaccord_moteurs',
      fragmente_possible: false,
      moteurs: ['retdec'],
    },
    {
      debut: '0x101020',
      fin: '0x101030',
      taille: 16,
      nom: 'thunk_EXT_strcmp',
      type: 'externe',
      confiance: 'analyse',
      fragmente_possible: false,
      moteurs: ['ghidra'],
    },
  ],
  appels: [
    {
      depuis: '0x10105a',
      depuis_fonction: '0x101040',
      type: 'direct',
      cible: '0x101070',
      confiance: 'confirme',
    },
    {
      depuis: '0x1010b4',
      depuis_fonction: '0x101070',
      type: 'direct',
      cible: '0x101110',
      confiance: 'confirme',
    },
    {
      depuis: '0x1010e2',
      depuis_fonction: '0x101070',
      type: 'direct',
      cible: '0x1013d0',
      confiance: 'confirme',
    },
    {
      depuis: '0x101230',
      depuis_fonction: '0x101210',
      type: 'direct',
      cible: '0x101020',
      confiance: 'confirme',
    },
    {
      depuis: '0x101248',
      depuis_fonction: '0x101210',
      type: 'direct',
      cible: '0x101360',
      confiance: 'confirme',
    },
    {
      depuis: '0x101292',
      depuis_fonction: '0x101270',
      type: 'direct',
      cible: '0x101360',
      confiance: 'confirme',
    },
    {
      depuis: '0x1012e6',
      depuis_fonction: '0x1012c0',
      type: 'direct',
      cible: '0x101360',
      confiance: 'confirme',
    },
    {
      depuis: '0x101342',
      depuis_fonction: '0x101310',
      type: 'queue',
      cible: '0x101360',
      confiance: 'confirme',
    },
    {
      depuis: '0x10140a',
      depuis_fonction: '0x1013d0',
      type: 'queue',
      cible: '0x101414',
      confiance: 'confirme',
    },
    {
      depuis: '0x101390',
      depuis_fonction: '0x101360',
      type: 'direct',
      cible: '0x101020',
      confiance: 'confirme',
    },
  ],
  appels_indirects: [
    {
      depuis: '0x101190',
      depuis_fonction: '0x101110',
      type: 'indirect',
      genre: 'appel',
      resolution: 'relocation_candidates',
      cibles: ['0x101210', '0x101270', '0x1012c0', '0x101310'],
      confiance: 'basse',
    },
    {
      depuis: '0x1011d8',
      depuis_fonction: '0x101110',
      type: 'indirect',
      genre: 'appel',
      resolution: 'ghidra_ref',
      cibles: ['0x101360'],
      confiance: 'moyenne',
    },
    {
      depuis: '0x101440',
      depuis_fonction: '0x101414',
      type: 'indirect',
      genre: 'saut',
      resolution: 'non_resolu',
      cibles: [],
      confiance: 'nulle',
    },
  ],
  zones_non_cartographiees: [
    {
      debut: '0x101462',
      fin: '0x10148c',
      taille: 42,
    },
  ],
  desaccords_moteurs: [
    { debut: '0x101414', present: 'ghidra_seul' },
    { debut: '0x101490', present: 'retdec_seul' },
  ],
};

/**
 * Complex Windows PE32+ (x86-64) sample validated against `.pdata`, `.reloc` DIR64,
 * IAT Win32 imports (`__imp_*`), Control Flow Guard / indirect callback dispatch, and anti-RE fragments.
 */
export const SAMPLE_PE_CARTE_JSON: CarteJsonDocument = {
  schema: 1,
  binaire: {
    nom: 'svc_broker.exe',
    sha256: '9b71c4028e5d3a7f61029384a5b6c7d8e9f0112233445566778899aabbccdde0',
    taille: 184320,
    format: 'PE',
    machine: 'x86-64',
    image_base: '0x140000000',
  },
  moteurs: {
    primaire: 'ghidra',
    secondaire: 'retdec',
    versions: {
      ghidra: 'ghidra_11.4.2_PUBLIC',
      retdec: 'retdec-v5',
    },
  },
  couverture: {
    instructions_dans_fonctions: 4612,
    instructions_total: 4920,
    pct: 93.7398,
  },
  compteurs: {
    fonctions: 14,
    appels_directs: 12,
    appels_queue: 2,
    sites_indirects: 3,
    desaccords: 2,
    fragmente_possible: 2,
    zones_non_cartographiees: 2,
    pointeurs_donnees: 5,
    fonctions_symboles_ajoutees: 3,
  },
  fonctions: [
    {
      debut: '0x140001000',
      fin: '0x140001050',
      taille: 80,
      nom: 'TlsCallback_0',
      type: 'interne',
      confiance: 'confirme',
      fragmente_possible: false,
      moteurs: ['ghidra', 'retdec', 'symboles'],
    },
    {
      debut: '0x140001060',
      fin: '0x140001120',
      taille: 192,
      nom: 'ServiceMain',
      type: 'interne',
      confiance: 'confirme',
      fragmente_possible: false,
      moteurs: ['ghidra', 'retdec', 'symboles'],
      references_donnees: ['0x140008100'],
    },
    {
      debut: '0x140001130',
      fin: '0x1400012a0',
      taille: 368,
      nom: 'BrokerDispatchLoop',
      type: 'interne',
      confiance: 'confirme',
      fragmente_possible: false,
      moteurs: ['ghidra', 'retdec', 'symboles'],
      references_donnees: ['0x140008120'],
    },
    {
      debut: '0x1400012b0',
      fin: '0x140001360',
      taille: 176,
      nom: 'sub_1400012b0',
      type: 'interne',
      confiance: 'analyse',
      fragmente_possible: false,
      moteurs: ['ghidra', 'retdec'],
      references_donnees: ['0x140008200'],
    },
    {
      debut: '0x140001370',
      fin: '0x140001430',
      taille: 192,
      nom: 'sub_140001370',
      type: 'interne',
      confiance: 'analyse',
      fragmente_possible: false,
      moteurs: ['ghidra', 'retdec'],
      references_donnees: ['0x140008208'],
    },
    {
      debut: '0x140001440',
      fin: '0x1400014e0',
      taille: 160,
      nom: 'sub_140001440',
      type: 'interne',
      confiance: 'analyse',
      fragmente_possible: false,
      moteurs: ['ghidra', 'retdec'],
      references_donnees: ['0x140008210'],
    },
    {
      debut: '0x1400014f0',
      fin: '0x140001590',
      taille: 160,
      nom: 'FUN_1400014f0',
      type: 'interne',
      confiance: 'analyse',
      fragmente_possible: false,
      moteurs: ['ghidra', 'retdec'],
    },
    {
      debut: '0x1400015a0',
      fin: '0x140001610',
      taille: 112,
      nom: 'FUN_1400015a0',
      type: 'interne',
      confiance: 'analyse',
      fragmente_possible: true,
      moteurs: ['ghidra', 'retdec'],
    },
    {
      debut: '0x140001612',
      fin: '0x140001690',
      taille: 126,
      nom: 'FUN_140001612',
      type: 'interne',
      confiance: 'analyse',
      fragmente_possible: true,
      moteurs: ['ghidra'],
    },
    {
      debut: '0x140001710',
      fin: '0x140001780',
      taille: 112,
      nom: 'fcn_140001710',
      type: 'interne',
      confiance: 'desaccord_moteurs',
      fragmente_possible: false,
      moteurs: ['retdec'],
    },
    {
      debut: '0x140005000',
      fin: '0x140005010',
      taille: 16,
      nom: '__imp_VirtualProtect',
      type: 'externe',
      confiance: 'confirme',
      fragmente_possible: false,
      moteurs: ['ghidra', 'symboles'],
    },
    {
      debut: '0x140005010',
      fin: '0x140005020',
      taille: 16,
      nom: '__imp_CryptDecrypt',
      type: 'externe',
      confiance: 'confirme',
      fragmente_possible: false,
      moteurs: ['ghidra', 'symboles'],
    },
    {
      debut: '0x140005020',
      fin: '0x140005030',
      taille: 16,
      nom: '__imp_WSASend',
      type: 'externe',
      confiance: 'confirme',
      fragmente_possible: false,
      moteurs: ['ghidra', 'symboles'],
    },
    {
      debut: '0x140005030',
      fin: '0x140005040',
      taille: 16,
      nom: '__imp_CreateNamedPipeW',
      type: 'externe',
      confiance: 'confirme',
      fragmente_possible: false,
      moteurs: ['ghidra', 'symboles'],
    },
  ],
  appels: [
    {
      depuis: '0x140001028',
      depuis_fonction: '0x140001000',
      type: 'direct',
      cible: '0x140005000',
      confiance: 'confirme',
    },
    {
      depuis: '0x140001090',
      depuis_fonction: '0x140001060',
      type: 'direct',
      cible: '0x140001130',
      confiance: 'confirme',
    },
    {
      depuis: '0x1400010c4',
      depuis_fonction: '0x140001060',
      type: 'direct',
      cible: '0x140005030',
      confiance: 'confirme',
    },
    {
      depuis: '0x140001180',
      depuis_fonction: '0x140001130',
      type: 'direct',
      cible: '0x1400015a0',
      confiance: 'confirme',
    },
    {
      depuis: '0x1400012e8',
      depuis_fonction: '0x1400012b0',
      type: 'direct',
      cible: '0x140005010',
      confiance: 'confirme',
    },
    {
      depuis: '0x140001318',
      depuis_fonction: '0x1400012b0',
      type: 'direct',
      cible: '0x1400014f0',
      confiance: 'confirme',
    },
    {
      depuis: '0x1400013b4',
      depuis_fonction: '0x140001370',
      type: 'direct',
      cible: '0x140005020',
      confiance: 'confirme',
    },
    {
      depuis: '0x1400013dc',
      depuis_fonction: '0x140001370',
      type: 'direct',
      cible: '0x1400014f0',
      confiance: 'confirme',
    },
    {
      depuis: '0x140001498',
      depuis_fonction: '0x140001440',
      type: 'queue',
      cible: '0x1400014f0',
      confiance: 'confirme',
    },
    {
      depuis: '0x140001604',
      depuis_fonction: '0x1400015a0',
      type: 'queue',
      cible: '0x140001612',
      confiance: 'confirme',
    },
  ],
  appels_indirects: [
    {
      depuis: '0x140001208',
      depuis_fonction: '0x140001130',
      type: 'indirect',
      genre: 'appel',
      resolution: 'relocation_candidates',
      cibles: ['0x1400012b0', '0x140001370', '0x140001440', '0x140005000'],
      confiance: 'basse',
    },
    {
      depuis: '0x140001250',
      depuis_fonction: '0x140001130',
      type: 'indirect',
      genre: 'appel',
      resolution: 'ghidra_ref',
      cibles: ['0x1400014f0'],
      confiance: 'moyenne',
    },
    {
      depuis: '0x140001670',
      depuis_fonction: '0x140001612',
      type: 'indirect',
      genre: 'saut',
      resolution: 'non_resolu',
      cibles: [],
      confiance: 'nulle',
    },
  ],
  zones_non_cartographiees: [
    { debut: '0x140001694', fin: '0x14000170c', taille: 120 },
    { debut: '0x140001784', fin: '0x140001800', taille: 124 },
  ],
  desaccords_moteurs: [
    { debut: '0x140001612', present: 'ghidra_seul' },
    { debut: '0x140001710', present: 'retdec_seul' },
  ],
};

