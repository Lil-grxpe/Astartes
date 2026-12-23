export type ViewMode =
  | 'map'
  | 'flow'
  | 'matrix'
  | 'inventory'
  | 'blindspots'
  | 'ai';

export type NodeKind =
  | 'gateway'
  | 'service'
  | 'domain'
  | 'storage'
  | 'ui'
  | 'utility'
  | 'pipeline';

export type CarteConfidence =
  | 'confirme'
  | 'confirme_dynamique'
  | 'analyse'
  | 'moyenne'
  | 'basse'
  | 'nulle'
  | 'desaccord_moteurs';

export type CarteIndirectResolution =
  | 'ghidra_ref'
  | 'relocation_candidates'
  | 'switch_table'
  | 'trace_dynamique'
  | 'non_resolu';

export interface CarteIndirectSiteMeta {
  depuis: string;
  genre: 'appel' | 'saut';
  resolution: CarteIndirectResolution;
  confiance: CarteConfidence;
  cibles: string[];
}

export interface CarteNodeLibraryTag {
  family: string;
  symbolGuess: string;
  signatureHash: string;
  confidence: 'haute' | 'moyenne';
}

export interface CarteNodeDynamicResolution {
  resolvedStrings: string[];
  resolvedApis: Array<{ hash: string; apiName: string; dll?: string }>;
  lastEmulatedAt: string;
  stepsExecuted: number;
}

export interface CarteNodeMeta {
  debut: string;
  fin: string;
  taille: number;
  fnType: 'interne' | 'externe';
  confiance: CarteConfidence;
  fragmentePossible: boolean;
  moteurs: string[];
  referencesDonnees?: string[];
  indirectSites?: CarteIndirectSiteMeta[];
  instructionCount?: number;
  sectionName?: string;
  // Phase 2 : CFG / IR / FLIRT / Switch & Chaines / Emulation ciblee
  cfgComplexity?: number;
  basicBlockCount?: number;
  opaquePredicatesFolded?: number;
  deadCodeBytes?: number;
  cffDetected?: boolean;
  cffStateCount?: number;
  switchTablesCount?: number;
  referencedStrings?: string[];
  libraryTag?: CarteNodeLibraryTag;
  dynamicResolution?: CarteNodeDynamicResolution;
}

export interface CarteEdgeMeta {
  callType: 'direct' | 'queue' | 'indirect';
  confiance: CarteConfidence;
  depuis?: string;
  resolution?: CarteIndirectResolution;
  genre?: 'appel' | 'saut';
  candidateCount?: number;
  dynamicObserved?: boolean;
  observedCount?: number;
}

export interface PeSectionInfo {
  name: string;
  virtualAddress: string;
  virtualSize: number;
  rawPointer: number;
  rawSize: number;
  entropy: number;
  executable: boolean;
  writable: boolean;
  readable: boolean;
}

export interface PeDetailedMeta {
  isPe64: boolean;
  subsystem: string;
  timestamp: string;
  entryPointRva: string;
  sections: PeSectionInfo[];
  importDlls: Array<{ dll: string; count: number; delayLoad?: boolean }>;
  exportCount: number;
  forwardedExports: Array<{ name: string; forwarder: string }>;
  tlsCallbacks: string[];
  pdbPath?: string;
  pdbGuid?: string;
  hasAuthenticodeSignature: boolean;
  resourceCount: number;
  richHeaderEntries: number;
  overlaySize: number;
  relocationCount: number;
  pdataFunctionCount: number;
  safeSehCount: number;
}

export interface ElfSectionInfo {
  name: string;
  type: string;
  virtualAddress: number;
  offset: number;
  size: number;
  entropy: number;
  executable: boolean;
  writable: boolean;
  alloc: boolean;
}

export interface ElfDetailedMeta {
  isElf64: boolean;
  elfType: 'ET_EXEC' | 'ET_DYN' | 'ET_REL' | 'AUTRE';
  machine?: string;
  endianness?: 'little' | 'big';
  isPie: boolean;
  interpreter?: string;
  soname?: string;
  buildId?: string;
  rpath?: string;
  entryPointVa: string;
  neededLibs: string[];
  sections: ElfSectionInfo[];
  symbolCount: number;
  dynamicSymbolCount: number;
  exportedSymbolCount: number;
  pltEntryCount: number;
  relocationCount: number;
  ehFrameFunctionCount: number;
  hasNxStack: boolean;
  relro: 'full' | 'partial' | 'none';
  hasCanary: boolean;
  hasFortify: boolean;
  isStripped: boolean;
  hasDebugInfo: boolean;
}

export interface CarteProjectMeta {
  schema: number;
  binaire: {
    nom: string;
    sha256: string;
    taille: number;
    format: string;
    machine: string;
    imageBase: string;
  };
  moteurs: {
    primaire: string;
    secondaire: string | null;
    versions: Record<string, string | null>;
  };
  couverture: {
    instructionsDansFonctions: number;
    instructionsTotal: number;
    pct: number;
  };
  compteurs: {
    fonctions: number;
    appelsDirects: number;
    appelsQueue: number;
    sitesIndirects: number;
    desaccords: number;
    fragmentePossible: number;
    zonesNonCartographiees: number;
    pointeursDonnees: number;
    fonctionsSymbolesAjoutees: number;
  };
  zonesNonCartographiees: Array<{ debut: string; fin: string; taille: number }>;
  desaccordsMoteurs: Array<{ debut: string; present: 'retdec_seul' | 'ghidra_seul' }>;
  obfuscationSignals?: Array<{
    category: string;
    detail: string;
    severity: 'info' | 'attention' | 'critique';
    remediation: string;
  }>;
  peDetails?: PeDetailedMeta;
  elfDetails?: ElfDetailedMeta;
  deobfuscationSummary?: {
    opaquePredicatesFolded: number;
    cffFunctionsDetected: number;
    deadCodeBytes: number;
    libraryFunctionsTagged: number;
    switchTablesRecovered: number;
    stringsExtracted: number;
    reclaimedTextBytes: number;
  };
  traceCorrelation?: {
    traceName: string;
    format: 'frida' | 'x64dbg' | 'procmon' | 'etw';
    importedAt: string;
    totalEvents: number;
    confirmedStaticEdges: number;
    dynamicOnlyEdges: number;
    indirectSitesResolved: number;
    observedApis: string[];
    aslrRebased?: boolean;
    rebasedDeltaHex?: string;
  };
  unpackMeta?: {
    packerName: string;
    method:
      | 'upx_cli'
      | 'upx_nrv_builtin'
      | 'upx_lzma_builtin'
      | 'aplib_builtin'
      | 'lzmat_builtin'
      | 'lzma_builtin'
      | 'cpu_stub_emulation'
      | 'raw_oep_reconstruct';
    originalSha256: string;
    originalSize: number;
    unpackedSize: number;
    unpackedOepRva?: string;
    notes: string;
  };
  dumpReconstruction?: {
    oepRva: string;
    reconstructedIatEntries: number;
    importedDllsCount: number;
    realignedSectionsCount: number;
    sourceFormat: string;
  };
  machoDetails?: {
    is64: boolean;
    isFat: boolean;
    cpuType: string;
    fileType: string;
    entryPoint: string;
    dylibs: string[];
    segments: Array<{ name: string; vmAddr: string; vmSize: number; entropy: number }>;
    hasCodeSignature: boolean;
  };
  wasmDetails?: {
    version: number;
    importsCount: number;
    exportsCount: number;
    functionsCount: number;
    memoryPagesInitial: number;
    importedModules: string[];
    exportedNames: string[];
  };
  apkJarDetails?: {
    containerKind: 'APK' | 'JAR' | 'DEX';
    packageName?: string;
    dexCount: number;
    nativeLibs: string[];
    permissions: string[];
    entryPoints: string[];
    jniSymbols: string[];
  };
  rawFirmwareDetails?: {
    detectedArchHint: string;
    overallEntropy: number;
    highEntropyChunks: number;
    embeddedSignatures: Array<{ offset: string; signature: string }>;
    cortexMVectorTable?: { initialSp: string; resetHandler: string };
  };
  webSurface?: {
    routesCount: number;
    routes: Array<{ method: string; path: string; handler: string; file: string; authGuarded: boolean }>;
    openApiSpec?: boolean;
  };
}

export interface ArchStratum {
  id: string;
  label: string;
  order: number;
  description: string;
}

export interface ArchNode {
  id: string;
  name: string;
  path: string;
  stratumId: string;
  kind: NodeKind;
  loc: number;
  exports: string[];
  summary: string;
  complexity?: number;
  hasFullCode?: boolean;
  codeLanguage?: string;
  originalName?: string;
  aiRename?: {
    suggestedName: string;
    confidence: 'haute' | 'moyenne' | 'faible';
    rationale: string;
    roleTag?: string;
  };
  carteMeta?: CarteNodeMeta;
}

export interface FunctionCallBinding {
  fromFn: string;
  toFn: string;
}

export interface ArchEdge {
  id: string;
  source: string;
  target: string;
  kind: 'import' | 'event' | 'rpc' | 'query';
  weight: number;
  callBindings?: FunctionCallBinding[];
  carteMeta?: CarteEdgeMeta;
}

export interface WebRouteEndpoint {
  method: string;
  path: string;
  handlerName: string;
  filePath: string;
  framework: string;
  authHints: string[];
  authGuarded?: boolean;
}

export interface SoftwareProject {
  id: string;
  name: string;
  language: string;
  description: string;
  strata: ArchStratum[];
  nodes: ArchNode[];
  edges: ArchEdge[];
  createdAt: string;
  isCustom?: boolean;
  storedLocally?: boolean;
  binaryArtifactId?: string;
  carteMeta?: CarteProjectMeta;
  webSurface?: {
    frameworks: string[];
    routes: WebRouteEndpoint[];
    openApiSpec?: boolean;
  };
}

export interface BinaryNodeMetrics {
  cfgCyclomaticComplexity: number;
  oepCallDepth: number | null;
  criticalApiCount: number;
  criticalApiDensity: number;
  criticalApis: string[];
}

export interface NodeMetrics {
  nodeId: string;
  fanIn: number;
  fanOut: number;
  instability: number; // Source architecture: fanOut / (fanIn + fanOut), 0..1
  inCycle: boolean;
  binaryMetrics?: BinaryNodeMetrics;
}

export interface LayoutNode {
  node: ArchNode;
  metrics: NodeMetrics;
  x: number;
  y: number;
  width: number;
  height: number;
  layerIndex: number;
}

export interface LayoutStratumBox {
  stratum: ArchStratum;
  x: number;
  y: number;
  width: number;
  height: number;
  nodeCount: number;
}

export interface LayoutEdge {
  edge: ArchEdge;
  pathD: string;
  labelX: number;
  labelY: number;
  isCyclic: boolean;
  isBackEdge: boolean;
}

export interface GraphLayoutResult {
  width: number;
  height: number;
  nodes: LayoutNode[];
  strataBoxes: LayoutStratumBox[];
  edges: LayoutEdge[];
}

export interface BlastRadiusResult {
  originId: string;
  upstreamIds: Set<string>;
  downstreamIds: Set<string>;
  edgeIds: Set<string>;
}
