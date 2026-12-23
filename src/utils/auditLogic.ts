import type {
  ArchitectureContext,
  AuditRunResult,
  BugSeverity,
  DependencyEdge,
  DependencyNode,
  ExecutedTestResult,
  StaticCodeMetrics,
  SupportedLanguage,
} from '../types/audit';

export interface AuditInputValidation {
  valid: boolean;
  errors: string[];
}

export function validateAuditInput(input: {
  projectName: string;
  sourceCode: string;
  targetFunction: string;
}): AuditInputValidation {
  const errors: string[] = [];
  if (!input.projectName.trim()) {
    errors.push('Le nom du projet est requis.');
  }
  if (!input.sourceCode.trim() || input.sourceCode.trim().length < 15) {
    errors.push('Le code source cible doit contenir au moins 15 caractères.');
  }
  if (!input.targetFunction.trim()) {
    errors.push('Vous devez préciser la fonction ou méthode cible à éprouver.');
  }
  return {
    valid: errors.length === 0,
    errors,
  };
}

export function isCppSourceCode(code: string): boolean {
  const trimmed = code.trim();
  if (!trimmed) return false;
  if (
    /#include\s*<(?:iostream|vector|string|string_view|memory|algorithm|unordered_map|map|set|array|span|optional|variant|fstream|sstream|stdexcept|cstdint|cstdio|cstdlib|cstring|utility|functional|tuple)>/.test(
      trimmed,
    )
  ) {
    return true;
  }
  return /\bstd::|\busing\s+namespace\s+[a-zA-Z_]|\bnamespace\s+[a-zA-Z_][a-zA-Z0-9_]*\s*\{|\btemplate\s*<|\bnullptr\b|\bconstexpr\b|\bclass\s+[A-Za-z_][A-Za-z0-9_]*\s*(?:final\s*)?[{:]/.test(
    trimmed,
  );
}

export interface NonNativeLanguageMatch {
  language: 'rust' | 'go' | 'java' | 'php' | 'csharp' | 'ruby';
  displayName: string;
  toolchainBinary: string;
}

export function detectNonNativeSourceLanguage(code: string): NonNativeLanguageMatch | null {
  const trimmed = code.trim();
  if (!trimmed) return null;
  if (/<\?php\b/i.test(trimmed)) {
    return { language: 'php', displayName: 'PHP', toolchainBinary: 'php' };
  }
  if (/^\s*package\s+[a-z_][a-z0-9_]*\b[\s\S]*^\s*func\s+[a-zA-Z_]/m.test(trimmed)) {
    return { language: 'go', displayName: 'Go', toolchainBinary: 'go' };
  }
  if (
    (/^\s*(?:pub\s+)?fn\s+[a-zA-Z_][a-zA-Z0-9_]*\s*\([^)]*\)\s*(?:->\s*[^{]+)?\{/m.test(trimmed) &&
      (/\blet\s+mut\s+|\bprintln!\s*\(|\bimpl\s+[A-Za-z_]|\buse\s+std::/m.test(trimmed))) ||
    /\bfn\s+main\s*\(\s*\)\s*\{[\s\S]*\bprintln!\s*\(/.test(trimmed)
  ) {
    return { language: 'rust', displayName: 'Rust', toolchainBinary: 'rustc' };
  }
  if (/^\s*using\s+System(?:\.[A-Za-z0-9_]+)?;/m.test(trimmed)) {
    return { language: 'csharp', displayName: 'C# (.NET)', toolchainBinary: 'dotnet' };
  }
  if (
    /\bpublic\s+class\s+[A-Z][A-Za-z0-9_]*\b/.test(trimmed) &&
    /\b(?:public|private|protected)\s+static\s+void\s+main\s*\(|\bSystem\.out\.print/.test(trimmed)
  ) {
    return { language: 'java', displayName: 'Java', toolchainBinary: 'javac' };
  }
  if (
    /^\s*def\s+[a-zA-Z_][a-zA-Z0-9_?!]*[^\n:]*\n[\s\S]*^\s*end\s*$/m.test(trimmed) &&
    !/^\s*def\s+[a-zA-Z_][a-zA-Z0-9_]*\s*\([^)]*\)\s*:/m.test(trimmed)
  ) {
    return { language: 'ruby', displayName: 'Ruby', toolchainBinary: 'ruby' };
  }
  return null;
}

export function detectLanguageFromCode(code: string): SupportedLanguage {
  const trimmed = code.trim();
  if (!trimmed) return 'typescript';

  if (
    isCppSourceCode(trimmed) ||
    /#include\s*<[^>]+>|#include\s*"[^"]+"|\bsizeof\s*\(|\bmalloc\s*\(|\bfree\s*\(/.test(trimmed)
  ) {
    return 'c';
  }
  if (/^\s*def\s+[a-zA-Z_][a-zA-Z0-9_]*\s*\(|^\s*import\s+[a-zA-Z_]|^\s*from\s+[a-zA-Z_.]+\s+import\b/m.test(trimmed)) {
    return 'python';
  }
  if (
    /:\s*(string|number|boolean|unknown|any|void|Record<|Array<|Promise<)/.test(trimmed) ||
    /\binterface\s+[A-Z]|\btype\s+[A-Z][a-zA-Z0-9_]*\s*=/.test(trimmed)
  ) {
    return 'typescript';
  }
  return 'javascript';
}

export function extractFunctionCandidates(code: string, language: SupportedLanguage): string[] {
  const candidates = new Set<string>();

  if (language === 'python') {
    const pyRegex = /^\s*(?:async\s+)?def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(/gm;
    let m: RegExpExecArray | null;
    while ((m = pyRegex.exec(code)) !== null) {
      if (!m[1].startsWith('__')) candidates.add(m[1]);
    }
    return Array.from(candidates);
  }

  if (language === 'c') {
    const cRegex = /^[a-zA-Z_][a-zA-Z0-9_:<>\s\*&]+\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\([^;{}]*\)\s*(?:const\s*)?(?:noexcept\s*)?\{/gm;
    let m: RegExpExecArray | null;
    while ((m = cRegex.exec(code)) !== null) {
      const name = m[1];
      if (!['if', 'for', 'while', 'switch', 'return', 'sizeof', 'catch'].includes(name)) {
        candidates.add(name);
      }
    }
    return Array.from(candidates);
  }

  const fnDecl = /\b(?:export\s+)?(?:async\s+)?function\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*(?:<[^>]*>)?\s*\(/g;
  const constArrow = /\b(?:export\s+)?(?:const|let)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*(?:async\s*)?(?:<[^>]*>)?\s*\(/g;
  const methodDecl = /^\s*(?:public|private|protected|async|static|\s)*([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\([^)]*\)\s*(?::\s*[^{]+)?\{/gm;

  let m: RegExpExecArray | null;
  while ((m = fnDecl.exec(code)) !== null) candidates.add(m[1]);
  while ((m = constArrow.exec(code)) !== null) candidates.add(m[1]);
  while ((m = methodDecl.exec(code)) !== null) {
    if (!['if', 'for', 'while', 'switch', 'catch', 'constructor'].includes(m[1])) {
      candidates.add(m[1]);
    }
  }

  return Array.from(candidates);
}

export function analyzeStaticMetrics(sourceCode: string, language: SupportedLanguage): StaticCodeMetrics {
  const lines = sourceCode.split(/\r?\n/);
  const totalLines = lines.length;
  const nonEmptyLines = lines.filter((l) => {
    const t = l.trim();
    return t.length > 0 && !t.startsWith('//') && !t.startsWith('#') && !t.startsWith('/*') && !t.startsWith('*');
  }).length;

  let branchCount = 0;
  const riskHotspots: Array<{ line: number; label: string }> = [];

  lines.forEach((rawLine, index) => {
    const lineNum = index + 1;
    const t = rawLine.trim();
    if (!t || t.startsWith('//') || t.startsWith('#')) return;

    const branchMatches = t.match(/\b(if|elif|else if|for|while|case|catch|except)\b|\?\s*[^:]+\s*:|&&|\|\|/g);
    if (branchMatches) {
      branchCount += branchMatches.length;
    }

    if (/\s\/\s*[a-zA-Z_(\[]|%\s*[a-zA-Z_(]/.test(t)) {
      riskHotspots.push({ line: lineNum, label: 'Division ou modulo sans garde explicite de zéro' });
    }
    if (language === 'c' && (/->/.test(t) || /\[[^\]]+\]/.test(t)) && !/if\s*\(/.test(t)) {
      riskHotspots.push({ line: lineNum, label: 'Déréférencement pointeur ou accès indexé' });
    }
    if (/JSON\.parse|json\.loads|base64\.|eval\(|exec\(/.test(t)) {
      riskHotspots.push({ line: lineNum, label: 'Désérialisation ou décodage d’entrée externe' });
    }
    if (/\.reduce\(|\bdiscount\b|\btotal\b|\bprice\b|\brate\b/i.test(t) && /[-+*]/.test(t)) {
      riskHotspots.push({ line: lineNum, label: 'Calcul arithmétique financier/bornes sensibles' });
    }
  });

  return {
    totalLines,
    nonEmptyLines,
    branchCount,
    cyclomaticComplexity: 1 + branchCount,
    riskHotspots: riskHotspots.slice(0, 8),
  };
}

export function applyTargetFunctionPatch(
  sourceCode: string,
  targetFunction: string,
  fullPatchedFunction?: string,
): string | null {
  if (!fullPatchedFunction || !fullPatchedFunction.trim()) return null;
  const cleanPatch = fullPatchedFunction.trim();

  // Python function replacement
  const pyPattern = new RegExp(
    `(^|\\n)([ \\t]*(?:async\\s+)?def\\s+${escapeRegExp(targetFunction)}\\s*\\([\\s\\S]*?)(?=\\n(?:def |class |@|\\S)|$)`,
  );
  if (pyPattern.test(sourceCode) && /^\s*(?:async\s+)?def\s+/m.test(cleanPatch)) {
    return sourceCode.replace(pyPattern, `$1${cleanPatch}`);
  }

  // JS / TS / C brace-delimited function replacement
  const declRegex = new RegExp(
    `(?:export\\s+)?(?:async\\s+)?(?:function\\s+${escapeRegExp(targetFunction)}|[a-zA-Z_][a-zA-Z0-9_\\s\\*]+\\s+${escapeRegExp(targetFunction)})\\s*\\(`,
  );
  const match = declRegex.exec(sourceCode);
  if (!match) return null;

  const startIdx = match.index;
  const openParenIdx = sourceCode.indexOf('(', startIdx);
  if (openParenIdx === -1) return null;

  // 1. Walk past balanced parameter list (...)
  let parenDepth = 0;
  let pos = openParenIdx;
  while (pos < sourceCode.length) {
    if (sourceCode[pos] === '(') parenDepth++;
    else if (sourceCode[pos] === ')') {
      parenDepth--;
      if (parenDepth === 0) {
        pos++;
        break;
      }
    }
    pos++;
  }
  if (parenDepth !== 0) return null;

  // 2. Walk past optional TypeScript return type annotation (handling `: { ... }`, `Promise<{ ... }>`, `A | { ... }`)
  let angleDepth = 0;
  let bodyOpenBraceIdx = -1;
  while (pos < sourceCode.length) {
    const ch = sourceCode[pos];
    if (ch === '<') {
      angleDepth++;
      pos++;
      continue;
    }
    if (ch === '>' && angleDepth > 0) {
      angleDepth--;
      pos++;
      continue;
    }
    if (ch === '(') {
      parenDepth++;
      pos++;
      continue;
    }
    if (ch === ')' && parenDepth > 0) {
      parenDepth--;
      pos++;
      continue;
    }
    if (ch === '{') {
      if (angleDepth > 0 || parenDepth > 0) {
        // Inside generic or parenthesized return type: skip balanced {...}
        let d = 0;
        while (pos < sourceCode.length) {
          if (sourceCode[pos] === '{') d++;
          else if (sourceCode[pos] === '}') {
            d--;
            if (d === 0) {
              pos++;
              break;
            }
          }
          pos++;
        }
        continue;
      }

      // Check previous non-whitespace char: if `:`, `|`, or `&`, this `{` is an object type literal, not the function body
      let prevIdx = pos - 1;
      while (prevIdx >= 0 && /\s/.test(sourceCode[prevIdx])) prevIdx--;
      const prevChar = prevIdx >= 0 ? sourceCode[prevIdx] : '';
      if (prevChar === ':' || prevChar === '|' || prevChar === '&') {
        let d = 0;
        while (pos < sourceCode.length) {
          if (sourceCode[pos] === '{') d++;
          else if (sourceCode[pos] === '}') {
            d--;
            if (d === 0) {
              pos++;
              break;
            }
          }
          pos++;
        }
        continue;
      }

      bodyOpenBraceIdx = pos;
      break;
    }
    pos++;
  }

  if (bodyOpenBraceIdx === -1) return null;

  // 3. Walk balanced function body {...} skipping string literals and comments
  let depth = 0;
  let endIdx = -1;
  for (let i = bodyOpenBraceIdx; i < sourceCode.length; i++) {
    const c = sourceCode[i];
    const next = sourceCode[i + 1];
    if (c === '/' && next === '/') {
      const nl = sourceCode.indexOf('\n', i + 2);
      i = nl === -1 ? sourceCode.length : nl;
      continue;
    }
    if (c === '/' && next === '*') {
      const closeComment = sourceCode.indexOf('*/', i + 2);
      i = closeComment === -1 ? sourceCode.length : closeComment + 1;
      continue;
    }
    if (c === "'" || c === '"') {
      i++;
      while (i < sourceCode.length) {
        if (sourceCode[i] === '\\') i += 2;
        else if (sourceCode[i] === c) break;
        else i++;
      }
      continue;
    }
    if (c === '{') depth++;
    else if (c === '}') {
      depth--;
      if (depth === 0) {
        endIdx = i + 1;
        break;
      }
    }
  }

  if (endIdx === -1) return null;
  return sourceCode.slice(0, startIdx) + cleanPatch + sourceCode.slice(endIdx);
}

function escapeRegExp(val: string): string {
  return val.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function inferNodeKind(name: string): DependencyNode['kind'] {
  const lower = name.toLowerCase();
  if (/(db|sql|postgres|redis|cache|store|repo|bucket|fs)/.test(lower)) return 'datastore';
  if (/(http|api|client|gateway|stripe|oauth|smtp|webhook|external|service)/.test(lower)) return 'external';
  if (/\(/.test(name) || /^[a-z][a-zA-Z0-9_]+$/.test(name)) return 'function';
  return 'module';
}

export function parseArchitectureContext(rawInput: string, targetFunction?: string): ArchitectureContext {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return {
      rawInput: '',
      nodes: targetFunction
        ? [{ id: targetFunction, name: targetFunction, kind: 'function', riskNote: 'Cible principale' }]
        : [],
      edges: [],
      summary: 'Aucune carte architecturale fournie.',
    };
  }

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed) as Record<string, unknown>;
      const nodes: DependencyNode[] = [];
      const edges: DependencyEdge[] = [];
      const seenNodes = new Set<string>();

      const addNode = (
        id: string,
        name?: string,
        kind?: DependencyNode['kind'],
        riskNote?: string,
        extra?: Pick<DependencyNode, 'address' | 'sizeBytes' | 'section' | 'file' | 'lineRange'>,
      ) => {
        const cleanId = id.trim();
        if (!cleanId || seenNodes.has(cleanId)) return;
        seenNodes.add(cleanId);
        nodes.push({
          id: cleanId,
          name: name?.trim() || cleanId,
          kind: kind || inferNodeKind(cleanId),
          riskNote,
          ...(extra?.address ? { address: extra.address } : {}),
          ...(typeof extra?.sizeBytes === 'number' ? { sizeBytes: extra.sizeBytes } : {}),
          ...(extra?.section ? { section: extra.section } : {}),
          ...(extra?.file ? { file: extra.file } : {}),
          ...(extra?.lineRange ? { lineRange: extra.lineRange } : {}),
        });
      };

      if (Array.isArray(parsed.nodes)) {
        for (const item of parsed.nodes) {
          if (typeof item === 'string') {
            addNode(item);
          } else if (item && typeof item === 'object') {
            const obj = item as Record<string, unknown>;
            const id = String(obj.id ?? obj.name ?? '');
            const kindRaw = String(obj.kind ?? obj.type ?? '');
            const kind: DependencyNode['kind'] =
              kindRaw === 'datastore' || kindRaw === 'external' || kindRaw === 'function' || kindRaw === 'module'
                ? kindRaw
                : inferNodeKind(id);
            const rawLineRange = Array.isArray(obj.lineRange) && obj.lineRange.length === 2
              ? ([Number(obj.lineRange[0]), Number(obj.lineRange[1])] as [number, number])
              : undefined;
            addNode(
              id,
              obj.name ? String(obj.name) : id,
              kind,
              obj.riskNote || obj.risk ? String(obj.riskNote ?? obj.risk) : undefined,
              {
                address: obj.address ? String(obj.address) : obj.offset ? String(obj.offset) : undefined,
                sizeBytes: typeof obj.sizeBytes === 'number' ? obj.sizeBytes : typeof obj.size === 'number' ? obj.size : undefined,
                section: obj.section ? String(obj.section) : undefined,
                file: obj.file ? String(obj.file) : undefined,
                lineRange: rawLineRange,
              },
            );
          }
        }
      }

      const rawEdges = Array.isArray(parsed.edges)
        ? parsed.edges
        : Array.isArray(parsed.dependencies)
          ? parsed.dependencies
          : [];

      for (const item of rawEdges) {
        if (item && typeof item === 'object') {
          const obj = item as Record<string, unknown>;
          const from = String(obj.from ?? obj.source ?? '').trim();
          const to = String(obj.to ?? obj.target ?? '').trim();
          const relation = String(obj.relation ?? obj.type ?? 'dépend de').trim();
          if (from && to) {
            addNode(from);
            addNode(to);
            edges.push({
              from,
              to,
              relation,
              critical: Boolean(obj.critical),
            });
          }
        }
      }

      if (nodes.length > 0 || edges.length > 0) {
        if (targetFunction && !seenNodes.has(targetFunction)) {
          addNode(targetFunction, targetFunction, 'function', 'Fonction ciblée');
        }
        return {
          rawInput,
          nodes,
          edges,
          summary:
            typeof parsed.summary === 'string'
              ? parsed.summary
              : `${nodes.length} composants et ${edges.length} liaisons extraits.`,
        };
      }
    } catch {
      // Fall through to text parser
    }
  }

  const nodes: DependencyNode[] = [];
  const edges: DependencyEdge[] = [];
  const seenNodes = new Set<string>();

  const ensureNode = (rawName: string, riskNote?: string) => {
    const clean = rawName.replace(/^[*\-\s`]+|[`\s]+$/g, '').trim();
    if (!clean) return '';
    if (!seenNodes.has(clean)) {
      seenNodes.add(clean);
      nodes.push({
        id: clean,
        name: clean,
        kind: inferNodeKind(clean),
        riskNote,
      });
    }
    return clean;
  };

  const lines = trimmed.split(/\r?\n/);
  for (const line of lines) {
    const arrowMatch = line.match(
      /^\s*(?:[-*]\s*)?(.+?)\s*(?:->|-->|=>)\s*([^:(\n]+)(?:\s*[:(]\s*([^)\n]+)\)?)?/,
    );
    if (arrowMatch) {
      const from = ensureNode(arrowMatch[1]);
      const to = ensureNode(arrowMatch[2]);
      const relation = (arrowMatch[3] || 'appelle').trim();
      if (from && to) {
        edges.push({
          from,
          to,
          relation,
          critical: /critique|sensible|auth|paiement|overflow|unsafe|non valid/i.test(relation),
        });
      }
    }
  }

  if (targetFunction) {
    ensureNode(targetFunction, 'Fonction ciblée');
  }

  return {
    rawInput,
    nodes,
    edges,
    summary:
      edges.length > 0
        ? `${nodes.length} nœuds et ${edges.length} dépendances analysés.`
        : 'Contexte textuel libre transmis au moteur LLM.',
  };
}

export function computeTestStats(results: ExecutedTestResult[]) {
  const total = results.length;
  const passed = results.filter((r) => r.status === 'passed').length;
  const failed = results.filter((r) => r.status === 'failed').length;
  const timedOutOrErrored = results.filter((r) => r.status === 'timeout' || r.status === 'error').length;
  const totalDurationMs = results.reduce((acc, r) => acc + (r.durationMs || 0), 0);
  const failureRate = total > 0 ? Math.round(((total - passed) / total) * 100) : 0;

  return {
    total,
    passed,
    failed,
    timedOutOrErrored,
    failingTotal: total - passed,
    totalDurationMs,
    failureRate,
  };
}

export function severityWeight(severity: BugSeverity): number {
  switch (severity) {
    case 'critique':
      return 4;
    case 'elevee':
      return 3;
    case 'moyenne':
      return 2;
    case 'faible':
      return 1;
  }
}

export function formatBugReportMarkdown(audit: AuditRunResult): string {
  const stats = computeTestStats(audit.testResults);
  const lines: string[] = [
    `# Rapport d'épreuve et d'anomalies — ${audit.projectName}`,
    ``,
    `- **Date** : ${new Date(audit.createdAt).toLocaleString('fr-FR')}`,
    `- **Langage** : ${audit.language}`,
    `- **Profil d'épreuve** : ${audit.profile}`,
    `- **Fonction ciblée** : \`${audit.targetFunction}\``,
    `- **Suspicion initiale** : ${audit.suspicionNotes || 'Non spécifiée'}`,
    `- **Bilan d'exécution sandbox** : ${stats.passed}/${stats.total} tests réussis, ${stats.failingTotal} en échec (${audit.totalDurationMs} ms)`,
    audit.coverage
      ? `- **Couverture mesurée** : ${audit.coverage.linePct.toFixed(1)}% lignes (${audit.coverage.coveredLines.length}/${audit.coverage.totalLines}) via ${audit.coverage.tool}`
      : `- **Couverture mesurée** : Non disponible`,
    ``,
    `## Synthèse exécutive`,
    audit.executiveSummary,
    ``,
  ];

  if (audit.bugReports.length === 0) {
    lines.push(`## Anomalies détectées`, `Aucune anomalie détectée sur les scénarios exécutés.`);
  } else {
    lines.push(`## Anomalies détectées (${audit.bugReports.length})`);
    const sorted = [...audit.bugReports].sort((a, b) => severityWeight(b.severity) - severityWeight(a.severity));
    for (const bug of sorted) {
      lines.push(
        ``,
        `### ${bug.title} [${bug.severity.toUpperCase()}]`,
        `- **Fonction affectée** : \`${bug.affectedFunction}\``,
        `- **Catégorie** : ${bug.category}`,
        `- **Impact dépendances** : ${bug.dependencyImpact.length > 0 ? bug.dependencyImpact.join(', ') : 'Isolé'}`,
        `- **Entrée déclenchante** : \`${bug.failingInput}\``,
        `- **Comportement observé** : ${bug.observedBehavior}`,
        `- **Comportement attendu** : ${bug.expectedBehavior}`,
        `- **Cause racine** : ${bug.rootCause}`,
        ``,
        `**Étapes de reproduction :**`,
        ...bug.reproductionSteps.map((s, idx) => `${idx + 1}. ${s}`),
        ``,
        `**Correctif recommandé :**`,
        '```' + audit.language,
        bug.recommendedPatch,
        '```',
      );
    }
  }

  return lines.join('\n');
}

export function mergeCoverageTests(
  language: SupportedLanguage,
  existingTestCode: string,
  additionalTestCode: string,
): string {
  const addition = additionalTestCode.trim();
  if (!addition) return existingTestCode;

  if (language === 'typescript' || language === 'javascript') {
    const existingLines = new Set(existingTestCode.split(/\r?\n/).map((l) => l.trim()));
    const filteredLines = addition.split(/\r?\n/).filter((line) => {
      const trimmed = line.trim();
      if (trimmed.startsWith('import ') && existingLines.has(trimmed)) {
        return false;
      }
      if (/^import\s+test\s+from\s+['"]node:test['"]/.test(trimmed)) return false;
      if (/^import\s+assert\s+from\s+['"]node:assert\/strict['"]/.test(trimmed)) return false;
      return true;
    });
    return `${existingTestCode.trimEnd()}\n\n${filteredLines.join('\n').trim()}\n`;
  }

  if (language === 'python') {
    const existingLines = new Set(existingTestCode.split(/\r?\n/).map((l) => l.trim()));
    const filteredLines = addition.split(/\r?\n/).filter((line) => {
      const trimmed = line.trim();
      if ((trimmed.startsWith('import ') || trimmed.startsWith('from ')) && existingLines.has(trimmed)) {
        return false;
      }
      return true;
    });
    return `${existingTestCode.trimEnd()}\n\n${filteredLines.join('\n').trim()}\n`;
  }

  // C: inject function definitions before int main and invoke run_cov_tests() before return 0
  if (/void\s+run_cov_tests\s*\(/.test(addition)) {
    const mainIdx = existingTestCode.search(/\bint\s+main\s*\(/);
    if (mainIdx !== -1) {
      const beforeMain = existingTestCode.slice(0, mainIdx);
      const mainAndAfter = existingTestCode.slice(mainIdx);
      const patchedMain = mainAndAfter.replace(/(\breturn\s+0\s*;)/, '    run_cov_tests();\n    $1');
      return `${beforeMain.trimEnd()}\n\n${addition}\n\n${patchedMain}`;
    }
  }

  return `${existingTestCode.trimEnd()}\n\n${addition}\n`;
}

export interface EgoGraphResult extends ArchitectureContext {
  totalNodesInFullGraph: number;
  totalEdgesInFullGraph: number;
  sliced: boolean;
}

/**
 * Extrait un sous-graphe borné à k sauts autour de la fonction cible afin d'éviter
 * d'injecter toute l'architecture JSON d'un grand logiciel dans le contexte du LLM.
 */
export function extractArchitectureEgoGraph(
  context: ArchitectureContext,
  targetFunction: string,
  maxHops = 2,
): EgoGraphResult {
  const totalNodesInFullGraph = context.nodes.length;
  const totalEdgesInFullGraph = context.edges.length;

  if (totalNodesInFullGraph <= 12 && totalEdgesInFullGraph <= 20) {
    return {
      ...context,
      totalNodesInFullGraph,
      totalEdgesInFullGraph,
      sliced: false,
    };
  }

  const targetLower = targetFunction.trim().toLowerCase();
  const matchedSeeds = context.nodes
    .filter((n) => {
      const idL = n.id.toLowerCase();
      const nameL = n.name.toLowerCase();
      return idL === targetLower || nameL === targetLower || idL.includes(targetLower) || nameL.includes(targetLower);
    })
    .map((n) => n.id);

  if (matchedSeeds.length === 0) {
    // Fallback: keep only direct target node + top critical nodes if symbol wasn't found in graph
    const criticalNodes = context.nodes.filter((n) => Boolean(n.riskNote)).slice(0, 8);
    const keepIds = new Set(criticalNodes.map((n) => n.id));
    const slicedEdges = context.edges.filter((e) => keepIds.has(e.from) || keepIds.has(e.to)).slice(0, 15);
    return {
      rawInput: JSON.stringify({ summary: context.summary, nodes: criticalNodes, edges: slicedEdges }, null, 2),
      nodes: criticalNodes,
      edges: slicedEdges,
      summary: context.summary,
      totalNodesInFullGraph,
      totalEdgesInFullGraph,
      sliced: true,
    };
  }

  const visited = new Set<string>(matchedSeeds);
  let frontier = new Set<string>(matchedSeeds);

  for (let hop = 0; hop < maxHops; hop++) {
    const nextFrontier = new Set<string>();
    for (const edge of context.edges) {
      // Hop 0 includes both callers (incoming) and callees (outgoing);
      // Hop >= 1 follows outgoing edges or critical links to capture blast radius without graph explosion.
      if (frontier.has(edge.from) && !visited.has(edge.to)) {
        if (hop === 0 || edge.critical) {
          visited.add(edge.to);
          nextFrontier.add(edge.to);
        }
      }
      if (hop === 0 && frontier.has(edge.to) && !visited.has(edge.from)) {
        visited.add(edge.from);
        nextFrontier.add(edge.from);
      }
    }
    if (nextFrontier.size === 0) break;
    frontier = nextFrontier;
  }

  const slicedNodes = context.nodes.filter((n) => visited.has(n.id));
  const slicedEdges = context.edges.filter((e) => visited.has(e.from) && visited.has(e.to));

  return {
    rawInput: JSON.stringify(
      {
        summary: context.summary || `Sous-graphe k=${maxHops} centré sur ${targetFunction}`,
        nodes: slicedNodes,
        edges: slicedEdges,
      },
      null,
      2,
    ),
    nodes: slicedNodes,
    edges: slicedEdges,
    summary: `Sous-graphe k=${maxHops} extrait : ${slicedNodes.length}/${totalNodesInFullGraph} nœuds, ${slicedEdges.length}/${totalEdgesInFullGraph} liens`,
    totalNodesInFullGraph,
    totalEdgesInFullGraph,
    sliced: slicedNodes.length < totalNodesInFullGraph || slicedEdges.length < totalEdgesInFullGraph,
  };
}


