import fs from 'node:fs/promises';
import path from 'node:path';

export type SastSeverity = 'critique' | 'elevee' | 'moyenne' | 'faible';

export interface SastRule {
  id: string;
  severity: SastSeverity;
  category: string;
  description: string;
  extensions: readonly string[];
  pattern: RegExp;
}

export interface SastFinding {
  ruleId: string;
  severity: SastSeverity;
  category: string;
  description: string;
  file: string;
  line: number;
  snippet: string;
}

export interface SastScanReport {
  targetPath: string;
  filesScanned: number;
  filesSkipped: number;
  truncated: boolean;
  rulesApplied: number;
  totalFindings: number;
  bySeverity: Record<SastSeverity, number>;
  findings: SastFinding[];
  note: string;
}

const IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  'coverage',
  '.jedi-store',
  '.next',
  '__pycache__',
  '.venv',
  'venv',
]);

const SCANNABLE_EXTS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
  '.c',
  '.h',
  '.cc',
  '.cpp',
  '.cxx',
  '.hpp',
  '.go',
  '.rs',
  '.java',
  '.php',
  '.rb',
  '.sh',
  '.bash',
]);

const JS_TS = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'] as const;
const PY = ['.py'] as const;
const C_CPP = ['.c', '.h', '.cc', '.cpp', '.cxx', '.hpp'] as const;
const PHP = ['.php'] as const;
const RB = ['.rb'] as const;
const JAVA = ['.java'] as const;
const GO = ['.go'] as const;
const SH = ['.sh', '.bash'] as const;

const SAST_RULES: readonly SastRule[] = [
  {
    id: 'js-eval',
    severity: 'elevee',
    category: 'code_execution',
    description: 'Exécution dynamique de code (eval / Function)',
    extensions: JS_TS,
    pattern: /\b(?:eval\s*\(|new\s+Function\s*\()/,
  },
  {
    id: 'js-child-process-exec',
    severity: 'elevee',
    category: 'command_injection',
    description: 'Appel shell via exec/execSync (vérifier concaténation d’entrée)',
    extensions: JS_TS,
    pattern: /\b(?:child_process\.)?(?:exec|execSync)\s*\(/,
  },
  {
    id: 'js-dangerous-html',
    severity: 'moyenne',
    category: 'xss',
    description: 'Injection HTML brute (innerHTML / dangerouslySetInnerHTML / document.write)',
    extensions: JS_TS,
    pattern: /\b(?:innerHTML|outerHTML|dangerouslySetInnerHTML|document\.write)\b/,
  },
  {
    id: 'js-sql-concat',
    severity: 'elevee',
    category: 'sql_injection',
    description: 'Requête SQL potentiellement construite par concaténation ou interpolation',
    extensions: [...JS_TS, ...PY, ...PHP, ...JAVA, ...GO],
    pattern: /\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^;\n]{0,120}(?:\+\s*[a-zA-Z_$]|\$\{|\.format\s*\(|%\s*\()/i,
  },
  {
    id: 'py-eval-exec',
    severity: 'elevee',
    category: 'code_execution',
    description: 'Exécution dynamique Python (eval / exec)',
    extensions: PY,
    pattern: /\b(?:eval|exec)\s*\(/,
  },
  {
    id: 'py-unsafe-deser',
    severity: 'critique',
    category: 'deserialization',
    description: 'Désérialisation potentiellement dangereuse (pickle / marshal / yaml.load sans SafeLoader)',
    extensions: PY,
    pattern: /\b(?:pickle\.loads?|marshal\.loads?|yaml\.load\s*\((?![^)]*SafeLoader)|shelve\.open\s*\()/,
  },
  {
    id: 'py-shell-true',
    severity: 'elevee',
    category: 'command_injection',
    description: 'Exécution système Python (os.system / popen / shell=True)',
    extensions: PY,
    pattern: /\b(?:os\.system|os\.popen)\s*\(|shell\s*=\s*True/,
  },
  {
    id: 'c-unsafe-buffer',
    severity: 'elevee',
    category: 'memory_safety',
    description: 'Fonction C non bornée (gets / strcpy / strcat / sprintf / vsprintf)',
    extensions: C_CPP,
    pattern: /\b(?:gets|strcpy|strcat|sprintf|vsprintf)\s*\(/,
  },
  {
    id: 'c-system-popen',
    severity: 'elevee',
    category: 'command_injection',
    description: 'Appel commande système C (system / popen)',
    extensions: C_CPP,
    pattern: /\b(?:system|popen)\s*\(/,
  },
  {
    id: 'c-format-string',
    severity: 'moyenne',
    category: 'format_string',
    description: 'Chaîne de format potentiellement contrôlée par variable',
    extensions: C_CPP,
    pattern: /\b(?:printf|fprintf|syslog)\s*\(\s*[a-zA-Z_][a-zA-Z0-9_]*\s*\)/,
  },
  {
    id: 'php-dangerous',
    severity: 'critique',
    category: 'code_execution',
    description: 'Fonction PHP à haut risque (eval / unserialize / system / shell_exec / passthru)',
    extensions: PHP,
    pattern: /\b(?:eval|unserialize|shell_exec|passthru|system|proc_open)\s*\(/,
  },
  {
    id: 'rb-unsafe-deser',
    severity: 'critique',
    category: 'deserialization',
    description: 'Désérialisation ou exécution dynamique Ruby (Marshal.load / YAML.load / eval)',
    extensions: RB,
    pattern: /\b(?:Marshal\.load|YAML\.load|eval|instance_eval)\s*\(/,
  },
  {
    id: 'java-unsafe-deser',
    severity: 'critique',
    category: 'deserialization',
    description: 'Désérialisation Java ou exécution directe (ObjectInputStream / Runtime.exec)',
    extensions: JAVA,
    pattern: /\b(?:ObjectInputStream|Runtime\.getRuntime\s*\(\s*\)\.exec)\b/,
  },
  {
    id: 'go-exec-command',
    severity: 'moyenne',
    category: 'command_injection',
    description: 'Exécution de commande externe Go (exec.Command)',
    extensions: GO,
    pattern: /\bexec\.Command(?:Context)?\s*\(/,
  },
  {
    id: 'sh-eval',
    severity: 'elevee',
    category: 'command_injection',
    description: 'Évaluation dynamique en script shell (eval / source variable)',
    extensions: SH,
    pattern: /^\s*eval\s+/,
  },
  {
    id: 'hardcoded-secret-hint',
    severity: 'moyenne',
    category: 'secrets',
    description: 'Indice potentiel de secret ou clé codée en dur (vérifier si factice)',
    extensions: [...SCANNABLE_EXTS],
    pattern: /\b(?:api[_-]?key|secret|password|private[_-]?key|access[_-]?token)\s*[:=]\s*['"][A-Za-z0-9+/=_-]{16,}['"]/i,
  },
];

function isCommentOnlyLine(line: string): boolean {
  const trimmed = line.trim();
  if (!trimmed) return true;
  return (
    trimmed.startsWith('//') ||
    trimmed.startsWith('#') ||
    trimmed.startsWith('*') ||
    trimmed.startsWith('/*') ||
    trimmed.startsWith('<!--')
  );
}

async function collectFiles(
  targetPath: string,
  maxFiles: number,
): Promise<{ files: string[]; skipped: number; truncated: boolean }> {
  const stat = await fs.stat(targetPath);
  if (stat.isFile()) {
    return { files: [targetPath], skipped: 0, truncated: false };
  }
  const files: string[] = [];
  let skipped = 0;
  let truncated = false;
  const stack: string[] = [targetPath];

  while (stack.length > 0 && files.length < maxFiles) {
    const dir = stack.pop()!;
    let entries;
    try {
      entries = await fs.readdir(dir, { withFileTypes: true });
    } catch {
      skipped++;
      continue;
    }
    for (const entry of entries) {
      if (files.length >= maxFiles) {
        truncated = true;
        break;
      }
      if (entry.isSymbolicLink()) {
        skipped++;
        continue;
      }
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) {
          skipped++;
          continue;
        }
        stack.push(full);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (SCANNABLE_EXTS.has(ext)) {
          files.push(full);
        } else {
          skipped++;
        }
      }
    }
  }
  if (stack.length > 0) truncated = true;
  return { files, skipped, truncated };
}

/**
 * Independent lightweight pattern scanner (no LLM, read-only).
 * Acts as a blind-spot guardrail complementing A/B/C triage passes.
 */
export async function runIndependentSastScan(options: {
  targetPath: string;
  maxFiles?: number;
  maxFindings?: number;
  maxFileBytes?: number;
}): Promise<SastScanReport> {
  const maxFiles = Math.max(1, Math.min(options.maxFiles ?? 100, 300));
  const maxFindings = Math.max(1, Math.min(options.maxFindings ?? 80, 200));
  const maxFileBytes = Math.max(4096, Math.min(options.maxFileBytes ?? 1_500_000, 4_000_000));

  const collected = await collectFiles(options.targetPath, maxFiles);
  const findings: SastFinding[] = [];
  let filesScanned = 0;
  let filesSkipped = collected.skipped;
  let truncated = collected.truncated;

  const baseDir = (await fs.stat(options.targetPath)).isDirectory()
    ? options.targetPath
    : path.dirname(options.targetPath);

  for (const file of collected.files) {
    if (findings.length >= maxFindings) {
      truncated = true;
      break;
    }
    let stat;
    try {
      stat = await fs.stat(file);
    } catch {
      filesSkipped++;
      continue;
    }
    if (stat.size > maxFileBytes) {
      filesSkipped++;
      continue;
    }
    let content: string;
    try {
      const buf = await fs.readFile(file);
      // Skip likely binary files containing NUL bytes in prefix.
      if (buf.subarray(0, Math.min(buf.length, 4096)).includes(0)) {
        filesSkipped++;
        continue;
      }
      content = buf.toString('utf8');
    } catch {
      filesSkipped++;
      continue;
    }
    filesScanned++;
    const ext = path.extname(file).toLowerCase();
    const activeRules = SAST_RULES.filter((r) => r.extensions.includes(ext));
    if (activeRules.length === 0) continue;

    const lines = content.split(/\r?\n/);
    const relFile = path.relative(baseDir, file) || path.basename(file);
    for (let i = 0; i < lines.length; i++) {
      if (findings.length >= maxFindings) {
        truncated = true;
        break;
      }
      const line = lines[i];
      if (isCommentOnlyLine(line)) continue;
      for (const rule of activeRules) {
        if (findings.length >= maxFindings) {
          truncated = true;
          break;
        }
        if (rule.pattern.test(line)) {
          findings.push({
            ruleId: rule.id,
            severity: rule.severity,
            category: rule.category,
            description: rule.description,
            file: relFile,
            line: i + 1,
            snippet: line.trim().slice(0, 180),
          });
        }
      }
    }
  }

  const bySeverity: Record<SastSeverity, number> = {
    critique: 0,
    elevee: 0,
    moyenne: 0,
    faible: 0,
  };
  for (const f of findings) {
    bySeverity[f.severity]++;
  }

  return {
    targetPath: options.targetPath,
    filesScanned,
    filesSkipped,
    truncated,
    rulesApplied: SAST_RULES.length,
    totalFindings: findings.length,
    bySeverity,
    findings,
    note:
      'Scan indépendant par motifs (sans modèle IA) servant de filet anti-angles-morts : ' +
      'une alerte est un indice à vérifier, jamais une preuve de vulnérabilité ; ' +
      'un scan vide ne remplace pas l’analyse A/B/C ni la relecture humaine ciblée.',
  };
}
