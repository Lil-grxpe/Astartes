import { parse as babelParse } from '@babel/parser';
import type {
  ArchEdge,
  ArchNode,
  ArchStratum,
  FunctionCallBinding,
  NodeKind,
  SoftwareProject,
} from '../src/types/architecture';
import { isCarteJson, parseCarteJson } from '../src/utils/carteAdapter';
import {
  BABEL_SOURCE_EXT,
  extractVueScriptContent,
  getTreeSitterSpecForPath,
  type ParsedAstFileInfo,
  parseWithTreeSitterAst,
  SUPPORTED_SOURCE_EXT,
} from './treeSitterAst';
import { attachWebSurfaceToProject } from './webRouteExtractor.ts';

export interface SourceFileInput {
  path: string;
  content: string;
}

export interface SourceAnalysisOutput {
  project: SoftwareProject;
  codeByNodeId: Record<string, string>;
  stats?: {
    analyzedFiles: number;
    ignoredFiles: string[];
    ignoredByExt: Record<string, number>;
  };
}

/**
 * Extensions de code sans grammaire WASM compatible dans l'environnement actuel
 * (ex. Dart ABI 15, Elm mémoire WASM, Haskell, Clojure, etc.), explicitement signalées si rencontrées.
 */
const KNOWN_UNSUPPORTED_CODE_EXT = /\.(dart|elm|hs|lhs|clj|cljs|erl|hrl|pl|pm|r|jl|nim|cr|fs|fsx|vb)$/i;

const CONFIG_JSON_FILE = /(^|\/)(tsconfig|jsconfig|package|carte|go\.mod|cargo|pyproject|composer|pom).*(\.json|\.toml|\.mod|\.xml)?$/i;

const IGNORED_PATH_SEGMENTS =
  /(^|\/)(node_modules|dist|build|\.git|\.next|\.nuxt|\.vite|target|__pycache__|\.venv|venv|bin|obj|vendor)(\/|$)/i;

interface TsAliasRule {
  prefix: string;
  suffix: string;
  targets: string[];
}

function detectLanguage(filePath: string): string {
  const lower = filePath.toLowerCase();
  if (lower.endsWith('.tsx') || lower.endsWith('.ts') || lower.endsWith('.mts') || lower.endsWith('.cts')) {
    return 'typescript';
  }
  const tsSpec = getTreeSitterSpecForPath(filePath);
  if (tsSpec) return tsSpec.displayLanguage;
  return 'javascript';
}

function formatModuleName(filePath: string): string {
  const clean = filePath.replace(/\\/g, '/').split('/').pop() || filePath;
  return clean.replace(SUPPORTED_SOURCE_EXT, '') || clean;
}

/**
 * Deterministic structural grouping by top-level directory / architectural folder.
 */
function deriveStratum(normPath: string): {
  id: string;
  label: string;
  order: number;
  kind: NodeKind;
  description: string;
} {
  const parts = normPath.split('/').filter(Boolean);
  const meaningful =
    parts.length > 2 && (parts[1] === 'src' || parts[1] === 'lib' || parts[1] === 'app')
      ? parts.slice(2)
      : parts[0] === 'src' || parts[0] === 'lib' || parts[0] === 'app'
        ? parts.slice(1)
        : parts;

  const folder = meaningful.length > 1 ? meaningful[0].toLowerCase() : 'root';

  if (/^(api|routes|controllers|handlers|gateway|endpoints|app|pages|views|components|ui|web|client|cmd)$/.test(folder)) {
    return {
      id: `stratum-${folder}`,
      label: `Interface · ${folder}`,
      order: 0,
      kind: folder === 'components' || folder === 'ui' || folder === 'views' || folder === 'pages' ? 'ui' : 'gateway',
      description: `Couche d’entrée et surfaces exposées dans ${folder}/.`,
    };
  }
  if (/^(services|service|domain|core|engine|engines|usecases|workflows|workers|jobs|server|backend|internal|pkg)$/.test(folder)) {
    return {
      id: `stratum-${folder}`,
      label: `Cœur métier · ${folder}`,
      order: 1,
      kind: 'service',
      description: `Logique applicative, moteurs et orchestration dans ${folder}/.`,
    };
  }
  if (/^(db|data|database|store|storage|repos|repositories|models|schema|entities|cache|migrations)$/.test(folder)) {
    return {
      id: `stratum-${folder}`,
      label: `Données · ${folder}`,
      order: 2,
      kind: 'storage',
      description: `Modèles, dépôts et persistance dans ${folder}/.`,
    };
  }
  if (/^(utils|util|lib|shared|common|helpers|types|config|constants|hooks|infra|include)$/.test(folder)) {
    return {
      id: `stratum-${folder}`,
      label: `Fondations · ${folder}`,
      order: 3,
      kind: 'utility',
      description: `Primitives transverses, types et utilitaires dans ${folder}/.`,
    };
  }
  if (folder === 'root') {
    return {
      id: 'stratum-root',
      label: 'Racine du projet',
      order: 0,
      kind: 'gateway',
      description: 'Points d’entrée et fichiers de niveau racine.',
    };
  }

  return {
    id: `stratum-${folder.replace(/[^a-z0-9_-]/g, '_')}`,
    label: `Domaine · ${folder}`,
    order: 2,
    kind: 'domain',
    description: `Sous-système regroupant les modules du dossier ${folder}/.`,
  };
}

function parseTsConfigAliases(files: SourceFileInput[]): { baseUrl: string; rules: TsAliasRule[] } {
  const tsconfigFile = files.find((f) => /(^|\/)(ts|js)config\.json$/i.test(f.path.replace(/\\/g, '/')));
  if (!tsconfigFile) return { baseUrl: '', rules: [] };
  try {
    const stripped = tsconfigFile.content
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .replace(/^\s*\/\/.*$/gm, '')
      .replace(/,\s*([}\]])/g, '$1');
    const parsed = JSON.parse(stripped) as {
      compilerOptions?: { baseUrl?: string; paths?: Record<string, string[]> };
    };
    const baseUrl = (parsed.compilerOptions?.baseUrl ?? '').replace(/^\.\/?/, '').replace(/\/$/, '');
    const pathsObj = parsed.compilerOptions?.paths ?? {};
    const rules: TsAliasRule[] = [];
    for (const [pattern, targets] of Object.entries(pathsObj)) {
      if (!Array.isArray(targets) || targets.length === 0) continue;
      const starIdx = pattern.indexOf('*');
      if (starIdx >= 0) {
        rules.push({
          prefix: pattern.slice(0, starIdx),
          suffix: pattern.slice(starIdx + 1),
          targets,
        });
      } else {
        rules.push({ prefix: pattern, suffix: '', targets });
      }
    }
    return { baseUrl, rules };
  } catch {
    return { baseUrl: '', rules: [] };
  }
}

const JS_CALL_KEYWORDS = new Set([
  'if',
  'for',
  'while',
  'switch',
  'catch',
  'return',
  'typeof',
  'instanceof',
  'await',
  'yield',
  'import',
  'export',
  'function',
  'class',
  'new',
  'super',
  'delete',
  'void',
  'throw',
]);

interface AstLikeNode {
  type: string;
  [key: string]: unknown;
}

function isAstNode(val: unknown): val is AstLikeNode {
  return Boolean(val && typeof val === 'object' && typeof (val as AstLikeNode).type === 'string');
}

function readIdentifierName(node: unknown): string | null {
  if (!isAstNode(node)) return null;
  if (node.type === 'Identifier' && typeof node.name === 'string') return node.name;
  if (node.type === 'StringLiteral' && typeof node.value === 'string') return node.value;
  if (node.type === 'JSXIdentifier' && typeof node.name === 'string') return node.name;
  return null;
}

/**
 * Real compiler-grade TypeScript / TSX / JavaScript / JSX AST parser using `@babel/parser`.
 */
function parseTypeScriptAst(
  normPath: string,
  contentToParse: string,
  languageOverride?: string,
  locOverride?: number,
  rawFullContent?: string
): ParsedAstFileInfo {
  const exportsSet = new Set<string>();
  const imports: ParsedAstFileInfo['imports'] = [];
  const fnCallsMap = new Map<string, Set<string>>();
  let complexity = 1;

  const ensureFnScope = (name: string): Set<string> => {
    let set = fnCallsMap.get(name);
    if (!set) {
      set = new Set<string>();
      fnCallsMap.set(name, set);
    }
    return set;
  };

  let ast: AstLikeNode | null = null;
  try {
    ast = babelParse(contentToParse, {
      sourceType: 'unambiguous',
      plugins: ['typescript', 'jsx', 'decorators-legacy'],
      errorRecovery: true,
    }) as unknown as AstLikeNode;
  } catch {
    ast = null;
  }

  if (ast) {
    const scopeStack: string[] = ['<module>'];
    const classStack: string[] = [];

    const recordCall = (name: string | null) => {
      if (!name || JS_CALL_KEYWORDS.has(name) || name === 'require') return;
      const currentScope = scopeStack[scopeStack.length - 1] ?? '<module>';
      ensureFnScope(currentScope).add(name);
      if (classStack.length > 0) {
        ensureFnScope(classStack[classStack.length - 1]).add(name);
      }
    };

    const visit = (node: unknown): void => {
      if (!isAstNode(node)) return;
      const t = node.type;

      if (
        t === 'IfStatement' ||
        t === 'ForStatement' ||
        t === 'ForInStatement' ||
        t === 'ForOfStatement' ||
        t === 'WhileStatement' ||
        t === 'DoWhileStatement' ||
        t === 'CatchClause' ||
        t === 'ConditionalExpression'
      ) {
        complexity++;
      } else if (t === 'SwitchCase' && node.test != null) {
        complexity++;
      } else if (
        t === 'LogicalExpression' &&
        (node.operator === '&&' || node.operator === '||' || node.operator === '??')
      ) {
        complexity++;
      }

      if (t === 'ImportDeclaration') {
        const source = node.source as AstLikeNode | undefined;
        if (source && typeof source.value === 'string') {
          const names: string[] = [];
          const specs = Array.isArray(node.specifiers) ? node.specifiers : [];
          for (const sp of specs) {
            if (!isAstNode(sp)) continue;
            if (sp.type === 'ImportSpecifier') {
              const impName = readIdentifierName(sp.imported) ?? readIdentifierName(sp.local);
              if (impName) names.push(impName);
            } else if (sp.type === 'ImportDefaultSpecifier') {
              const defName = readIdentifierName(sp.local);
              if (defName) names.push(defName);
            } else if (sp.type === 'ImportNamespaceSpecifier') {
              names.push('*');
            }
          }
          imports.push({ spec: source.value, importedNames: names });
        }
        return;
      }

      if (t === 'ExportNamedDeclaration') {
        const specs = Array.isArray(node.specifiers) ? node.specifiers : [];
        const reexportNames: string[] = [];
        for (const sp of specs) {
          if (!isAstNode(sp)) continue;
          const exportedName = readIdentifierName(sp.exported);
          const localName = readIdentifierName(sp.local);
          if (exportedName) exportsSet.add(exportedName);
          if (localName) reexportNames.push(localName);
        }
        const source = node.source as AstLikeNode | undefined;
        if (source && typeof source.value === 'string') {
          imports.push({ spec: source.value, importedNames: reexportNames });
        }

        const decl = node.declaration;
        if (isAstNode(decl)) {
          if (
            (decl.type === 'FunctionDeclaration' ||
              decl.type === 'ClassDeclaration' ||
              decl.type === 'TSInterfaceDeclaration' ||
              decl.type === 'TSTypeAliasDeclaration' ||
              decl.type === 'TSEnumDeclaration') &&
            decl.id
          ) {
            const name = readIdentifierName(decl.id);
            if (name) exportsSet.add(name);
          } else if (decl.type === 'VariableDeclaration' && Array.isArray(decl.declarations)) {
            for (const d of decl.declarations) {
              if (isAstNode(d)) {
                const name = readIdentifierName(d.id);
                if (name) exportsSet.add(name);
              }
            }
          }
          visit(decl);
        }
        return;
      }

      if (t === 'ExportAllDeclaration') {
        const source = node.source as AstLikeNode | undefined;
        if (source && typeof source.value === 'string') {
          imports.push({ spec: source.value, importedNames: ['*'] });
        }
        const exported = readIdentifierName(node.exported);
        if (exported) exportsSet.add(exported);
        return;
      }

      if (t === 'ExportDefaultDeclaration') {
        exportsSet.add('default');
        const decl = node.declaration;
        if (isAstNode(decl) && decl.id) {
          const name = readIdentifierName(decl.id);
          if (name) exportsSet.add(name);
        }
      }

      if (t === 'CallExpression') {
        const callee = node.callee;
        const args = Array.isArray(node.arguments) ? node.arguments : [];
        if (isAstNode(callee)) {
          if (callee.type === 'Import' && isAstNode(args[0]) && args[0].type === 'StringLiteral') {
            if (typeof args[0].value === 'string') {
              imports.push({ spec: args[0].value, importedNames: [], isDynamic: true });
            }
          } else if (
            callee.type === 'Identifier' &&
            callee.name === 'require' &&
            isAstNode(args[0]) &&
            args[0].type === 'StringLiteral'
          ) {
            if (typeof args[0].value === 'string') {
              imports.push({ spec: args[0].value, importedNames: [] });
            }
          } else if (callee.type === 'Identifier') {
            recordCall(readIdentifierName(callee));
          } else if (callee.type === 'MemberExpression') {
            recordCall(readIdentifierName(callee.property));
          }
        }
      }

      if (t === 'NewExpression') {
        const callee = node.callee;
        if (isAstNode(callee)) {
          if (callee.type === 'Identifier') {
            recordCall(readIdentifierName(callee));
          } else if (callee.type === 'MemberExpression') {
            recordCall(readIdentifierName(callee.property));
          }
        }
      }

      if (t === 'JSXOpeningElement') {
        const jsxName = node.name;
        if (isAstNode(jsxName)) {
          if (jsxName.type === 'JSXIdentifier') {
            const name = readIdentifierName(jsxName);
            if (name && /^[A-Z]/.test(name)) recordCall(name);
          } else if (jsxName.type === 'JSXMemberExpression') {
            const propName = readIdentifierName(jsxName.property);
            if (propName && /^[A-Z]/.test(propName)) recordCall(propName);
          }
        }
      }

      let pushedScope = false;
      let pushedClass = false;

      if (t === 'FunctionDeclaration') {
        const fnName = readIdentifierName(node.id) ?? '<anonymous>';
        ensureFnScope(fnName);
        scopeStack.push(fnName);
        pushedScope = true;
      } else if (t === 'ClassDeclaration' || t === 'ClassExpression') {
        const clsName = readIdentifierName(node.id) ?? '<class>';
        ensureFnScope(clsName);
        classStack.push(clsName);
        pushedClass = true;
      } else if (t === 'ClassMethod' || t === 'ClassPrivateMethod' || t === 'ObjectMethod') {
        const mName = readIdentifierName(node.key);
        if (mName && mName !== 'constructor') {
          const prefix = classStack[classStack.length - 1];
          const scopedName = prefix ? `${prefix}.${mName}` : mName;
          ensureFnScope(scopedName);
          scopeStack.push(scopedName);
          pushedScope = true;
        }
      } else if (t === 'VariableDeclarator') {
        const varName = readIdentifierName(node.id);
        const init = node.init;
        if (
          varName &&
          isAstNode(init) &&
          (init.type === 'ArrowFunctionExpression' || init.type === 'FunctionExpression')
        ) {
          ensureFnScope(varName);
          scopeStack.push(varName);
          pushedScope = true;
        }
      }

      for (const [k, v] of Object.entries(node)) {
        if (
          k === 'loc' ||
          k === 'start' ||
          k === 'end' ||
          k === 'extra' ||
          k === 'leadingComments' ||
          k === 'trailingComments' ||
          k === 'innerComments'
        ) {
          continue;
        }
        if (Array.isArray(v)) {
          for (const item of v) {
            if (isAstNode(item)) visit(item);
          }
        } else if (isAstNode(v)) {
          visit(v);
        }
      }

      if (pushedScope) scopeStack.pop();
      if (pushedClass) classStack.pop();
    };

    visit(ast);
  }

  return {
    normPath,
    content: rawFullContent ?? contentToParse,
    language: languageOverride ?? detectLanguage(normPath),
    loc: locOverride ?? contentToParse.split(/\r?\n/).length,
    complexity,
    exports: Array.from(exportsSet),
    imports,
    functions: Array.from(fnCallsMap.entries()).map(([name, calls]) => ({
      name,
      calls: Array.from(calls),
    })),
  };
}

function resolveImportToPaths(
  sourcePath: string,
  spec: string,
  allPaths: string[],
  allNoExtMap: Map<string, string>,
  lowerNoExtMap: Map<string, string>,
  packageFilesMap: Map<string, string[]>,
  dirFilesMap: Map<string, string[]>,
  aliasConfig: { baseUrl: string; rules: TsAliasRule[] }
): string[] {
  const candidates: string[] = [];

  for (const rule of aliasConfig.rules) {
    if (spec.startsWith(rule.prefix) && spec.endsWith(rule.suffix)) {
      const middle = spec.slice(rule.prefix.length, spec.length - rule.suffix.length);
      for (const target of rule.targets) {
        const mapped = target.replace('*', middle).replace(/^\.\/?/, '');
        candidates.push(aliasConfig.baseUrl ? `${aliasConfig.baseUrl}/${mapped}` : mapped);
      }
    }
  }

  if (spec.startsWith('@/') || spec.startsWith('~/')) {
    const rest = spec.slice(2);
    candidates.push(rest, `src/${rest}`);
  } else if (spec.startsWith('.')) {
    const sourceParts = sourcePath.split('/').slice(0, -1);
    const base = [...sourceParts];
    for (const seg of spec.split('/')) {
      if (seg === '.' || seg === '') continue;
      if (seg === '..') base.pop();
      else base.push(seg);
    }
    candidates.push(base.join('/'));
  } else {
    const slashed = spec.replace(/^\/+/, '');
    candidates.push(spec, slashed);
    if (aliasConfig.baseUrl) {
      candidates.push(`${aliasConfig.baseUrl}/${spec}`);
    }
    const sourceDir = sourcePath.split('/').slice(0, -1).join('/');
    if (sourceDir) {
      candidates.push(`${sourceDir}/${spec}`);
    }
    // Strip leading module/org/domain prefixes (e.g. github.com/org/repo/internal/billing -> internal/billing)
    const parts = slashed.split('/').filter(Boolean);
    for (let i = 1; i < parts.length - 1; i++) {
      candidates.push(parts.slice(i).join('/'));
    }
  }

  for (const rawCand of candidates) {
    const clean = rawCand.replace(/\/+/g, '/').replace(/^\.\//, '');
    const stripped = clean.replace(SUPPORTED_SOURCE_EXT, '');

    if (allPaths.includes(clean)) return [clean];
    const directNoExt = allNoExtMap.get(stripped);
    if (directNoExt) return [directNoExt];
    const indexNoExt =
      allNoExtMap.get(`${stripped}/index`) ??
      allNoExtMap.get(`${stripped}/__init__`) ??
      allNoExtMap.get(`${stripped}/mod`);
    if (indexNoExt) return [indexNoExt];

    // Case-insensitive match (OCaml, ReScript, Elixir, Windows C#/C++ headers)
    const lowerHit =
      lowerNoExtMap.get(stripped.toLowerCase()) ??
      lowerNoExtMap.get(`${stripped.toLowerCase()}/__init__`) ??
      lowerNoExtMap.get(`${stripped.toLowerCase()}/mod`);
    if (lowerHit) return [lowerHit];

    // Suffix match (handles root directory prefix in uploaded folders)
    const suffixHit = allPaths.find((p) => {
      const pNoExt = p.replace(SUPPORTED_SOURCE_EXT, '');
      return (
        p.endsWith(`/${clean}`) ||
        pNoExt.endsWith(`/${stripped}`) ||
        pNoExt.endsWith(`/${stripped}/index`) ||
        pNoExt.endsWith(`/${stripped}/__init__`) ||
        pNoExt.endsWith(`/${stripped}/mod`)
      );
    });
    if (suffixHit) return [suffixHit];

    // Package / namespace match (Java, C#, Kotlin, Scala, PHP, Elixir)
    const dotted = clean.replace(/\//g, '.');
    const pkgHits = packageFilesMap.get(dotted);
    if (pkgHits && pkgHits.length > 0) return pkgHits;

    // Directory-level package match (Go packages, Python packages, Rust modules)
    const dirHits = dirFilesMap.get(stripped);
    if (dirHits && dirHits.length > 0) return dirHits;

    for (const [dirKey, filesInDir] of dirFilesMap.entries()) {
      if (dirKey.endsWith(`/${stripped}`) && filesInDir.length > 0) {
        return filesInDir;
      }
    }
  }

  return [];
}

/**
 * Complete backend multi-language AST analyzer (`@babel/parser` for TS/TSX/JS/JSX +
 * `web-tree-sitter` WebAssembly AST grammars for 21+ languages + `carte.json`)
 * with ZERO artificial truncation and zero regex pseudo-parsers.
 */
export async function analyzeSourceCodebaseComplete(
  projectName: string,
  files: SourceFileInput[]
): Promise<SourceAnalysisOutput> {
  const carteJsonFile = files.find(
    (f) => /\.json$/i.test(f.path) && !/(ts|js|package)config\.json$/i.test(f.path)
  );
  if (carteJsonFile && files.length <= 2) {
    try {
      const parsedJson = JSON.parse(carteJsonFile.content);
      if (isCarteJson(parsedJson)) {
        return {
          project: parseCarteJson(parsedJson, projectName.trim() || undefined),
          codeByNodeId: {},
          stats: {
            analyzedFiles: 1,
            ignoredFiles: [],
            ignoredByExt: {},
          },
        };
      }
    } catch {
      // Fall through to normal source analysis
    }
  }

  const aliasConfig = parseTsConfigAliases(files);

  const normalizedFiles = files
    .map((f) => ({ path: f.path.replace(/\\/g, '/').replace(/^\.\//, ''), content: f.content }))
    .filter((f) => !IGNORED_PATH_SEGMENTS.test(f.path));

  const validFiles = normalizedFiles.filter((f) => SUPPORTED_SOURCE_EXT.test(f.path));
  const ignoredFiles: string[] = [];
  const ignoredByExt: Record<string, number> = {};

  for (const f of normalizedFiles) {
    if (SUPPORTED_SOURCE_EXT.test(f.path) || CONFIG_JSON_FILE.test(f.path)) continue;
    if (KNOWN_UNSUPPORTED_CODE_EXT.test(f.path) || /\.[a-z0-9]+$/i.test(f.path)) {
      ignoredFiles.push(f.path);
      const m = f.path.toLowerCase().match(/(\.[a-z0-9]+)$/);
      const ext = m ? m[1] : '(autre)';
      ignoredByExt[ext] = (ignoredByExt[ext] ?? 0) + 1;
    }
  }

  if (validFiles.length === 0) {
    const extList = Object.entries(ignoredByExt)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5)
      .map(([ext, count]) => `${ext} (${count})`)
      .join(', ');
    throw new Error(
      extList
        ? `Aucun fichier pris en charge par les parseurs AST (@babel/parser + Tree-sitter WASM). Fichiers ignorés sans grammaire AST active : ${extList}.`
        : 'Aucun fichier source pris en charge par les parseurs AST (@babel/parser + Tree-sitter WASM ou carte.json).'
    );
  }

  const parsedFiles: ParsedAstFileInfo[] = [];

  for (const f of validFiles) {
    if (BABEL_SOURCE_EXT.test(f.path)) {
      parsedFiles.push(parseTypeScriptAst(f.path, f.content));
      continue;
    }

    if (/\.vue$/i.test(f.path)) {
      const vueScript = await extractVueScriptContent(f.content);
      if (vueScript && vueScript.scriptContent.trim()) {
        parsedFiles.push(
          parseTypeScriptAst(
            f.path,
            vueScript.scriptContent,
            'vue',
            f.content.split(/\r?\n/).length,
            f.content
          )
        );
      } else {
        parsedFiles.push({
          normPath: f.path,
          content: f.content,
          language: 'vue',
          loc: f.content.split(/\r?\n/).length,
          complexity: 1,
          exports: [formatModuleName(f.path)],
          imports: [],
          functions: [],
        });
      }
      continue;
    }

    const tsResult = await parseWithTreeSitterAst(f.path, f.content);
    if (tsResult) {
      parsedFiles.push(tsResult);
    }
  }

  if (parsedFiles.length === 0) {
    throw new Error('Aucun fichier n’a pu être analysé par les parseurs AST.');
  }

  const allPaths = parsedFiles.map((p) => p.normPath);
  const allNoExtMap = new Map<string, string>();
  const lowerNoExtMap = new Map<string, string>();
  const pathToId = new Map<string, string>();
  const parsedByPath = new Map<string, ParsedAstFileInfo>();
  const packageFilesMap = new Map<string, string[]>();
  const dirFilesMap = new Map<string, string[]>();

  parsedFiles.forEach((pf, idx) => {
    const noExt = pf.normPath.replace(SUPPORTED_SOURCE_EXT, '');
    allNoExtMap.set(noExt, pf.normPath);
    lowerNoExtMap.set(noExt.toLowerCase(), pf.normPath);
    pathToId.set(pf.normPath, `mod-${idx + 1}`);
    parsedByPath.set(pf.normPath, pf);

    const slashIdx = pf.normPath.lastIndexOf('/');
    if (slashIdx > 0) {
      const dir = pf.normPath.slice(0, slashIdx);
      const list = dirFilesMap.get(dir) ?? [];
      list.push(pf.normPath);
      dirFilesMap.set(dir, list);
    }

    if (pf.declaredPackage) {
      const pkgList = packageFilesMap.get(pf.declaredPackage) ?? [];
      pkgList.push(pf.normPath);
      packageFilesMap.set(pf.declaredPackage, pkgList);

      for (const exp of pf.exports) {
        const bareExp = exp.includes('.') ? exp.split('.')[0] : exp;
        const fullKey = `${pf.declaredPackage}.${bareExp}`;
        const fList = packageFilesMap.get(fullKey) ?? [];
        if (!fList.includes(pf.normPath)) fList.push(pf.normPath);
        packageFilesMap.set(fullKey, fList);
      }
    }
  });

  const strataMap = new Map<string, ArchStratum>();
  const nodes: ArchNode[] = [];
  const edges: ArchEdge[] = [];
  const codeByNodeId: Record<string, string> = {};
  const langCounts = new Map<string, number>();

  for (const pf of parsedFiles) {
    langCounts.set(pf.language, (langCounts.get(pf.language) ?? 0) + 1);
    const id = pathToId.get(pf.normPath)!;
    const stratum = deriveStratum(pf.normPath);
    if (!strataMap.has(stratum.id)) {
      strataMap.set(stratum.id, {
        id: stratum.id,
        label: stratum.label,
        order: stratum.order,
        description: stratum.description,
      });
    }

    const exportsList =
      pf.exports.length > 0
        ? pf.exports
        : pf.functions.map((f) => f.name).filter((n) => n !== '<module>');

    nodes.push({
      id,
      name: formatModuleName(pf.normPath),
      path: pf.normPath,
      stratumId: stratum.id,
      kind: stratum.kind,
      loc: Math.max(1, pf.loc),
      complexity: pf.complexity,
      exports: exportsList.length > 0 ? exportsList : [formatModuleName(pf.normPath)],
      summary: `${pf.normPath} (${pf.language}) · ${pf.loc} lignes · complexité cyclomatique ${pf.complexity} · ${exportsList.length} symboles.`,
      hasFullCode: true,
      codeLanguage: pf.language,
    });

    codeByNodeId[id] = pf.content;
  }

  // Build edges WITH real AST function-to-function call bindings
  const edgeMap = new Map<string, ArchEdge>();

  for (const pf of parsedFiles) {
    const sourceId = pathToId.get(pf.normPath)!;
    for (const imp of pf.imports) {
      const resolvedPaths = resolveImportToPaths(
        pf.normPath,
        imp.spec,
        allPaths,
        allNoExtMap,
        lowerNoExtMap,
        packageFilesMap,
        dirFilesMap,
        aliasConfig
      );
      if (resolvedPaths.length === 0) continue;

      for (const resolvedPath of resolvedPaths) {
        if (resolvedPath === pf.normPath) continue;
        const targetId = pathToId.get(resolvedPath)!;
        const targetPf = parsedByPath.get(resolvedPath)!;
        const rawExports =
          targetPf.exports.length > 0 ? targetPf.exports : targetPf.functions.map((f) => f.name);

        // Include both full names ("Service.run") and short method names ("run") for call matching
        const targetExportSet = new Set<string>();
        const shortToCanonical = new Map<string, string>();
        for (const ex of rawExports) {
          targetExportSet.add(ex);
          if (ex.includes('.')) {
            const shortName = ex.split('.').pop()!;
            targetExportSet.add(shortName);
            if (!shortToCanonical.has(shortName)) {
              shortToCanonical.set(shortName, ex);
            }
          }
        }

        const bindings: FunctionCallBinding[] = [];
        const importedSet = new Set(imp.importedNames.filter((n) => n !== '*'));

        for (const srcFn of pf.functions) {
          for (const calleeName of srcFn.calls) {
            if (
              (importedSet.size > 0 && importedSet.has(calleeName)) ||
              targetExportSet.has(calleeName)
            ) {
              const resolvedToFn = shortToCanonical.get(calleeName) ?? calleeName;
              bindings.push({ fromFn: srcFn.name, toFn: resolvedToFn });
            }
          }
        }

        // For package/directory-level imports (e.g. Go / C# namespace) with multiple files,
        // skip linking files in that package that had zero matched symbols if at least one file matched.
        if (resolvedPaths.length > 1 && bindings.length === 0) {
          const anyFileHadMatch = resolvedPaths.some((rp) => {
            if (rp === pf.normPath) return false;
            const candPf = parsedByPath.get(rp);
            if (!candPf) return false;
            const candExports = new Set(
              candPf.exports.flatMap((e) => (e.includes('.') ? [e, e.split('.').pop()!] : [e]))
            );
            return pf.functions.some((sf) => sf.calls.some((c) => candExports.has(c)));
          });
          if (anyFileHadMatch) continue;
        }

        const key = `${sourceId}->${targetId}`;
        const existing = edgeMap.get(key);
        if (existing) {
          existing.weight += 1;
          if (bindings.length > 0) {
            const seen = new Set(
              (existing.callBindings ?? []).map((b) => `${b.fromFn}->${b.toFn}`)
            );
            const merged = [...(existing.callBindings ?? [])];
            for (const b of bindings) {
              const bk = `${b.fromFn}->${b.toFn}`;
              if (!seen.has(bk)) {
                seen.add(bk);
                merged.push(b);
              }
            }
            existing.callBindings = merged;
          }
        } else {
          const dedupedBindings: FunctionCallBinding[] = [];
          const seen = new Set<string>();
          for (const b of bindings) {
            const bk = `${b.fromFn}->${b.toFn}`;
            if (!seen.has(bk)) {
              seen.add(bk);
              dedupedBindings.push(b);
            }
          }
          const edge: ArchEdge = {
            id: `edge-${edges.length + 1}`,
            source: sourceId,
            target: targetId,
            kind: imp.isDynamic ? 'event' : 'import',
            weight: Math.max(1, dedupedBindings.length),
            callBindings: dedupedBindings.length > 0 ? dedupedBindings : undefined,
          };
          edges.push(edge);
          edgeMap.set(key, edge);
        }
      }
    }
  }

  const strata = Array.from(strataMap.values()).sort(
    (a, b) => a.order - b.order || a.label.localeCompare(b.label)
  );
  const dominantLang =
    [...langCounts.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] ?? 'Multi-langage';
  const totalLoc = nodes.reduce((sum, n) => sum + n.loc, 0);

  const ignoredNotice =
    ignoredFiles.length > 0
      ? ` · ${ignoredFiles.length} fichier(s) sans grammaire AST ignoré(s) (${Object.entries(ignoredByExt)
          .sort((a, b) => b[1] - a[1])
          .slice(0, 4)
          .map(([ext, count]) => `${ext}:${count}`)
          .join(', ')})`
      : '';

  const project = attachWebSurfaceToProject(
    {
      id: `custom-${Date.now()}`,
      name: projectName.trim() || 'Architecture analysée',
      language:
        langCounts.size > 1
          ? `Multi-langage (${Array.from(langCounts.keys()).slice(0, 4).join(', ')})`
          : dominantLang.toUpperCase(),
      description: `Analyse AST véritable (@babel/parser + Tree-sitter WASM, sans troncature) : ${nodes.length} modules, ${edges.length} liaisons statiques, ${totalLoc.toLocaleString('fr-FR')} lignes de code.${ignoredNotice}`,
      strata,
      nodes,
      edges,
      createdAt: new Date().toISOString(),
      isCustom: true,
      storedLocally: true,
    },
    files,
  );

  return {
    project,
    codeByNodeId,
    stats: {
      analyzedFiles: parsedFiles.length,
      ignoredFiles,
      ignoredByExt,
    },
  };
}
