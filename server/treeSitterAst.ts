import { createRequire } from 'node:module';
import path from 'node:path';
import Parser from 'web-tree-sitter';

export interface AstImportSpec {
  spec: string;
  importedNames: string[];
  isDynamic?: boolean;
}

export interface AstFunctionCalls {
  name: string;
  calls: string[];
}

export interface ParsedAstFileInfo {
  normPath: string;
  content: string;
  language: string;
  loc: number;
  complexity: number;
  exports: string[];
  imports: AstImportSpec[];
  functions: AstFunctionCalls[];
  declaredPackage?: string;
}

export type TreeSitterLangId =
  | 'python'
  | 'c'
  | 'cpp'
  | 'java'
  | 'rust'
  | 'go'
  | 'c_sharp'
  | 'php'
  | 'ruby'
  | 'kotlin'
  | 'swift'
  | 'scala'
  | 'lua'
  | 'bash'
  | 'zig'
  | 'elixir'
  | 'solidity'
  | 'objc'
  | 'ocaml'
  | 'rescript'
  | 'elisp'
  | 'vue';

interface LanguageSpec {
  langId: TreeSitterLangId;
  wasmName: string;
  displayLanguage: string;
}

const EXT_TO_LANG: Record<string, LanguageSpec> = {
  '.py': { langId: 'python', wasmName: 'tree-sitter-python.wasm', displayLanguage: 'python' },
  '.pyw': { langId: 'python', wasmName: 'tree-sitter-python.wasm', displayLanguage: 'python' },
  '.pyi': { langId: 'python', wasmName: 'tree-sitter-python.wasm', displayLanguage: 'python' },
  '.c': { langId: 'c', wasmName: 'tree-sitter-c.wasm', displayLanguage: 'c' },
  '.cpp': { langId: 'cpp', wasmName: 'tree-sitter-cpp.wasm', displayLanguage: 'cpp' },
  '.cc': { langId: 'cpp', wasmName: 'tree-sitter-cpp.wasm', displayLanguage: 'cpp' },
  '.cxx': { langId: 'cpp', wasmName: 'tree-sitter-cpp.wasm', displayLanguage: 'cpp' },
  '.c++': { langId: 'cpp', wasmName: 'tree-sitter-cpp.wasm', displayLanguage: 'cpp' },
  '.h': { langId: 'cpp', wasmName: 'tree-sitter-cpp.wasm', displayLanguage: 'cpp' },
  '.hh': { langId: 'cpp', wasmName: 'tree-sitter-cpp.wasm', displayLanguage: 'cpp' },
  '.hpp': { langId: 'cpp', wasmName: 'tree-sitter-cpp.wasm', displayLanguage: 'cpp' },
  '.hxx': { langId: 'cpp', wasmName: 'tree-sitter-cpp.wasm', displayLanguage: 'cpp' },
  '.java': { langId: 'java', wasmName: 'tree-sitter-java.wasm', displayLanguage: 'java' },
  '.rs': { langId: 'rust', wasmName: 'tree-sitter-rust.wasm', displayLanguage: 'rust' },
  '.go': { langId: 'go', wasmName: 'tree-sitter-go.wasm', displayLanguage: 'go' },
  '.cs': { langId: 'c_sharp', wasmName: 'tree-sitter-c_sharp.wasm', displayLanguage: 'csharp' },
  '.php': { langId: 'php', wasmName: 'tree-sitter-php.wasm', displayLanguage: 'php' },
  '.phtml': { langId: 'php', wasmName: 'tree-sitter-php.wasm', displayLanguage: 'php' },
  '.rb': { langId: 'ruby', wasmName: 'tree-sitter-ruby.wasm', displayLanguage: 'ruby' },
  '.rake': { langId: 'ruby', wasmName: 'tree-sitter-ruby.wasm', displayLanguage: 'ruby' },
  '.kt': { langId: 'kotlin', wasmName: 'tree-sitter-kotlin.wasm', displayLanguage: 'kotlin' },
  '.kts': { langId: 'kotlin', wasmName: 'tree-sitter-kotlin.wasm', displayLanguage: 'kotlin' },
  '.swift': { langId: 'swift', wasmName: 'tree-sitter-swift.wasm', displayLanguage: 'swift' },
  '.scala': { langId: 'scala', wasmName: 'tree-sitter-scala.wasm', displayLanguage: 'scala' },
  '.sc': { langId: 'scala', wasmName: 'tree-sitter-scala.wasm', displayLanguage: 'scala' },
  '.lua': { langId: 'lua', wasmName: 'tree-sitter-lua.wasm', displayLanguage: 'lua' },
  '.sh': { langId: 'bash', wasmName: 'tree-sitter-bash.wasm', displayLanguage: 'bash' },
  '.bash': { langId: 'bash', wasmName: 'tree-sitter-bash.wasm', displayLanguage: 'bash' },
  '.zsh': { langId: 'bash', wasmName: 'tree-sitter-bash.wasm', displayLanguage: 'bash' },
  '.zig': { langId: 'zig', wasmName: 'tree-sitter-zig.wasm', displayLanguage: 'zig' },
  '.ex': { langId: 'elixir', wasmName: 'tree-sitter-elixir.wasm', displayLanguage: 'elixir' },
  '.exs': { langId: 'elixir', wasmName: 'tree-sitter-elixir.wasm', displayLanguage: 'elixir' },
  '.sol': { langId: 'solidity', wasmName: 'tree-sitter-solidity.wasm', displayLanguage: 'solidity' },
  '.m': { langId: 'objc', wasmName: 'tree-sitter-objc.wasm', displayLanguage: 'objc' },
  '.mm': { langId: 'objc', wasmName: 'tree-sitter-objc.wasm', displayLanguage: 'objc' },
  '.ml': { langId: 'ocaml', wasmName: 'tree-sitter-ocaml.wasm', displayLanguage: 'ocaml' },
  '.mli': { langId: 'ocaml', wasmName: 'tree-sitter-ocaml.wasm', displayLanguage: 'ocaml' },
  '.res': { langId: 'rescript', wasmName: 'tree-sitter-rescript.wasm', displayLanguage: 'rescript' },
  '.resi': { langId: 'rescript', wasmName: 'tree-sitter-rescript.wasm', displayLanguage: 'rescript' },
  '.el': { langId: 'elisp', wasmName: 'tree-sitter-elisp.wasm', displayLanguage: 'elisp' },
  '.vue': { langId: 'vue', wasmName: 'tree-sitter-vue.wasm', displayLanguage: 'vue' },
};

export const BABEL_SOURCE_EXT = /\.(tsx?|jsx?|mjs|cjs|mts|cts)$/i;

export const SUPPORTED_SOURCE_EXT = new RegExp(
  `(${BABEL_SOURCE_EXT.source.slice(0, -1)}|\\.(?:${Object.keys(EXT_TO_LANG)
    .map((e) => e.slice(1).replace(/\+/g, '\\+'))
    .join('|')})$)`,
  'i'
);

const require = createRequire(import.meta.url);
const WASM_OUT_DIR = path.join(
  path.dirname(require.resolve('tree-sitter-wasms/package.json')),
  'out'
);

let initPromise: Promise<void> | null = null;
const languageCache = new Map<TreeSitterLangId, Promise<Parser.Language>>();

async function ensureTreeSitterInit(): Promise<void> {
  if (!initPromise) {
    initPromise = Parser.init();
  }
  await initPromise;
}

async function getTreeSitterLanguage(spec: LanguageSpec): Promise<Parser.Language> {
  let cached = languageCache.get(spec.langId);
  if (!cached) {
    cached = ensureTreeSitterInit().then(() =>
      Parser.Language.load(path.join(WASM_OUT_DIR, spec.wasmName))
    );
    languageCache.set(spec.langId, cached);
  }
  return cached;
}

export function getTreeSitterSpecForPath(filePath: string): LanguageSpec | null {
  const lower = filePath.toLowerCase();
  const dotIdx = lower.lastIndexOf('.');
  if (dotIdx < 0) return null;
  const ext = lower.slice(dotIdx);
  return EXT_TO_LANG[ext] ?? null;
}

function stripQuotes(raw: string): string {
  const t = raw.trim();
  if (t.length >= 2) {
    if (
      (t.startsWith('"') && t.endsWith('"')) ||
      (t.startsWith("'") && t.endsWith("'")) ||
      (t.startsWith('`') && t.endsWith('`')) ||
      (t.startsWith('<') && t.endsWith('>'))
    ) {
      return t.slice(1, -1);
    }
  }
  return t;
}

function findFirstIdentifierText(node: Parser.SyntaxNode | null): string | null {
  if (!node) return null;
  const DIRECT_TYPES = new Set([
    'identifier',
    'simple_identifier',
    'type_identifier',
    'field_identifier',
    'namespace_identifier',
    'package_identifier',
    'value_name',
    'value_identifier',
    'module_name',
    'module_identifier',
    'constant',
    'word',
    'name',
    'symbol',
    'builtin_identifier',
    'alias',
  ]);
  if (DIRECT_TYPES.has(node.type)) {
    return node.text.trim() || null;
  }
  for (let i = 0; i < node.namedChildCount; i++) {
    const found = findFirstIdentifierText(node.namedChild(i));
    if (found) return found;
  }
  return null;
}

function findLastIdentifierText(node: Parser.SyntaxNode | null): string | null {
  if (!node) return null;
  const DIRECT_TYPES = new Set([
    'identifier',
    'simple_identifier',
    'type_identifier',
    'field_identifier',
    'value_name',
    'value_identifier',
    'module_name',
    'module_identifier',
    'constant',
    'word',
    'name',
    'alias',
  ]);
  if (DIRECT_TYPES.has(node.type)) {
    return node.text.trim() || null;
  }
  for (let i = node.namedChildCount - 1; i >= 0; i--) {
    const found = findLastIdentifierText(node.namedChild(i));
    if (found) return found;
  }
  return null;
}

function findStringLiteralInSubtree(node: Parser.SyntaxNode | null): string | null {
  if (!node) return null;
  if (
    node.type === 'string_content' ||
    node.type === 'string_fragment' ||
    node.type === 'system_lib_string'
  ) {
    const txt = stripQuotes(node.text);
    return txt || null;
  }
  if (
    node.type === 'string' ||
    node.type === 'string_literal' ||
    node.type === 'interpreted_string_literal' ||
    node.type === 'raw_string_literal' ||
    node.type === 'encapsed_string'
  ) {
    // Check for string_content child first (handles PHP / C / Python / Ruby / Zig)
    for (let i = 0; i < node.namedChildCount; i++) {
      const ch = node.namedChild(i);
      if (ch && (ch.type === 'string_content' || ch.type === 'string_fragment')) {
        return ch.text;
      }
    }
    const stripped = stripQuotes(node.text);
    return stripped || null;
  }
  for (let i = 0; i < node.namedChildCount; i++) {
    const found = findStringLiteralInSubtree(node.namedChild(i));
    if (found) return found;
  }
  return null;
}

const CALL_KEYWORDS = new Set([
  'if',
  'elif',
  'else',
  'for',
  'while',
  'switch',
  'match',
  'case',
  'catch',
  'except',
  'return',
  'print',
  'println',
  'printf',
  'len',
  'str',
  'int',
  'float',
  'bool',
  'list',
  'dict',
  'set',
  'tuple',
  'super',
  'self',
  'this',
  'new',
  'sizeof',
  'typeof',
  'require',
  'require_relative',
  'include',
  'include_once',
  'require_once',
  'import',
  'def',
  'defp',
  'defmodule',
  'alias',
  'use',
  'echo',
]);

const COMPLEXITY_BRANCH_TYPES = new Set([
  'if_statement',
  'if_expression',
  'if_modifier',
  'elif_clause',
  'else_if_clause',
  'elsif',
  'unless',
  'for_statement',
  'for_in_statement',
  'enhanced_for_statement',
  'for_expression',
  'for_range_statement',
  'while_statement',
  'while_expression',
  'do_statement',
  'repeat_statement',
  'loop_expression',
  'switch_statement',
  'switch_expression',
  'match_expression',
  'match_arm',
  'case_clause',
  'case_statement',
  'when_clause',
  'switch_entry',
  'catch_clause',
  'except_clause',
  'rescue',
  'conditional_expression',
  'ternary_expression',
]);

function extractCppFunctionName(fnNode: Parser.SyntaxNode): string | null {
  const declarator = fnNode.childForFieldName('declarator') ?? fnNode.namedChildren.find((c) =>
    c.type.includes('declarator')
  ) ?? null;
  if (!declarator) return null;

  const findFnDecl = (n: Parser.SyntaxNode): Parser.SyntaxNode | null => {
    if (n.type === 'function_declarator') return n;
    for (let i = 0; i < n.namedChildCount; i++) {
      const ch = n.namedChild(i);
      if (ch) {
        const hit = findFnDecl(ch);
        if (hit) return hit;
      }
    }
    return null;
  };

  const fnDecl = findFnDecl(declarator) ?? declarator;
  const inner = fnDecl.childForFieldName('declarator') ?? fnDecl.firstNamedChild;
  return findLastIdentifierText(inner);
}

/**
 * Extracts Vue SFC `<script>` / `<script setup>` blocks via `tree-sitter-vue.wasm`
 * so `@babel/parser` can parse the embedded TypeScript/JavaScript AST.
 */
export async function extractVueScriptContent(
  content: string
): Promise<{ scriptContent: string; isTs: boolean } | null> {
  const spec = EXT_TO_LANG['.vue'];
  const lang = await getTreeSitterLanguage(spec);
  const parser = new Parser();
  parser.setLanguage(lang);
  const tree = parser.parse(content);
  try {
    const scripts: string[] = [];
    let isTs = false;
    const visit = (node: Parser.SyntaxNode) => {
      if (node.type === 'script_element') {
        const startTag = node.namedChildren.find((c) => c.type === 'start_tag');
        if (startTag && /\blang\s*=\s*["']tsx?["']/i.test(startTag.text)) {
          isTs = true;
        }
        const rawText = node.namedChildren.find((c) => c.type === 'raw_text');
        if (rawText) scripts.push(rawText.text);
        return;
      }
      for (let i = 0; i < node.namedChildCount; i++) {
        const ch = node.namedChild(i);
        if (ch) visit(ch);
      }
    };
    visit(tree.rootNode);
    if (scripts.length === 0) return null;
    return { scriptContent: scripts.join('\n'), isTs };
  } finally {
    tree.delete();
    parser.delete();
  }
}

/**
 * Parses any non-JS/TS source file using its real Tree-sitter WebAssembly grammar.
 * Extracts imports/includes/use declarations, exports/top-level declarations,
 * function/method scopes, AST call sites, and cyclomatic complexity.
 */
export async function parseWithTreeSitterAst(
  normPath: string,
  content: string
): Promise<ParsedAstFileInfo | null> {
  const spec = getTreeSitterSpecForPath(normPath);
  if (!spec || spec.langId === 'vue') return null;

  let language: Parser.Language;
  try {
    language = await getTreeSitterLanguage(spec);
  } catch {
    return null;
  }

  const parser = new Parser();
  parser.setLanguage(language);
  const tree = parser.parse(content);

  try {
    const langId = spec.langId;
    const exportsSet = new Set<string>();
    const imports: AstImportSpec[] = [];
    const fnCallsMap = new Map<string, Set<string>>();
    let complexity = 1;
    let declaredPackage: string | undefined;

    const ensureFnScope = (name: string): Set<string> => {
      let set = fnCallsMap.get(name);
      if (!set) {
        set = new Set<string>();
        fnCallsMap.set(name, set);
      }
      return set;
    };

    const scopeStack: string[] = ['<module>'];
    const classStack: string[] = [];

    const recordCall = (rawName: string | null) => {
      if (!rawName) return;
      const name = rawName.trim();
      if (!name || CALL_KEYWORDS.has(name)) return;
      const currentScope = scopeStack[scopeStack.length - 1] ?? '<module>';
      ensureFnScope(currentScope).add(name);
      if (classStack.length > 0) {
        ensureFnScope(classStack[classStack.length - 1]).add(name);
      }
    };

    const addRustUseTree = (node: Parser.SyntaxNode, prefixParts: string[]) => {
      const t = node.type;
      if (t === 'identifier' || t === 'crate' || t === 'super' || t === 'self') {
        const seg = node.text.trim();
        const full = [...prefixParts, seg].filter((s) => s !== 'crate' && s !== 'self');
        if (prefixParts[0] === 'super') {
          imports.push({
            spec: `../${full.slice(1).join('/')}`,
            importedNames: seg !== 'super' ? [seg] : [],
          });
        } else if (full.length > 0) {
          imports.push({
            spec: full.join('/'),
            importedNames: [seg],
          });
        }
        return;
      }
      if (t === 'scoped_identifier') {
        const pathNode = node.childForFieldName('path');
        const nameNode = node.childForFieldName('name');
        const rawPath = pathNode ? pathNode.text.split('::').map((s) => s.trim()).filter(Boolean) : [];
        const seg = nameNode ? nameNode.text.trim() : '';
        const combined = [...prefixParts, ...rawPath, ...(seg ? [seg] : [])];
        const isSuper = combined[0] === 'super';
        const clean = combined.filter((s) => s !== 'crate' && s !== 'self' && s !== 'super');
        if (clean.length > 0) {
          imports.push({
            spec: isSuper ? `../${clean.join('/')}` : clean.join('/'),
            importedNames: seg ? [seg] : [],
          });
          if (clean.length > 1 && seg) {
            const parentMod = clean.slice(0, -1).join('/');
            imports.push({
              spec: isSuper ? `../${parentMod}` : parentMod,
              importedNames: [seg],
            });
          }
        }
        return;
      }
      if (t === 'scoped_use_list') {
        const pathNode = node.childForFieldName('path');
        const listNode = node.childForFieldName('list');
        const baseParts = pathNode
          ? pathNode.text.split('::').map((s) => s.trim()).filter(Boolean)
          : [];
        const nextPrefix = [...prefixParts, ...baseParts];
        if (listNode) {
          const leafNames: string[] = [];
          for (let i = 0; i < listNode.namedChildCount; i++) {
            const ch = listNode.namedChild(i);
            if (!ch) continue;
            if (ch.type === 'identifier') leafNames.push(ch.text.trim());
            addRustUseTree(ch, nextPrefix);
          }
          const cleanBase = nextPrefix.filter((s) => s !== 'crate' && s !== 'self' && s !== 'super');
          if (cleanBase.length > 0 && leafNames.length > 0) {
            imports.push({
              spec: nextPrefix[0] === 'super' ? `../${cleanBase.join('/')}` : cleanBase.join('/'),
              importedNames: leafNames,
            });
          }
        }
        return;
      }
      if (t === 'use_as_clause') {
        const pathNode = node.childForFieldName('path');
        if (pathNode) addRustUseTree(pathNode, prefixParts);
        return;
      }
      if (t === 'use_wildcard') {
        const cleanBase = prefixParts.filter((s) => s !== 'crate' && s !== 'self' && s !== 'super');
        if (cleanBase.length > 0) {
          imports.push({ spec: cleanBase.join('/'), importedNames: ['*'] });
        }
        return;
      }
      for (let i = 0; i < node.namedChildCount; i++) {
        const ch = node.namedChild(i);
        if (ch) addRustUseTree(ch, prefixParts);
      }
    };

    const visit = (node: Parser.SyntaxNode): void => {
      const t = node.type;

      // 1. AST Cyclomatic Complexity
      if (COMPLEXITY_BRANCH_TYPES.has(t)) {
        complexity++;
      } else if (
        (t === 'binary_expression' || t === 'boolean_operator' || t === 'logical_expression') &&
        /\s(&&|\|\||and|or)\s/.test(` ${node.text} `)
      ) {
        const opChild = node.children.find(
          (c) => !c.isNamed && (c.text === '&&' || c.text === '||' || c.text === 'and' || c.text === 'or')
        );
        if (opChild) complexity++;
      }

      // 2. Package / Namespace Metadata
      if (
        !declaredPackage &&
        (t === 'package_declaration' ||
          t === 'package_header' ||
          t === 'package_clause' ||
          t === 'namespace_definition' ||
          t === 'namespace_declaration' ||
          t === 'file_scoped_namespace_declaration')
      ) {
        const nameNode =
          node.childForFieldName('name') ??
          node.namedChildren.find((c) =>
            ['scoped_identifier', 'qualified_name', 'identifier', 'package_identifier', 'namespace_name'].includes(c.type)
          ) ??
          null;
        if (nameNode) {
          declaredPackage = nameNode.text.replace(/\\/g, '.').trim();
        }
      }

      // 3. Language-Specific Import / Include / Use Extraction
      if (langId === 'python') {
        if (t === 'import_statement') {
          for (let i = 0; i < node.namedChildCount; i++) {
            const ch = node.namedChild(i);
            if (!ch) continue;
            const modNode = ch.type === 'aliased_import' ? ch.childForFieldName('name') : ch;
            if (modNode && modNode.type === 'dotted_name') {
              const dotted = modNode.text.trim();
              const parts = dotted.split('.');
              imports.push({ spec: parts.join('/'), importedNames: [parts[parts.length - 1]] });
            }
          }
          return;
        }
        if (t === 'import_from_statement') {
          const modNode = node.childForFieldName('module_name');
          const importedNames: string[] = [];
          for (let i = 0; i < node.namedChildCount; i++) {
            const ch = node.namedChild(i);
            if (!ch || ch === modNode) continue;
            if (ch.type === 'dotted_name') {
              importedNames.push(ch.text.trim().split('.').pop()!);
            } else if (ch.type === 'aliased_import') {
              const orig = ch.childForFieldName('name');
              if (orig) importedNames.push(orig.text.trim().split('.').pop()!);
            } else if (ch.type === 'wildcard_import') {
              importedNames.push('*');
            }
          }
          if (modNode) {
            let specStr = modNode.text.trim();
            if (specStr.startsWith('..')) {
              specStr = '../' + specStr.slice(2).replace(/\./g, '/');
            } else if (specStr.startsWith('.')) {
              specStr = './' + specStr.slice(1).replace(/\./g, '/');
            } else {
              specStr = specStr.replace(/\./g, '/');
            }
            imports.push({ spec: specStr, importedNames });
          }
          return;
        }
      } else if (langId === 'c' || langId === 'cpp' || langId === 'objc') {
        if (t === 'preproc_include') {
          const pathNode = node.childForFieldName('path') ?? node.firstNamedChild;
          if (pathNode) {
            const clean = stripQuotes(pathNode.text);
            if (clean) imports.push({ spec: clean, importedNames: [] });
          }
          return;
        }
      } else if (langId === 'java' || langId === 'kotlin') {
        if (t === 'import_declaration' || t === 'import_header') {
          const idNode = node.namedChildren.find(
            (c) => c.type === 'scoped_identifier' || c.type === 'identifier'
          );
          if (idNode) {
            const full = idNode.text.trim();
            const parts = full.split('.');
            const last = parts[parts.length - 1];
            imports.push({
              spec: parts.join('/'),
              importedNames: last && last !== '*' ? [last] : ['*'],
            });
            if (parts.length > 1) {
              imports.push({
                spec: parts.slice(0, -1).join('/'),
                importedNames: last && last !== '*' ? [last] : ['*'],
              });
            }
          }
          return;
        }
      } else if (langId === 'scala') {
        if (t === 'import_declaration') {
          const selectors = node.descendantsOfType('identifier').map((n) => n.text.trim());
          const clean = node.text
            .replace(/^import\s+/, '')
            .replace(/\{[^}]*\}/g, '')
            .replace(/\.+$/, '')
            .trim();
          const basePath = clean.split('.').filter(Boolean).join('/');
          if (basePath) {
            imports.push({ spec: basePath, importedNames: selectors });
          }
          const selNode = node.namedChildren.find((c) => c.type === 'import_selectors');
          if (selNode && basePath) {
            for (const s of selNode.namedChildren) {
              const name = findFirstIdentifierText(s);
              if (name) imports.push({ spec: `${basePath}/${name}`, importedNames: [name] });
            }
          }
          return;
        }
      } else if (langId === 'rust') {
        if (t === 'mod_item') {
          const hasBody = node.namedChildren.some((c) => c.type === 'declaration_list');
          const modName = findFirstIdentifierText(node.childForFieldName('name') ?? node);
          if (!hasBody && modName) {
            imports.push({ spec: `./${modName}`, importedNames: [] });
          }
        } else if (t === 'use_declaration') {
          const arg = node.childForFieldName('argument') ?? node.firstNamedChild;
          if (arg) addRustUseTree(arg, []);
          return;
        }
      } else if (langId === 'go') {
        if (t === 'import_spec') {
          const pathNode = node.childForFieldName('path') ?? node.namedChildren.find((c) => c.type.includes('string'));
          const aliasNode = node.childForFieldName('name');
          if (pathNode) {
            const specPath = stripQuotes(pathNode.text);
            const lastSeg = specPath.split('/').pop() || specPath;
            const alias = aliasNode ? aliasNode.text.trim() : lastSeg;
            imports.push({ spec: specPath, importedNames: [alias, lastSeg] });
          }
          return;
        }
      } else if (langId === 'c_sharp') {
        if (t === 'using_directive') {
          const qn = node.namedChildren.find(
            (c) => c.type === 'qualified_name' || c.type === 'identifier'
          );
          if (qn) {
            const ns = qn.text.trim();
            imports.push({
              spec: ns.replace(/\./g, '/'),
              importedNames: [ns.split('.').pop() || ns],
            });
          }
          return;
        }
      } else if (langId === 'php') {
        if (t === 'namespace_use_declaration') {
          for (const clause of node.descendantsOfType('namespace_use_clause')) {
            const qName = clause.text.trim().split(/\s+as\s+/i)[0].trim().replace(/^\\+/, '');
            if (qName) {
              const parts = qName.split('\\').filter(Boolean);
              imports.push({
                spec: parts.join('/'),
                importedNames: [parts[parts.length - 1]],
              });
            }
          }
          return;
        }
        if (
          t === 'require_expression' ||
          t === 'require_once_expression' ||
          t === 'include_expression' ||
          t === 'include_once_expression'
        ) {
          const strVal = findStringLiteralInSubtree(node);
          if (strVal) {
            const normalized = strVal.replace(/^\/+/, './');
            imports.push({ spec: normalized, importedNames: [] });
          }
        }
      } else if (langId === 'ruby') {
        if (t === 'call') {
          const methodNode = node.childForFieldName('method') ?? node.firstNamedChild;
          const mName = methodNode?.text.trim();
          if (mName === 'require' || mName === 'require_relative') {
            const argStr = findStringLiteralInSubtree(node.childForFieldName('arguments') ?? node);
            if (argStr) {
              imports.push({
                spec: mName === 'require_relative' && !argStr.startsWith('.') ? `./${argStr}` : argStr,
                importedNames: [],
              });
            }
            return;
          }
        }
      } else if (langId === 'swift') {
        if (t === 'import_declaration') {
          const id = findFirstIdentifierText(node);
          if (id) imports.push({ spec: id, importedNames: [id] });
          return;
        }
      } else if (langId === 'lua') {
        if (t === 'call' || t === 'function_call') {
          const calleeName = findFirstIdentifierText(node.firstNamedChild);
          if (calleeName === 'require') {
            const modStr = findStringLiteralInSubtree(node);
            if (modStr) {
              imports.push({ spec: modStr.replace(/\./g, '/'), importedNames: [] });
            }
          }
        }
      } else if (langId === 'bash') {
        if (t === 'command') {
          const cmdName = node.childForFieldName('name')?.text.trim() ?? node.firstNamedChild?.text.trim();
          if (cmdName === 'source' || cmdName === '.') {
            const argNode = node.namedChild(1);
            if (argNode) {
              const target = stripQuotes(argNode.text);
              if (target) imports.push({ spec: target, importedNames: [] });
            }
            return;
          }
        }
      } else if (langId === 'zig') {
        if (t === 'builtin_function') {
          const bId = node.firstNamedChild?.text.trim();
          if (bId === '@import') {
            const target = findStringLiteralInSubtree(node);
            if (target && target !== 'std' && target !== 'builtin') {
              imports.push({ spec: target, importedNames: [] });
            }
          }
        }
      } else if (langId === 'elixir') {
        if (t === 'call') {
          const fnId = node.firstNamedChild?.text.trim();
          if (fnId === 'alias' || fnId === 'import' || fnId === 'use' || fnId === 'require') {
            const aliasNode = node.descendantsOfType('alias')[0];
            if (aliasNode) {
              const modName = aliasNode.text.trim();
              imports.push({
                spec: modName.replace(/\./g, '/'),
                importedNames: [modName.split('.').pop() || modName],
              });
            }
            return;
          }
          if (fnId === 'defmodule') {
            const aliasNode = node.descendantsOfType('alias')[0];
            if (aliasNode && !declaredPackage) {
              declaredPackage = aliasNode.text.trim();
              exportsSet.add(aliasNode.text.trim().split('.').pop() || aliasNode.text.trim());
            }
          }
        }
      } else if (langId === 'solidity') {
        if (t === 'import_directive') {
          const target = findStringLiteralInSubtree(node);
          if (target) imports.push({ spec: target, importedNames: [] });
          return;
        }
      } else if (langId === 'ocaml' || langId === 'rescript') {
        if (t === 'open_module' || t === 'open_statement') {
          const modName = findFirstIdentifierText(node);
          if (modName) {
            imports.push({ spec: modName, importedNames: [modName] });
          }
          return;
        }
      }

      // 4. Call Expression Detection across Languages
      if (
        t === 'call' ||
        t === 'call_expression' ||
        t === 'method_invocation' ||
        t === 'invocation_expression' ||
        t === 'function_call_expression' ||
        t === 'scoped_call_expression' ||
        t === 'member_call_expression' ||
        t === 'object_creation_expression' ||
        t === 'new_expression' ||
        t === 'application_expression'
      ) {
        if (langId === 'elixir' && t === 'call') {
          const headId = node.firstNamedChild?.text.trim();
          if (headId && headId !== 'def' && headId !== 'defp' && headId !== 'defmodule' && headId !== 'if' && headId !== 'case' && headId !== 'cond') {
            recordCall(headId);
          }
        } else {
          const calleeNode =
            node.childForFieldName('function') ??
            node.childForFieldName('name') ??
            node.childForFieldName('method') ??
            node.childForFieldName('type') ??
            node.firstNamedChild;
          recordCall(findLastIdentifierText(calleeNode));
        }
      } else if (t === 'command' && langId === 'bash') {
        const cmdName = node.childForFieldName('name')?.text.trim() ?? node.firstNamedChild?.text.trim() ?? null;
        if (cmdName && !cmdName.includes(' ')) recordCall(cmdName);
      } else if (t === 'message_expression' && langId === 'objc') {
        const sel = node.childForFieldName('selector') ?? node.namedChild(1);
        recordCall(findFirstIdentifierText(sel));
      }

      // 5. Scope & Export Management (Classes, Structs, Modules, Functions, Methods)
      let pushedScope = false;
      let pushedClass = false;

      if (
        t === 'class_definition' ||
        t === 'class_declaration' ||
        t === 'class_specifier' ||
        t === 'class' ||
        t === 'struct_declaration' ||
        t === 'struct_item' ||
        t === 'interface_declaration' ||
        t === 'trait_item' ||
        t === 'trait_definition' ||
        t === 'object_definition' ||
        t === 'object_declaration' ||
        t === 'contract_declaration' ||
        t === 'library_declaration' ||
        t === 'class_implementation' ||
        (t === 'module' && langId === 'ruby')
      ) {
        const clsName = findFirstIdentifierText(node.childForFieldName('name') ?? node);
        if (clsName) {
          exportsSet.add(clsName);
          ensureFnScope(clsName);
          classStack.push(clsName);
          pushedClass = true;
        }
      } else if (t === 'impl_item') {
        const typeNode = node.childForFieldName('type') ?? node.namedChildren.find((c) => c.type === 'type_identifier');
        const implName = findFirstIdentifierText(typeNode ?? null);
        if (implName) {
          ensureFnScope(implName);
          classStack.push(implName);
          pushedClass = true;
        }
      } else if (
        t === 'function_definition' ||
        t === 'function_declaration' ||
        t === 'function_item' ||
        t === 'method_declaration' ||
        t === 'method_definition' ||
        t === 'constructor_declaration' ||
        t === 'method' ||
        t === 'singleton_method' ||
        t === 'function_definition_statement'
      ) {
        let fnName: string | null = null;
        if ((langId === 'c' || langId === 'cpp') && t === 'function_definition') {
          fnName = extractCppFunctionName(node);
        } else if (langId === 'go' && t === 'method_declaration') {
          const recv = node.childForFieldName('receiver');
          const recvType = findLastIdentifierText(recv);
          const mName = findFirstIdentifierText(node.childForFieldName('name'));
          fnName = recvType && mName ? `${recvType}.${mName}` : mName;
        } else {
          const nameNode = node.childForFieldName('name') ?? node.namedChildren.find((c) => c.type === 'identifier' || c.type === 'simple_identifier' || c.type === 'word');
          fnName = findLastIdentifierText(nameNode ?? null);
        }
        if (fnName) {
          const prefix = classStack[classStack.length - 1];
          const scopedName = prefix && !fnName.includes('.') ? `${prefix}.${fnName}` : fnName;
          if (!fnName.startsWith('_') || langId !== 'python') {
            exportsSet.add(scopedName);
          } else {
            exportsSet.add(scopedName);
          }
          ensureFnScope(scopedName);
          scopeStack.push(scopedName);
          pushedScope = true;
        }
      } else if (langId === 'elixir' && t === 'call') {
        const fnId = node.firstNamedChild?.text.trim();
        if (fnId === 'def' || fnId === 'defp') {
          const args = node.childForFieldName('arguments') ?? node.namedChild(1);
          const targetName = findFirstIdentifierText(args ?? null);
          if (targetName) {
            const prefix = classStack[classStack.length - 1];
            const scopedName = prefix ? `${prefix}.${targetName}` : targetName;
            if (fnId === 'def') exportsSet.add(scopedName);
            ensureFnScope(scopedName);
            scopeStack.push(scopedName);
            pushedScope = true;
          }
        }
      } else if ((langId === 'ocaml' || langId === 'rescript') && (t === 'let_binding' || t === 'value_definition')) {
        const bindName = findFirstIdentifierText(node.childForFieldName('pattern') ?? node);
        if (bindName) {
          exportsSet.add(bindName);
          ensureFnScope(bindName);
          scopeStack.push(bindName);
          pushedScope = true;
        }
      } else if (langId === 'go' && t === 'type_spec') {
        const typeName = findFirstIdentifierText(node.childForFieldName('name'));
        if (typeName) exportsSet.add(typeName);
      }

      for (let i = 0; i < node.namedChildCount; i++) {
        const ch = node.namedChild(i);
        if (ch) visit(ch);
      }

      if (pushedScope) scopeStack.pop();
      if (pushedClass) classStack.pop();
    };

    visit(tree.rootNode);

    return {
      normPath,
      content,
      language: spec.displayLanguage,
      loc: content.split(/\r?\n/).length,
      complexity,
      exports: Array.from(exportsSet),
      imports,
      functions: Array.from(fnCallsMap.entries()).map(([name, calls]) => ({
        name,
        calls: Array.from(calls),
      })),
      declaredPackage,
    };
  } finally {
    tree.delete();
    parser.delete();
  }
}
