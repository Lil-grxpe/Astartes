import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { parse as babelParse } from '@babel/parser';
import * as esbuild from 'esbuild';
import type { AstBranchPredicate, AstSliceResult, SupportedLanguage } from '../src/types/audit.ts';
import { isCppSourceCode } from '../src/utils/auditLogic.ts';

const execFileAsync = promisify(execFile);

interface BabelNode {
  type: string;
  start?: number | null;
  end?: number | null;
  loc?: { start: { line: number; column: number }; end: { line: number; column: number } } | null;
  [key: string]: unknown;
}

function walkBabel(node: unknown, visitor: (n: BabelNode) => void): void {
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node)) {
    for (const item of node) walkBabel(item, visitor);
    return;
  }
  const bn = node as BabelNode;
  if (typeof bn.type === 'string') {
    visitor(bn);
  }
  for (const key of Object.keys(bn)) {
    if (key === 'loc' || key === 'start' || key === 'end' || key === 'extra' || key === 'leadingComments' || key === 'trailingComments') {
      continue;
    }
    const val = bn[key];
    if (val && typeof val === 'object') {
      walkBabel(val, visitor);
    }
  }
}

function sliceText(source: string, node: BabelNode | null | undefined): string {
  if (!node || typeof node.start !== 'number' || typeof node.end !== 'number') return '';
  return source.slice(node.start, node.end);
}

function extractLiteralsFromBabelNode(node: BabelNode): Array<string | number | boolean> {
  const literals: Array<string | number | boolean> = [];
  walkBabel(node, (n) => {
    if (n.type === 'NumericLiteral' && typeof n.value === 'number' && Number.isFinite(n.value)) {
      literals.push(n.value);
    } else if (
      n.type === 'UnaryExpression' &&
      n.operator === '-' &&
      (n.argument as BabelNode | undefined)?.type === 'NumericLiteral'
    ) {
      const v = -Number((n.argument as BabelNode).value);
      if (Number.isFinite(v)) literals.push(v);
    } else if (n.type === 'StringLiteral' && typeof n.value === 'string' && n.value.length <= 64) {
      literals.push(n.value);
    } else if (n.type === 'BooleanLiteral' && typeof n.value === 'boolean') {
      literals.push(n.value);
    }
  });
  return Array.from(new Set(literals));
}

function collectBabelIdentifiers(node: BabelNode): Set<string> {
  const ids = new Set<string>();
  walkBabel(node, (n) => {
    if ((n.type === 'Identifier' || n.type === 'TSTypeReference') && typeof n.name === 'string') {
      ids.add(n.name);
    }
    if (n.type === 'TSTypeReference') {
      const tn = n.typeName as BabelNode | undefined;
      if (tn?.type === 'Identifier' && typeof tn.name === 'string') {
        ids.add(tn.name);
      }
    }
  });
  return ids;
}

function unwrapExport(stmt: BabelNode): BabelNode {
  if (
    (stmt.type === 'ExportNamedDeclaration' || stmt.type === 'ExportDefaultDeclaration') &&
    stmt.declaration &&
    typeof stmt.declaration === 'object'
  ) {
    return stmt.declaration as BabelNode;
  }
  return stmt;
}

function getBabelStatementDeclaredNames(stmt: BabelNode): string[] {
  const inner = unwrapExport(stmt);
  if (
    (inner.type === 'FunctionDeclaration' ||
      inner.type === 'ClassDeclaration' ||
      inner.type === 'TSInterfaceDeclaration' ||
      inner.type === 'TSTypeAliasDeclaration' ||
      inner.type === 'TSEnumDeclaration') &&
    (inner.id as BabelNode | undefined)?.name
  ) {
    return [String((inner.id as BabelNode).name)];
  }
  if (inner.type === 'VariableDeclaration' && Array.isArray(inner.declarations)) {
    const names: string[] = [];
    for (const d of inner.declarations as BabelNode[]) {
      const id = d.id as BabelNode | undefined;
      if (id?.type === 'Identifier' && typeof id.name === 'string') {
        names.push(id.name);
      }
    }
    return names;
  }
  if (inner.type === 'ImportDeclaration' && Array.isArray(inner.specifiers)) {
    const names: string[] = [];
    for (const sp of inner.specifiers as BabelNode[]) {
      const local = sp.local as BabelNode | undefined;
      if (local?.type === 'Identifier' && typeof local.name === 'string') {
        names.push(local.name);
      }
    }
    return names;
  }
  return [];
}

function sliceTypeScriptOrJs(
  sourceCode: string,
  targetFunction: string,
  language: 'typescript' | 'javascript',
): AstSliceResult {
  const syntaxErrors: string[] = [];
  try {
    esbuild.transformSync(sourceCode, {
      loader: language === 'typescript' ? 'ts' : 'js',
      target: 'es2022',
    });
  } catch (err: unknown) {
    const e = err as { errors?: Array<{ text: string; location?: { line: number; column: number } | null }>; message?: string };
    if (Array.isArray(e.errors) && e.errors.length > 0) {
      for (const item of e.errors.slice(0, 5)) {
        const loc = item.location ? `L${item.location.line}:${item.location.column} ` : '';
        syntaxErrors.push(`${loc}${item.text}`);
      }
    } else if (e.message) {
      syntaxErrors.push(e.message);
    }
  }

  let programBody: BabelNode[] = [];
  try {
    const ast = babelParse(sourceCode, {
      sourceType: 'module',
      errorRecovery: true,
      plugins: [
        'typescript',
        'jsx',
        'decorators-legacy',
      ],
    });
    programBody = (ast.program.body as unknown as BabelNode[]) ?? [];
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : 'Erreur parseur AST';
    if (!syntaxErrors.includes(msg)) syntaxErrors.push(msg);
    return {
      language,
      engine: '@babel/parser + esbuild AST',
      targetFunction,
      found: false,
      startLine: 1,
      endLine: sourceCode.split(/\r?\n/).length,
      signature: targetFunction,
      parameters: [],
      returnTypeHint: 'unknown',
      cyclomaticComplexity: 1,
      backwardSliceSymbols: [],
      forwardSliceCallers: [],
      importedSymbols: [],
      referencedGlobals: [],
      branchPredicates: [],
      minimalCompilableSlice: sourceCode,
      syntaxValid: false,
      syntaxErrors,
    };
  }

  const declByName = new Map<string, BabelNode>();
  const importedSymbols: string[] = [];

  for (const stmt of programBody) {
    const names = getBabelStatementDeclaredNames(stmt);
    for (const n of names) {
      declByName.set(n, stmt);
      if (stmt.type === 'ImportDeclaration') importedSymbols.push(n);
    }
  }

  let targetStmt: BabelNode | null = null;
  let targetFnNode: BabelNode | null = null;
  let resolvedName = targetFunction.trim();

  for (const stmt of programBody) {
    const inner = unwrapExport(stmt);
    if (inner.type === 'FunctionDeclaration' && (inner.id as BabelNode | undefined)?.name === resolvedName) {
      targetStmt = stmt;
      targetFnNode = inner;
      break;
    }
    if (inner.type === 'VariableDeclaration' && Array.isArray(inner.declarations)) {
      for (const decl of inner.declarations as BabelNode[]) {
        const id = decl.id as BabelNode | undefined;
        const init = decl.init as BabelNode | undefined;
        if (
          id?.type === 'Identifier' &&
          id.name === resolvedName &&
          init &&
          (init.type === 'ArrowFunctionExpression' || init.type === 'FunctionExpression')
        ) {
          targetStmt = stmt;
          targetFnNode = init;
          break;
        }
      }
      if (targetFnNode) break;
    }
    if (inner.type === 'ClassDeclaration') {
      const clsName = String((inner.id as BabelNode | undefined)?.name ?? '');
      const body = (inner.body as BabelNode | undefined)?.body as BabelNode[] | undefined;
      for (const member of body ?? []) {
        const key = member.key as BabelNode | undefined;
        if (
          member.type === 'ClassMethod' &&
          key?.type === 'Identifier' &&
          (key.name === resolvedName || `${clsName}.${key.name}` === resolvedName)
        ) {
          targetStmt = stmt;
          targetFnNode = member;
          resolvedName = String(key.name);
          break;
        }
      }
      if (targetFnNode) break;
    }
  }

  if (!targetFnNode) {
    for (const stmt of programBody) {
      const inner = unwrapExport(stmt);
      if (inner.type === 'FunctionDeclaration' && (inner.id as BabelNode | undefined)?.name) {
        targetStmt = stmt;
        targetFnNode = inner;
        resolvedName = String((inner.id as BabelNode).name);
        break;
      }
    }
  }

  if (!targetFnNode || !targetStmt) {
    return {
      language,
      engine: '@babel/parser + esbuild AST',
      targetFunction,
      found: false,
      startLine: 1,
      endLine: sourceCode.split(/\r?\n/).length,
      signature: targetFunction,
      parameters: [],
      returnTypeHint: 'unknown',
      cyclomaticComplexity: 1,
      backwardSliceSymbols: [],
      forwardSliceCallers: [],
      importedSymbols,
      referencedGlobals: [],
      branchPredicates: [],
      minimalCompilableSlice: sourceCode,
      syntaxValid: syntaxErrors.length === 0,
      syntaxErrors,
    };
  }

  const rawParams = (targetFnNode.params as BabelNode[] | undefined) ?? [];
  const parameters = rawParams.map((p, idx) => {
    let optional = Boolean(p.optional);
    let nodeForName = p;
    if (p.type === 'AssignmentPattern') {
      optional = true;
      nodeForName = (p.left as BabelNode) ?? p;
    } else if (p.type === 'RestElement') {
      nodeForName = (p.argument as BabelNode) ?? p;
    }
    const name =
      nodeForName.type === 'Identifier' && typeof nodeForName.name === 'string'
        ? nodeForName.name
        : sliceText(sourceCode, nodeForName) || `arg${idx}`;
    const typeAnn = nodeForName.typeAnnotation as BabelNode | undefined;
    const typeNode = typeAnn?.typeAnnotation as BabelNode | undefined;
    const typeHint = typeNode ? sliceText(sourceCode, typeNode).trim() : 'unknown';
    return { name, typeHint, optional };
  });

  const retAnn = targetFnNode.returnType as BabelNode | undefined;
  const retNode = retAnn?.typeAnnotation as BabelNode | undefined;
  const returnTypeHint = retNode ? sliceText(sourceCode, retNode).trim() : 'inferred';
  const signature = `${resolvedName}(${parameters.map((p) => `${p.name}${p.optional ? '?' : ''}: ${p.typeHint}`).join(', ')}): ${returnTypeHint}`;

  let complexity = 1;
  const branchPredicates: AstBranchPredicate[] = [];
  walkBabel(targetFnNode, (n) => {
    if (n.type === 'IfStatement' && n.test) {
      complexity++;
      const testNode = n.test as BabelNode;
      branchPredicates.push({
        line: testNode.loc?.start.line ?? n.loc?.start.line ?? 1,
        expression: sliceText(sourceCode, testNode),
        kind: 'if',
        extractedLiterals: extractLiteralsFromBabelNode(testNode),
      });
    } else if (n.type === 'ConditionalExpression' && n.test) {
      complexity++;
      const testNode = n.test as BabelNode;
      branchPredicates.push({
        line: testNode.loc?.start.line ?? n.loc?.start.line ?? 1,
        expression: sliceText(sourceCode, testNode),
        kind: 'ternary',
        extractedLiterals: extractLiteralsFromBabelNode(testNode),
      });
    } else if (n.type === 'SwitchCase' && n.test) {
      complexity++;
      const testNode = n.test as BabelNode;
      branchPredicates.push({
        line: testNode.loc?.start.line ?? n.loc?.start.line ?? 1,
        expression: `case ${sliceText(sourceCode, testNode)}`,
        kind: 'switch',
        extractedLiterals: extractLiteralsFromBabelNode(testNode),
      });
    } else if (
      n.type === 'ForStatement' ||
      n.type === 'ForOfStatement' ||
      n.type === 'ForInStatement' ||
      n.type === 'WhileStatement' ||
      n.type === 'DoWhileStatement'
    ) {
      complexity++;
      const expr = (n.test ?? n.right) as BabelNode | undefined;
      if (expr) {
        branchPredicates.push({
          line: expr.loc?.start.line ?? n.loc?.start.line ?? 1,
          expression: sliceText(sourceCode, expr),
          kind: 'loop',
          extractedLiterals: extractLiteralsFromBabelNode(expr),
        });
      }
    } else if (n.type === 'CatchClause') {
      complexity++;
    } else if (n.type === 'LogicalExpression' && (n.operator === '&&' || n.operator === '||' || n.operator === '??')) {
      complexity++;
    }
  });

  // Transitive Backward Slice (fixed-point worklist)
  const includedStmts = new Set<BabelNode>([targetStmt]);
  const backwardSymbols = new Set<string>();
  const referencedGlobals = new Set<string>();
  const queue: BabelNode[] = [targetStmt];
  const visitedStmts = new Set<BabelNode>([targetStmt]);

  while (queue.length > 0) {
    const current = queue.shift()!;
    const ids = collectBabelIdentifiers(current);
    for (const id of ids) {
      const depStmt = declByName.get(id);
      if (!depStmt || depStmt === targetStmt) continue;
      backwardSymbols.add(id);
      if (unwrapExport(depStmt).type === 'VariableDeclaration') {
        referencedGlobals.add(id);
      }
      if (!visitedStmts.has(depStmt)) {
        visitedStmts.add(depStmt);
        includedStmts.add(depStmt);
        queue.push(depStmt);
      }
    }
  }

  // Forward Slice: locate callers of targetFunction in other top-level statements
  const forwardCallers = new Set<string>();
  for (const stmt of programBody) {
    if (stmt === targetStmt) continue;
    const names = getBabelStatementDeclaredNames(stmt);
    const callerLabel = names[0] || `top-level@L${stmt.loc?.start.line ?? 1}`;
    walkBabel(stmt, (n) => {
      if (n.type === 'CallExpression' && n.callee) {
        const calleeText = sliceText(sourceCode, n.callee as BabelNode);
        if (calleeText === resolvedName || calleeText.endsWith(`.${resolvedName}`)) {
          forwardCallers.add(callerLabel);
        }
      }
    });
  }

  const sliceBlocks: string[] = [];
  for (const stmt of programBody) {
    if (includedStmts.has(stmt)) {
      sliceBlocks.push(sliceText(sourceCode, stmt));
    }
  }

  return {
    language,
    engine: '@babel/parser + esbuild AST',
    targetFunction: resolvedName,
    found: true,
    startLine: targetFnNode.loc?.start.line ?? 1,
    endLine: targetFnNode.loc?.end.line ?? sourceCode.split(/\r?\n/).length,
    signature,
    parameters,
    returnTypeHint,
    cyclomaticComplexity: complexity,
    backwardSliceSymbols: Array.from(backwardSymbols).sort(),
    forwardSliceCallers: Array.from(forwardCallers).sort(),
    importedSymbols,
    referencedGlobals: Array.from(referencedGlobals).sort(),
    branchPredicates,
    minimalCompilableSlice: sliceBlocks.join('\n\n'),
    syntaxValid: syntaxErrors.length === 0,
    syntaxErrors,
  };
}

async function slicePythonAst(sourceCode: string, targetFunction: string): Promise<AstSliceResult> {
  const pyScript = `import ast, json, sys

payload = json.loads(sys.stdin.read())
src = payload["source"]
target = payload["target"]
lines = src.splitlines()

try:
    tree = ast.parse(src)
except SyntaxError as e:
    print(json.dumps({
        "found": False,
        "syntaxValid": False,
        "syntaxErrors": [f"L{e.lineno}:{e.offset} {e.msg}"],
    }))
    sys.exit(0)

top_decls = {}
imports = []
for node in tree.body:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        top_decls[node.name] = node
    elif isinstance(node, ast.Assign):
        for t in node.targets:
            if isinstance(t, ast.Name):
                top_decls[t.id] = node
    elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
        top_decls[node.target.id] = node
    elif isinstance(node, ast.Import):
        for alias in node.names:
            name = alias.asname or alias.name.split(".")[0]
            top_decls[name] = node
            imports.append(name)
    elif isinstance(node, ast.ImportFrom):
        for alias in node.names:
            name = alias.asname or alias.name
            top_decls[name] = node
            imports.append(name)

target_node = None
target_top = None
for node in tree.body:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == target:
        target_node = node
        target_top = node
        break
    if isinstance(node, ast.ClassDef):
        for item in node.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and (item.name == target or f"{node.name}.{item.name}" == target):
                target_node = item
                target_top = node
                break
        if target_node:
            break

if not target_node:
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            target_node = node
            target_top = node
            break

if not target_node:
    print(json.dumps({"found": False, "syntaxValid": True, "syntaxErrors": [], "importedSymbols": imports}))
    sys.exit(0)

def get_src(n):
    seg = ast.get_source_segment(src, n)
    if seg:
        return seg
    start = max(0, getattr(n, "lineno", 1) - 1)
    end = getattr(n, "end_lineno", start + 1)
    return "\\n".join(lines[start:end])

params = []
args = target_node.args
defaults_offset = len(args.args) - len(args.defaults)
for idx, a in enumerate(args.args):
    ann = ast.unparse(a.annotation) if a.annotation else "Any"
    params.append({
        "name": a.arg,
        "typeHint": ann,
        "optional": idx >= defaults_offset
    })

ret = ast.unparse(target_node.returns) if target_node.returns else "Any"
sig = f"{target_node.name}(" + ", ".join(f"{p['name']}: {p['typeHint']}" for p in params) + f") -> {ret}"

complexity = 1
predicates = []
def extract_lits(n):
    out = []
    for sub in ast.walk(n):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, (int, float, str, bool)):
            if not isinstance(sub.value, str) or len(sub.value) <= 64:
                out.append(sub.value)
        elif isinstance(sub, ast.UnaryOp) and isinstance(sub.op, ast.USub) and isinstance(sub.operand, ast.Constant) and isinstance(sub.operand.value, (int, float)):
            out.append(-sub.operand.value)
    return list(dict.fromkeys(out))

for sub in ast.walk(target_node):
    if isinstance(sub, ast.If):
        complexity += 1
        predicates.append({
            "line": sub.lineno,
            "expression": ast.unparse(sub.test),
            "kind": "if",
            "extractedLiterals": extract_lits(sub.test),
        })
    elif isinstance(sub, ast.IfExp):
        complexity += 1
        predicates.append({
            "line": sub.lineno,
            "expression": ast.unparse(sub.test),
            "kind": "ternary",
            "extractedLiterals": extract_lits(sub.test),
        })
    elif isinstance(sub, (ast.For, ast.AsyncFor, ast.While)):
        complexity += 1
        if isinstance(sub, ast.While):
            predicates.append({
                "line": sub.lineno,
                "expression": ast.unparse(sub.test),
                "kind": "loop",
                "extractedLiterals": extract_lits(sub.test),
            })
    elif isinstance(sub, ast.ExceptHandler):
        complexity += 1
    elif isinstance(sub, ast.BoolOp):
        complexity += max(0, len(sub.values) - 1)

included = {id(target_top)}
queue = [target_top]
backward = set()
globals_ref = set()
while queue:
    cur = queue.pop(0)
    for sub in ast.walk(cur):
        if isinstance(sub, ast.Name) and sub.id in top_decls:
            dep = top_decls[sub.id]
            if dep is target_top:
                continue
            backward.add(sub.id)
            if isinstance(dep, (ast.Assign, ast.AnnAssign)):
                globals_ref.add(sub.id)
            if id(dep) not in included:
                included.add(id(dep))
                queue.append(dep)

callers = set()
for node in tree.body:
    if node is target_top:
        continue
    label = getattr(node, "name", f"top-level@L{getattr(node, 'lineno', 1)}")
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            if isinstance(sub.func, ast.Name) and sub.func.id == target_node.name:
                callers.add(label)
            elif isinstance(sub.func, ast.Attribute) and sub.func.attr == target_node.name:
                callers.add(label)

slice_parts = [get_src(n) for n in tree.body if id(n) in included]

print(json.dumps({
    "found": True,
    "targetFunction": target_node.name,
    "startLine": target_node.lineno,
    "endLine": getattr(target_node, "end_lineno", target_node.lineno),
    "signature": sig,
    "parameters": params,
    "returnTypeHint": ret,
    "cyclomaticComplexity": complexity,
    "backwardSliceSymbols": sorted(backward),
    "forwardSliceCallers": sorted(callers),
    "importedSymbols": imports,
    "referencedGlobals": sorted(globals_ref),
    "branchPredicates": predicates,
    "minimalCompilableSlice": "\\n\\n".join(slice_parts),
    "syntaxValid": True,
    "syntaxErrors": [],
}))
`;

  try {
    const child = execFile('python3', ['-c', pyScript], { timeout: 5000, maxBuffer: 4 * 1024 * 1024 });
    const stdoutPromise = new Promise<string>((resolve, reject) => {
      let out = '';
      let err = '';
      child.stdout?.on('data', (d) => {
        out += String(d);
      });
      child.stderr?.on('data', (d) => {
        err += String(d);
      });
      child.on('error', reject);
      child.on('close', (code) => {
        if (code !== 0 && !out.trim()) reject(new Error(err || `python3 exited ${code}`));
        else resolve(out);
      });
    });
    child.stdin?.end(JSON.stringify({ source: sourceCode, target: targetFunction }));
    const raw = await stdoutPromise;
    const data = JSON.parse(raw) as Partial<AstSliceResult>;
    return {
      language: 'python',
      engine: 'Python 3 ast module',
      targetFunction: data.targetFunction || targetFunction,
      found: Boolean(data.found),
      startLine: data.startLine ?? 1,
      endLine: data.endLine ?? sourceCode.split(/\r?\n/).length,
      signature: data.signature ?? targetFunction,
      parameters: data.parameters ?? [],
      returnTypeHint: data.returnTypeHint ?? 'Any',
      cyclomaticComplexity: data.cyclomaticComplexity ?? 1,
      backwardSliceSymbols: data.backwardSliceSymbols ?? [],
      forwardSliceCallers: data.forwardSliceCallers ?? [],
      importedSymbols: data.importedSymbols ?? [],
      referencedGlobals: data.referencedGlobals ?? [],
      branchPredicates: data.branchPredicates ?? [],
      minimalCompilableSlice: data.minimalCompilableSlice ?? sourceCode,
      syntaxValid: data.syntaxValid !== false,
      syntaxErrors: data.syntaxErrors ?? [],
    };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : 'Erreur parseur AST Python';
    return {
      language: 'python',
      engine: 'Python 3 ast module (fallback)',
      targetFunction,
      found: false,
      startLine: 1,
      endLine: sourceCode.split(/\r?\n/).length,
      signature: targetFunction,
      parameters: [],
      returnTypeHint: 'Any',
      cyclomaticComplexity: 1,
      backwardSliceSymbols: [],
      forwardSliceCallers: [],
      importedSymbols: [],
      referencedGlobals: [],
      branchPredicates: [],
      minimalCompilableSlice: sourceCode,
      syntaxValid: false,
      syntaxErrors: [msg],
    };
  }
}

async function sliceCLanguage(sourceCode: string, targetFunction: string): Promise<AstSliceResult> {
  const isCpp = isCppSourceCode(sourceCode);
  const lines = sourceCode.split(/\r?\n/);
  const escaped = targetFunction.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const fnRe = new RegExp(
    `^([a-zA-Z_][a-zA-Z0-9_:<>&\\s*]+?)\\b${escaped}\\s*\\(([^)]*)\\)\\s*(?:const\\s*)?(?:noexcept\\s*)?\\{?`,
  );

  let startLine = -1;
  let endLine = lines.length;
  let returnTypeHint = 'int';
  let rawParams = '';

  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(fnRe);
    if (m && !lines[i].trim().startsWith('//')) {
      startLine = i + 1;
      returnTypeHint = m[1].trim();
      rawParams = m[2].trim();
      let depth = 0;
      let started = false;
      for (let j = i; j < lines.length; j++) {
        for (const ch of lines[j]) {
          if (ch === '{') {
            depth++;
            started = true;
          } else if (ch === '}') {
            depth--;
            if (started && depth === 0) {
              endLine = j + 1;
              break;
            }
          }
        }
        if (started && depth === 0) break;
      }
      break;
    }
  }

  const parameters =
    rawParams && rawParams !== 'void'
      ? rawParams.split(',').map((p) => {
          const clean = p.trim();
          const parts = clean.split(/\s+/);
          const name = (parts.pop() || 'arg').replace(/^[\*&]+/, '').replace(/\[.*\]$/, '');
          const typeHint = parts.join(' ') || 'int';
          return { name, typeHint, optional: false };
        })
      : [];

  const bodyLines = startLine > 0 ? lines.slice(startLine - 1, endLine) : lines;
  const branchPredicates: AstBranchPredicate[] = [];
  let complexity = 1;

  bodyLines.forEach((line, idx) => {
    const m = line.match(/\b(if|while|for)\s*\((.+)\)/);
    if (m) {
      complexity++;
      const lits: Array<string | number | boolean> = [];
      const nums = m[2].match(/-?\b(?:0x[0-9a-fA-F]+|\d+)\b/g) ?? [];
      for (const n of nums) {
        const val = n.startsWith('0x') || n.startsWith('0X') ? parseInt(n, 16) : Number(n);
        if (Number.isFinite(val)) lits.push(val);
      }
      branchPredicates.push({
        line: (startLine > 0 ? startLine : 1) + idx,
        expression: m[2].trim(),
        kind: m[1] === 'if' ? 'if' : 'loop',
        extractedLiterals: Array.from(new Set(lits)),
      });
    }
    const logicals = line.match(/&&|\|\||\?/g);
    if (logicals) complexity += logicals.length;
  });

  const syntaxErrors: string[] = [];
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-c-ast-'));
  try {
    const cPath = path.join(tmpDir, isCpp ? 'check.cpp' : 'check.c');
    await fs.writeFile(cPath, sourceCode, 'utf8');
    await execFileAsync(
      isCpp ? 'g++' : 'gcc',
      isCpp ? ['-std=c++17', '-fsyntax-only', '-Wall', cPath] : ['-fsyntax-only', '-Wall', cPath],
      { timeout: 4000 },
    );
  } catch (err: unknown) {
    const e = err as { stderr?: string };
    if (e.stderr) {
      syntaxErrors.push(
        ...e.stderr
          .split(/\r?\n/)
          .filter((l) => /error:/i.test(l))
          .slice(0, 6),
      );
    }
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => undefined);
  }

  const importedSymbols = lines
    .map((l) => l.match(/^\s*#include\s+[<"]([^>"]+)[>"]/))
    .filter((m): m is RegExpMatchArray => Boolean(m))
    .map((m) => m[1]);

  return {
    language: 'c',
    engine: isCpp ? 'C++ Structured Slicer + g++ -fsyntax-only' : 'C Structured Slicer + gcc -fsyntax-only',
    targetFunction,
    found: startLine > 0,
    startLine: startLine > 0 ? startLine : 1,
    endLine,
    signature: `${returnTypeHint} ${targetFunction}(${rawParams || (isCpp ? '' : 'void')})`,
    parameters,
    returnTypeHint,
    cyclomaticComplexity: complexity,
    backwardSliceSymbols: importedSymbols,
    forwardSliceCallers: [],
    importedSymbols,
    referencedGlobals: [],
    branchPredicates,
    minimalCompilableSlice: sourceCode,
    syntaxValid: syntaxErrors.length === 0,
    syntaxErrors,
  };
}

export async function sliceProgramAst(params: {
  language: SupportedLanguage;
  sourceCode: string;
  targetFunction: string;
}): Promise<AstSliceResult> {
  if (params.language === 'typescript' || params.language === 'javascript') {
    return sliceTypeScriptOrJs(params.sourceCode, params.targetFunction, params.language);
  }
  if (params.language === 'python') {
    return slicePythonAst(params.sourceCode, params.targetFunction);
  }
  if (params.language === 'c') {
    return sliceCLanguage(params.sourceCode, params.targetFunction);
  }
  return {
    language: params.language,
    engine: 'N/A',
    targetFunction: params.targetFunction,
    found: false,
    startLine: 1,
    endLine: params.sourceCode.split(/\r?\n/).length,
    signature: params.targetFunction,
    parameters: [],
    returnTypeHint: 'unknown',
    cyclomaticComplexity: 1,
    backwardSliceSymbols: [],
    forwardSliceCallers: [],
    importedSymbols: [],
    referencedGlobals: [],
    branchPredicates: [],
    minimalCompilableSlice: params.sourceCode,
    syntaxValid: true,
    syntaxErrors: [],
  };
}

/**
 * Garde-fou syntaxique à sec (Section 8.2) : vérifie tout code de test généré
 * par un LLM AVANT de consommer un cycle d'exécution sandbox.
 */
export async function validateTestCodeSyntax(params: {
  language: SupportedLanguage;
  testCode: string;
  sourceCode?: string;
}): Promise<{ valid: boolean; errors: string[] }> {
  if (!params.testCode.trim()) {
    return { valid: false, errors: ['Code de test vide'] };
  }

  if (params.language === 'typescript' || params.language === 'javascript') {
    try {
      esbuild.transformSync(params.testCode, {
        loader: params.language === 'typescript' ? 'ts' : 'js',
        target: 'es2022',
      });
      return { valid: true, errors: [] };
    } catch (err: unknown) {
      const e = err as { errors?: Array<{ text: string }>; message?: string };
      const errs = Array.isArray(e.errors) && e.errors.length > 0
        ? e.errors.map((x) => x.text)
        : [e.message || 'Erreur syntaxe TS/JS'];
      return { valid: false, errors: errs };
    }
  }

  if (params.language === 'python') {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-py-check-'));
    try {
      const f = path.join(tmpDir, 'test_target.py');
      await fs.writeFile(f, params.testCode, 'utf8');
      await execFileAsync('python3', ['-m', 'py_compile', f], { timeout: 4000 });
      return { valid: true, errors: [] };
    } catch (err: unknown) {
      const e = err as { stderr?: string; message?: string };
      return { valid: false, errors: [(e.stderr || e.message || 'SyntaxError Python').trim()] };
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => undefined);
    }
  }

  if (params.language === 'c') {
    const isCpp = isCppSourceCode(params.sourceCode || '') || isCppSourceCode(params.testCode);
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'jedi-c-check-'));
    try {
      if (params.sourceCode) {
        await fs.writeFile(path.join(tmpDir, isCpp ? 'target.cpp' : 'target.c'), params.sourceCode, 'utf8');
      }
      const normalizedTest = isCpp
        ? params.testCode.replace(/#include\s*"target\.c"/g, '#include "target.cpp"')
        : params.testCode;
      const f = path.join(tmpDir, isCpp ? 'test_target.cpp' : 'test_target.c');
      await fs.writeFile(f, normalizedTest, 'utf8');
      await execFileAsync(
        isCpp ? 'g++' : 'gcc',
        isCpp ? ['-std=c++17', '-fsyntax-only', f] : ['-fsyntax-only', f],
        { cwd: tmpDir, timeout: 4000 },
      );
      return { valid: true, errors: [] };
    } catch (err: unknown) {
      const e = err as { stderr?: string; message?: string };
      return { valid: false, errors: [(e.stderr || e.message || 'Erreur syntaxe C/C++').trim()] };
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => undefined);
    }
  }

  return { valid: true, errors: [] };
}
