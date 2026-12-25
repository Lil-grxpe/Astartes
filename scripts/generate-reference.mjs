#!/usr/bin/env node
// Génère REFERENCE.md à partir des sources de Jedi (zéro dépendance externe).
// Usage : node scripts/generate-reference.mjs [--check]

import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const REFERENCE_PATH = path.join(ROOT, 'REFERENCE.md');
const TOOLS_FILE = 'mcp/tools.ts';
const CLI_FILE = 'cli/jedi.ts';
const ROUTE_FILES = ['server.ts', 'server/atlasRoutes.ts', 'server/webApiSandbox.ts'];

function fail(message) {
  console.error(`generate-reference: ${message}`);
  process.exit(1);
}

function readSource(relativePath) {
  const fullPath = path.join(ROOT, relativePath);
  try {
    return fs.readFileSync(fullPath, 'utf8');
  } catch (error) {
    fail(`impossible de lire ${relativePath} (${error instanceof Error ? error.message : String(error)})`);
  }
}

function lineAt(source, index) {
  let line = 1;
  for (let i = 0; i < index && i < source.length; i++) {
    if (source[i] === '\n') line++;
  }
  return line;
}

function skipWhitespace(source, index) {
  let i = index;
  while (i < source.length && /\s/.test(source[i])) i++;
  return i;
}

// Décode un littéral de chaîne JavaScript entre quotes simples ou doubles.
function parseQuotedString(source, startIndex, context) {
  let i = skipWhitespace(source, startIndex);
  const quote = source[i];
  if (quote !== "'" && quote !== '"') {
    fail(
      `${context}: chaîne entre quotes attendue vers « ${source.slice(i, i + 40).replace(/\n/g, '\\n')} »`,
    );
  }
  i++;
  let value = '';
  while (i < source.length) {
    const ch = source[i];
    if (ch === '\\') {
      const next = source[i + 1];
      if (next === undefined) fail(`${context}: séquence d'échappement incomplète`);
      switch (next) {
        case 'n':
          value += '\n';
          i += 2;
          break;
        case 'r':
          value += '\r';
          i += 2;
          break;
        case 't':
          value += '\t';
          i += 2;
          break;
        case 'b':
          value += '\b';
          i += 2;
          break;
        case 'f':
          value += '\f';
          i += 2;
          break;
        case 'v':
          value += '\v';
          i += 2;
          break;
        case '0':
          value += '\0';
          i += 2;
          break;
        case 'u': {
          const hex = source.slice(i + 2, i + 6);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail(`${context}: échappement \\u invalide`);
          value += String.fromCharCode(Number.parseInt(hex, 16));
          i += 6;
          break;
        }
        case 'x': {
          const hex = source.slice(i + 2, i + 4);
          if (!/^[0-9a-fA-F]{2}$/.test(hex)) fail(`${context}: échappement \\x invalide`);
          value += String.fromCharCode(Number.parseInt(hex, 16));
          i += 4;
          break;
        }
        case '\n':
          i += 2;
          break;
        default:
          value += next;
          i += 2;
          break;
      }
      continue;
    }
    if (ch === quote) {
      return { value, end: i + 1 };
    }
    value += ch;
    i++;
  }
  fail(`${context}: chaîne non terminée`);
}

function collapseWhitespace(text) {
  return text.replace(/\s+/g, ' ').trim();
}

function extractTools(source) {
  const namePattern = /\bname:\s*'([^']+)'/g;
  const tools = [];
  const seen = new Set();
  let match;
  while ((match = namePattern.exec(source)) !== null) {
    const name = match[1];
    const line = lineAt(source, match.index);
    const context = `${TOOLS_FILE}:${line} (outil ${name})`;
    if (seen.has(name)) fail(`${context}: nom d'outil en double`);
    seen.add(name);

    let cursor = match.index + match[0].length;
    const header = /^\s*,\s*description\s*:\s*/.exec(source.slice(cursor));
    if (!header) {
      fail(`${context}: champ description introuvable juste après le nom`);
    }
    cursor += header[0].length;

    const parts = [];
    for (;;) {
      const literal = parseQuotedString(source, cursor, context);
      parts.push(literal.value);
      cursor = skipWhitespace(source, literal.end);
      if (source[cursor] === '+') {
        cursor = skipWhitespace(source, cursor + 1);
        continue;
      }
      break;
    }
    if (source[cursor] !== ',') {
      fail(`${context}: description non suivie d'une virgule de propriété`);
    }
    const description = collapseWhitespace(parts.join(''));
    if (!description) fail(`${context}: description vide`);
    tools.push({ name, description });
  }
  if (tools.length === 0) fail(`${TOOLS_FILE}: aucun outil MCP extrait (motif name/description absent)`);
  return tools.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
}

function extractCliCommands(source) {
  const fnIndex = source.indexOf('function printHelp');
  if (fnIndex === -1) fail(`${CLI_FILE}: fonction printHelp introuvable`);
  const logStart = source.indexOf('console.log(`', fnIndex);
  if (logStart === -1) fail(`${CLI_FILE}: bloc console.log(\`...\`) de printHelp introuvable`);
  const templateStart = logStart + 'console.log(`'.length;
  const templateEnd = source.indexOf('`);', templateStart);
  if (templateEnd === -1) fail(`${CLI_FILE}: fin du bloc d'aide de printHelp introuvable`);
  const help = source.slice(templateStart, templateEnd);
  const markerIndex = help.indexOf('COMMANDES:');
  if (markerIndex === -1) fail(`${CLI_FILE}: section COMMANDES: introuvable dans printHelp`);
  const lines = help.slice(markerIndex + 'COMMANDES:'.length).split(/\r?\n/);

  const commandStart = /^ {2}([a-z][a-z0-9-]*)(?:[ \t]+(.*))?$/;
  const entries = [];
  let current = null;
  for (const rawLine of lines) {
    const match = commandStart.exec(rawLine);
    if (match) {
      if (current) entries.push(current);
      current = { name: match[1], parts: match[2] ? [match[2]] : [] };
    } else if (current) {
      const trimmed = rawLine.trim();
      if (trimmed) current.parts.push(trimmed);
    }
  }
  if (current) entries.push(current);
  if (entries.length === 0) fail(`${CLI_FILE}: aucune commande extraite du bloc printHelp`);

  const seen = new Set();
  const commands = entries.map((entry) => {
    if (seen.has(entry.name)) fail(`${CLI_FILE}: commande CLI en double « ${entry.name} »`);
    seen.add(entry.name);
    const helpText = collapseWhitespace(entry.parts.join(' '));
    if (!helpText) fail(`${CLI_FILE}: aide vide pour la commande « ${entry.name} »`);
    return { name: entry.name, help: helpText };
  });
  return commands.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
}

function parseRouteArgument(source, openParenIndex, context, paths) {
  let i = skipWhitespace(source, openParenIndex + 1);
  const ch = source[i];
  if (ch === "'" || ch === '"') {
    const literal = parseQuotedString(source, i, context);
    paths.push(literal.value);
    i = skipWhitespace(source, literal.end);
  } else if (ch === '[') {
    i++;
    let count = 0;
    for (;;) {
      i = skipWhitespace(source, i);
      if (source[i] === ']') {
        i++;
        break;
      }
      const literal = parseQuotedString(source, i, context);
      paths.push(literal.value);
      count++;
      i = skipWhitespace(source, literal.end);
      if (source[i] === ',') {
        i++;
        continue;
      }
      if (source[i] === ']') {
        i++;
        break;
      }
      fail(`${context}: tableau de chemins invalide (virgule ou ] attendu)`);
    }
    if (count === 0) fail(`${context}: tableau de chemins vide`);
  } else {
    fail(
      `${context}: premier argument non reconnu (chaîne ou tableau de chaînes attendu, trouvé « ${source
        .slice(i, i + 40)
        .replace(/\n/g, '\\n')} »)`,
    );
  }
  i = skipWhitespace(source, i);
  if (source[i] !== ',' && source[i] !== ')') {
    fail(`${context}: premier argument de route suivi de « ${source[i] ?? 'fin de fichier'} » au lieu de , ou )`);
  }
}

function extractRoutes(source, relativePath) {
  const routeCallPattern = /\bapp\.(get|post|put|delete)\s*\(/g;
  const routes = [];
  const calls = [];
  let match;
  while ((match = routeCallPattern.exec(source)) !== null) {
    const method = match[1].toUpperCase();
    const line = lineAt(source, match.index);
    const context = `${relativePath}:${line} (app.${match[1]})`;
    const paths = [];
    parseRouteArgument(source, match.index + match[0].length - 1, context, paths);
    calls.push({ method, line, count: paths.length });
    for (const routePath of paths) {
      if (!routePath.startsWith('/')) {
        fail(`${context}: chemin de route invalide « ${routePath} » (doit commencer par /)`);
      }
      routes.push({ method, path: routePath, file: relativePath, line });
    }
  }
  return { routes, calls };
}

function escapeCell(text) {
  return collapseWhitespace(text)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\|/g, '\\|');
}

function buildReference() {
  const tools = extractTools(readSource(TOOLS_FILE));
  const commands = extractCliCommands(readSource(CLI_FILE));

  const allRoutes = [];
  const allCalls = [];
  for (const routeFile of ROUTE_FILES) {
    const extracted = extractRoutes(readSource(routeFile), routeFile);
    allRoutes.push(...extracted.routes);
    allCalls.push(...extracted.calls);
  }
  if (allRoutes.length === 0) fail('aucune route HTTP extraite des fichiers serveur');
  if (allCalls.length === 0) fail('aucun appel app.get/post/put/delete extrait');

  const routes = allRoutes.sort((a, b) => {
    if (a.path !== b.path) return a.path < b.path ? -1 : 1;
    if (a.method !== b.method) return a.method < b.method ? -1 : 1;
    if (a.file !== b.file) return a.file < b.file ? -1 : 1;
    return a.line - b.line;
  });
  const multiPathCalls = allCalls.filter((call) => call.count > 1).length;

  const lines = [
    '<!-- Fichier généré automatiquement par scripts/generate-reference.mjs — ne pas éditer à la main. -->',
    '# Référence technique de Jedi (générée)',
    '',
    '> Ce document est extrait mécaniquement des sources par `scripts/generate-reference.mjs`.',
    '> Ne pas le modifier à la main : lancer `npm run reference:generate`.',
    '> Le contrôle `npm run reference:check` échoue si ce fichier est obsolète.',
    '',
    '## Vue d’ensemble',
    '',
    `- **Outils MCP** : ${tools.length} (source : \`${TOOLS_FILE}\`)`,
    `- **Commandes CLI** : ${commands.length} (source : \`${CLI_FILE}\`, bloc \`printHelp\`)`,
    `- **Routes HTTP** : ${routes.length} couples méthode + chemin, issus de ${allCalls.length} appels \`app.*\``,
  ];
  if (multiPathCalls > 0) {
    lines.push(
      `  (${multiPathCalls} appels déclarent plusieurs chemins alias dans un tableau ; chaque chemin est listé séparément)`,
    );
  }
  lines.push(
    '  (sources : ' + ROUTE_FILES.map((file) => `\`${file}\``).join(', ') + ')',
    '',
    `## Outils MCP (${tools.length})`,
    '',
    '| Outil | Description |',
    '| --- | --- |',
    ...tools.map((tool) => `| \`${tool.name}\` | ${escapeCell(tool.description)} |`),
    '',
    `## Commandes CLI (${commands.length})`,
    '',
    '| Commande | Aide extraite de `printHelp` |',
    '| --- | --- |',
    ...commands.map((command) => `| \`${command.name}\` | ${escapeCell(command.help)} |`),
    '',
    `## Routes HTTP (${routes.length})`,
    '',
    '| Méthode | Chemin | Source |',
    '| --- | --- | --- |',
    ...routes.map((route) => `| ${route.method} | \`${escapeCell(route.path)}\` | ${route.file} |`),
    '',
  );
  return {
    content: lines.join('\n'),
    counts: { tools: tools.length, commands: commands.length, routes: routes.length, calls: allCalls.length },
  };
}

function lineDiff(oldText, newText) {
  const a = oldText.split('\n');
  const b = newText.split('\n');
  const n = a.length;
  const m = b.length;
  const dp = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
    }
  }
  const ops = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) {
      ops.push({ type: ' ', line: a[i] });
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      ops.push({ type: '-', line: a[i] });
      i++;
    } else {
      ops.push({ type: '+', line: b[j] });
      j++;
    }
  }
  while (i < n) ops.push({ type: '-', line: a[i++] });
  while (j < m) ops.push({ type: '+', line: b[j++] });
  return ops;
}

function shortDiff(oldText, newText, maxLines = 80) {
  const ops = lineDiff(oldText, newText);
  const changed = [];
  for (let i = 0; i < ops.length; i++) {
    if (ops[i].type !== ' ') changed.push(i);
  }
  if (changed.length === 0) return '(aucune différence de ligne)';

  const context = 2;
  const ranges = [];
  for (const index of changed) {
    const start = Math.max(0, index - context);
    const end = Math.min(ops.length - 1, index + context);
    const last = ranges[ranges.length - 1];
    if (last && start <= last.end + 1) {
      last.end = Math.max(last.end, end);
    } else {
      ranges.push({ start, end });
    }
  }

  const output = ['--- REFERENCE.md (actuel)', '+++ REFERENCE.md (attendu)'];
  let printed = 0;
  let truncated = false;
  for (const range of ranges) {
    if (printed >= maxLines) {
      truncated = true;
      break;
    }
    output.push(`@@ lignes ${range.start + 1}-${range.end + 1} @@`);
    printed++;
    for (let k = range.start; k <= range.end; k++) {
      if (printed >= maxLines) {
        truncated = true;
        break;
      }
      const op = ops[k];
      output.push(`${op.type}${op.line}`);
      printed++;
    }
    if (truncated) break;
  }
  if (truncated) output.push(`… (diff tronqué à ${maxLines} lignes)`);
  return output.join('\n');
}

const args = process.argv.slice(2);
const checkMode = args.includes('--check');
const unknownArgs = args.filter((arg) => arg !== '--check');
if (unknownArgs.length > 0) {
  fail(`argument(s) inconnu(s) : ${unknownArgs.join(' ')} (usage : node scripts/generate-reference.mjs [--check])`);
}

const { content, counts } = buildReference();
const summary = `${counts.tools} outils MCP, ${counts.commands} commandes CLI, ${counts.routes} routes HTTP (${counts.calls} appels app.*)`;

if (checkMode) {
  if (!fs.existsSync(REFERENCE_PATH)) {
    console.error(`generate-reference: REFERENCE.md est absent. Régénérez avec : npm run reference:generate`);
    process.exit(1);
  }
  const current = fs.readFileSync(REFERENCE_PATH, 'utf8');
  if (current === content) {
    console.log(`REFERENCE.md est à jour (${summary}).`);
    process.exit(0);
  }
  console.error('generate-reference: REFERENCE.md est obsolète.');
  console.error('Régénérez avec : npm run reference:generate');
  console.error(shortDiff(current, content));
  process.exit(1);
}

fs.writeFileSync(REFERENCE_PATH, content, 'utf8');
console.log(`REFERENCE.md généré (${summary}).`);
