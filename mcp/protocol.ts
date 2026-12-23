import readline from 'node:readline';
import { McpInputError, McpSecurityError, formatBoundedJsonOutput, isPlainObject } from './security.ts';

export const SUPPORTED_PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05'] as const;
export const MAX_FRAME_BYTES = 8 * 1024 * 1024;

export interface JsonSchemaObject {
  type: 'object';
  properties: Record<string, unknown>;
  required?: string[];
  additionalProperties?: boolean;
}

export interface McpToolSpec {
  name: string;
  description: string;
  inputSchema: JsonSchemaObject;
  handler: (args: Record<string, unknown>) => Promise<unknown>;
}

export interface McpServerOptions {
  name: string;
  version: string;
  instructions?: string;
  tools: McpToolSpec[];
  onShutdown?: () => void;
}

interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: unknown;
}

function logStderr(msg: string): void {
  process.stderr.write(`[jedi-mcp] ${msg}\n`);
}

function writeJsonRpc(message: Record<string, unknown>): void {
  process.stdout.write(`${JSON.stringify(message)}\n`);
}

function writeError(id: string | number | null, code: number, message: string): void {
  writeJsonRpc({
    jsonrpc: '2.0',
    id,
    error: { code, message },
  });
}

function writeResult(id: string | number | null, result: unknown): void {
  writeJsonRpc({
    jsonrpc: '2.0',
    id,
    result,
  });
}

export function startMcpStdioServer(options: McpServerOptions): void {
  const toolMap = new Map<string, McpToolSpec>();
  for (const tool of options.tools) {
    if (toolMap.has(tool.name)) {
      throw new Error(`Nom d'outil MCP dupliqué : ${tool.name}`);
    }
    toolMap.set(tool.name, tool);
  }

  let shuttingDown = false;
  let initialized = false;

  const shutdown = (reason: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    logStderr(`Arrêt propre (${reason}).`);
    try {
      options.onShutdown?.();
    } catch (err: unknown) {
      logStderr(`Erreur lors de l'arrêt : ${err instanceof Error ? err.message : String(err)}`);
    }
    rl.close();
  };

  const handleRequest = async (req: JsonRpcRequest): Promise<void> => {
    const isNotification = req.id === undefined;
    const id = req.id ?? null;

    if (req.jsonrpc !== '2.0' || typeof req.method !== 'string' || !req.method.trim()) {
      if (!isNotification) writeError(id, -32600, 'Requête JSON-RPC 2.0 invalide.');
      return;
    }

    if (req.method === 'notifications/initialized') {
      initialized = true;
      return;
    }
    if (req.method === 'notifications/cancelled') {
      return;
    }

    if (isNotification) {
      return;
    }

    if (req.method === 'initialize') {
      const params = isPlainObject(req.params) ? req.params : {};
      const requestedVersion = typeof params.protocolVersion === 'string' ? params.protocolVersion : '';
      const protocolVersion = (SUPPORTED_PROTOCOL_VERSIONS as readonly string[]).includes(requestedVersion)
        ? requestedVersion
        : SUPPORTED_PROTOCOL_VERSIONS[0];
      writeResult(id, {
        protocolVersion,
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: {
          name: options.name,
          version: options.version,
        },
        ...(options.instructions ? { instructions: options.instructions } : {}),
      });
      return;
    }

    if (req.method === 'ping') {
      writeResult(id, {});
      return;
    }

    if (!initialized && req.method !== 'tools/list' && req.method !== 'tools/call') {
      writeError(id, -32601, `Méthode inconnue ou non supportée : ${req.method}`);
      return;
    }

    if (req.method === 'tools/list') {
      writeResult(id, {
        tools: options.tools.map((t) => ({
          name: t.name,
          description: t.description,
          inputSchema: t.inputSchema,
        })),
      });
      return;
    }

    if (req.method === 'tools/call') {
      if (!isPlainObject(req.params)) {
        writeError(id, -32602, 'Paramètres tools/call invalides : objet attendu.');
        return;
      }
      const toolName = typeof req.params.name === 'string' ? req.params.name.trim() : '';
      const tool = toolMap.get(toolName);
      if (!tool) {
        writeError(id, -32602, `Outil MCP inconnu : ${toolName || '(vide)'}`);
        return;
      }
      const rawArgs = req.params.arguments === undefined ? {} : req.params.arguments;
      if (!isPlainObject(rawArgs)) {
        writeError(id, -32602, `Arguments invalides pour ${toolName} : objet JSON attendu.`);
        return;
      }

      try {
        const output = await tool.handler(rawArgs);
        const text = formatBoundedJsonOutput(output);
        writeResult(id, {
          content: [{ type: 'text', text }],
          isError: false,
        });
      } catch (err: unknown) {
        if (err instanceof McpInputError && err.code === -32602) {
          writeError(id, -32602, err.message);
          return;
        }
        const message =
          err instanceof McpSecurityError || err instanceof McpInputError
            ? err.message
            : err instanceof Error
              ? err.message
              : 'Erreur interne lors de l’exécution de l’outil.';
        writeResult(id, {
          content: [
            {
              type: 'text',
              text: formatBoundedJsonOutput({
                ok: false,
                error: message,
                kind: err instanceof McpSecurityError ? 'security_denied' : err instanceof McpInputError ? 'invalid_input' : 'tool_error',
              }),
            },
          ],
          isError: true,
        });
      }
      return;
    }

    writeError(id, -32601, `Méthode non supportée : ${req.method}`);
  };

  // Serialize handling to prevent interleaved stdout frames and keep deterministic ordering.
  let chain: Promise<void> = Promise.resolve();
  const rl = readline.createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
  });

  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    if (Buffer.byteLength(trimmed, 'utf8') > MAX_FRAME_BYTES) {
      writeError(null, -32600, `Trame JSON-RPC trop volumineuse (> ${MAX_FRAME_BYTES} octets).`);
      return;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      writeError(null, -32700, 'JSON invalide.');
      return;
    }
    if (!isPlainObject(parsed)) {
      writeError(null, -32600, 'Requête JSON-RPC invalide : objet attendu (batch non supporté).');
      return;
    }
    chain = chain
      .then(() => handleRequest(parsed as unknown as JsonRpcRequest))
      .catch((err: unknown) => {
        logStderr(`Erreur de traitement JSON-RPC : ${err instanceof Error ? err.message : String(err)}`);
      });
  });

  rl.on('close', () => shutdown('EOF stdin'));
  process.once('SIGTERM', () => shutdown('SIGTERM'));
  process.once('SIGINT', () => shutdown('SIGINT'));

  logStderr(`Serveur MCP ${options.name} v${options.version} prêt sur stdio (${options.tools.length} outils).`);
}
