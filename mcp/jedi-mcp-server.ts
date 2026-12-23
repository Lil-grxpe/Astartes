#!/usr/bin/env node
import 'dotenv/config';
import { getJediStore } from '../server/storage.ts';
import { McpJobManager } from './jobs.ts';
import { startMcpStdioServer } from './protocol.ts';
import { EvidenceLedger } from './security.ts';
import { createJediMcpTools } from './tools.ts';

process.stdout.on('error', (err: NodeJS.ErrnoException) => {
  if (err.code === 'EPIPE') {
    process.exit(0);
  }
  process.stderr.write(`[jedi-mcp] Erreur stdout : ${err.message}\n`);
  process.exit(1);
});

const store = getJediStore();
const ledger = new EvidenceLedger({
  persistence: {
    save: (rec) => store.saveMcpEvidence(rec),
    get: (id) => store.getMcpEvidence(id),
    list: (limit) => store.listMcpEvidence(limit),
  },
});
const jobs = new McpJobManager({ maxConcurrent: 2, maxHistory: 50 });
const tools = createJediMcpTools({ ledger, jobs });

startMcpStdioServer({
  name: 'jedi-mcp',
  version: '1.0.0',
  instructions:
    'Serveur MCP Jedi sans interface bureau. Les exécutions dynamiques appliquent l’isolation sandbox en mode fail-closed. ' +
    'Tout rapport enregistré via jedi_save_report doit référencer un evidenceId et un extrait exact capturé pendant cette session.',
  tools,
  onShutdown: () => {
    jobs.cancelAll();
    try {
      getJediStore().close();
    } catch {
      // Store may not have been initialized during lightweight sessions.
    }
  },
});
