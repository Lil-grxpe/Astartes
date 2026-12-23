#!/usr/bin/env node
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const bundledEntry = path.resolve(__dirname, '..', 'dist', 'jedi-mcp-server.mjs');
const tsEntry = path.resolve(__dirname, 'jedi-mcp-server.ts');

if (fs.existsSync(bundledEntry)) {
  await import(pathToFileURL(bundledEntry).href);
} else {
  const child = spawn(process.execPath, ['--import', 'tsx', tsEntry], {
    stdio: 'inherit',
    env: process.env,
  });
  for (const sig of ['SIGINT', 'SIGTERM']) {
    process.on(sig, () => child.kill(sig));
  }
  child.on('exit', (code, signal) => {
    if (signal) process.kill(process.pid, signal);
    process.exit(code ?? 0);
  });
}
