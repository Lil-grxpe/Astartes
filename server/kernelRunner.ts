import crypto from 'node:crypto';
import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import zlib from 'node:zlib';
import { analyzeElfBinaryComplete, isElfBinary } from '../src/utils/elfAnalyzer.ts';

const execFileAsync = promisify(execFile);

export interface KernelModuleInfo {
  license?: string;
  author?: string;
  description?: string;
  vermagic?: string;
  depends: string[];
  parms: Array<{ name: string; type?: string; description?: string }>;
  alias: string[];
  rawEntries: Record<string, string>;
}

export interface KernelArtifactReport {
  artifactPath: string;
  fileName: string;
  sha256: string;
  sizeBytes: number;
  kind: 'kernel_module' | 'vmlinux' | 'bzImage' | 'unknown';
  format: string;
  machine?: string;
  isElf: boolean;
  compressedKernel: boolean;
  modinfo: KernelModuleInfo;
  sections: Array<{ name: string; size: number; executable: boolean; writable: boolean }>;
  symbolCount: number;
  kernelSymbols: string[];
  suspiciousStrings: string[];
  initFunctions: string[];
  syscallHints: string[];
  hardening: {
    nxStack: boolean;
    relro: string;
    canary: boolean;
    fortify: boolean;
    hasModuleLayout: boolean;
    hasKernelSignature: boolean;
  };
  qemuSystemAvailable: boolean;
  qemuBinary?: string;
  notes: string[];
}

function parseModinfo(raw: Buffer): KernelModuleInfo {
  const info: KernelModuleInfo = { depends: [], parms: [], alias: [], rawEntries: {} };
  const entries = raw
    .toString('utf8')
    .split('\0')
    .map((s) => s.trim())
    .filter(Boolean);
  for (const entry of entries) {
    const eq = entry.indexOf('=');
    if (eq <= 0) continue;
    const key = entry.slice(0, eq).trim();
    const value = entry.slice(eq + 1).trim();
    info.rawEntries[key] = value;
    if (key === 'license') info.license = value;
    else if (key === 'author') info.author = value;
    else if (key === 'description') info.description = value;
    else if (key === 'vermagic') info.vermagic = value;
    else if (key === 'depends') info.depends = value.split(',').map((s) => s.trim()).filter(Boolean);
    else if (key === 'alias') info.alias.push(value);
    else if (key === 'parm' || key === 'parmtype') {
      const colon = value.indexOf(':');
      const name = colon >= 0 ? value.slice(0, colon) : value;
      const desc = colon >= 0 ? value.slice(colon + 1) : undefined;
      const existing = info.parms.find((p) => p.name === name);
      if (existing) {
        if (key === 'parm' && desc) existing.description = desc;
        else if (key === 'parmtype' && desc) existing.type = desc;
      } else if (name) {
        info.parms.push(key === 'parm' ? { name, description: desc } : { name, type: desc });
      }
    }
  }
  return info;
}

function extractPrintableStrings(bytes: Buffer, minLen = 4, limit = 400): string[] {
  const out: string[] = [];
  const text = bytes.toString('latin1');
  const re = new RegExp(`[\\x20-\\x7e]{${minLen},}`, 'g');
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null && out.length < limit) {
    const s = m[0].trim();
    if (s.length >= minLen) out.push(s.slice(0, 300));
  }
  return out;
}

function isBzImage(bytes: Buffer): boolean {
  if (bytes.length < 0x210) return false;
  // x86 boot sector signature "HdrS" at offset 0x202
  return bytes[0x202] === 0x48 && bytes[0x203] === 0x64 && bytes[0x204] === 0x72 && bytes[0x205] === 0x53;
}

/**
 * Decompresses gzip-wrapped kernels/vmlinux images (bounded to 32 MiB) for static
 * string/section inspection. Other compressors are reported honestly.
 */
function tryGunzipBounded(bytes: Buffer, maxBytes = 32 * 1024 * 1024): { data?: Buffer; compressed: boolean } {
  if (bytes.length < 2 || bytes[0] !== 0x1f || bytes[1] !== 0x8b) return { compressed: false };
  try {
    const data = zlib.gunzipSync(bytes, { maxOutputLength: maxBytes });
    return { data, compressed: true };
  } catch {
    return { compressed: true };
  }
}

async function whichBinary(name: string): Promise<string | null> {
  try {
    const r = await execFileAsync('which', [name], { timeout: 2000 });
    return r.stdout.trim() || null;
  } catch {
    return null;
  }
}

const KERNEL_SYMBOL_RE =
  /(?:^|_)(?:init_module|cleanup_module|module_init|module_exit|__this_module|__ksymtab|register_|unregister_|proc_create|misc_register|copy_from_user|copy_to_user|commit_creds|prepare_kernel_cred|modprobe_path|core_pattern|ioctl|file_operations|seq_operations|n_tty_ops|tty_operations)(?:$|_)/;

/**
 * Static triage for Linux kernel artefacts: loadable modules (.ko), vmlinux ELF
 * images and bzImage/zImage kernels. Extracts `.modinfo`, kernel symbols,
 * suspicious strings and kernel hardening flags without loading code.
 */
export async function analyzeKernelArtifact(filePath: string): Promise<KernelArtifactReport> {
  const resolved = path.resolve(filePath);
  const rawBytes = await fs.readFile(resolved);
  const sha256 = crypto.createHash('sha256').update(rawBytes).digest('hex');
  const fileName = path.basename(resolved);

  const gz = tryGunzipBounded(rawBytes);
  const bytes = gz.data ?? rawBytes;
  const isElf = isElfBinary(new Uint8Array(bytes));
  const bz = isBzImage(bytes) || isBzImage(rawBytes);

  let modinfo: KernelModuleInfo = { depends: [], parms: [], alias: [], rawEntries: {} };
  let sections: KernelArtifactReport['sections'] = [];
  let symbolCount = 0;
  let machine: string | undefined;
  let format = 'raw';
  let kernelSymbols: string[] = [];
  let hardening: KernelArtifactReport['hardening'] = {
    nxStack: true,
    relro: 'unknown',
    canary: false,
    fortify: false,
    hasModuleLayout: false,
    hasKernelSignature: false,
  };
  const initFunctions = new Set<string>();
  const notes: string[] = [];

  if (isElf) {
    const analysis = analyzeElfBinaryComplete(new Uint8Array(bytes), fileName, sha256);
    const details = analysis.project.carteMeta?.elfDetails;
    machine = details?.machine;
    format = analysis.project.language || (details?.isElf64 ? 'ELF64' : 'ELF32');
    sections = (details?.sections ?? []).map((s) => ({
      name: s.name,
      size: s.size,
      executable: s.executable,
      writable: s.writable,
    }));
    symbolCount = details?.symbolCount ?? 0;
    if (details) {
      hardening = {
        nxStack: details.hasNxStack,
        relro: details.relro,
        canary: details.hasCanary,
        fortify: details.hasFortify,
        hasModuleLayout: sections.some((s) => s.name === '.modinfo' || s.name === '.gnu.linkonce.this_module'),
        hasKernelSignature: details.sections.some((s) => /^\.(module\.sig|notes)/.test(s.name)),
      };
    }
    const modinfoSec = details?.sections.find((s) => s.name === '.modinfo');
    if (modinfoSec && modinfoSec.size > 0 && modinfoSec.offset >= 0 && modinfoSec.offset < bytes.length) {
      modinfo = parseModinfo(bytes.subarray(modinfoSec.offset, Math.min(bytes.length, modinfoSec.offset + modinfoSec.size)));
    }
    const names = new Set<string>();
    for (const n of analysis.project.nodes) {
      const clean = n.name.replace(/@plt$/i, '');
      if (KERNEL_SYMBOL_RE.test(clean) || /^(init_module|cleanup_module|__this_module|module_layout)$/i.test(clean)) {
        names.add(clean);
      }
      if (/^(init_module|cleanup_module|module_init|.*_init|.*_exit)$/.test(clean)) initFunctions.add(clean);
    }
    kernelSymbols = [...names].slice(0, 120);
  }

  const allStrings = extractPrintableStrings(bytes, 4, 3000);
  if (kernelSymbols.length === 0) {
    for (const s of allStrings) {
      if (s.length > 96) continue;
      if (KERNEL_SYMBOL_RE.test(s) || /^(init_module|cleanup_module|__this_module)$/i.test(s)) {
        kernelSymbols.push(s as string);
        if (kernelSymbols.length >= 120) break;
      }
    }
  }

  const linuxBanner = allStrings.find((s) => /Linux version \d+\.\d+/.test(s));
  if (!isElf && !bz && linuxBanner) {
    format = 'vmlinux (raw/decompressed)';
  }
  if (bz) {
    format = 'Linux bzImage (x86 boot protocol)';
    notes.push('En-tête bzImage « HdrS » détecté : noyau compressé non décompressé dans cet analyseur (utilisez extract-vmlinux ou QEMU-system).');
  }
  if (gz.compressed && !gz.data) {
    notes.push('Flux gzip détecté mais décompression impossible ou dépassant la borne de 32 Mio.');
  }

  const kind: KernelArtifactReport['kind'] =
    sections.some((s) => s.name === '.modinfo') || modinfo.license || modinfo.vermagic || sections.some((s) => s.name === '.gnu.linkonce.this_module')
      ? 'kernel_module'
      : bz
        ? 'bzImage'
        : isElf || linuxBanner
          ? 'vmlinux'
          : 'unknown';

  const suspiciousStrings = allStrings
    .filter((s) =>
      /(commit_creds|prepare_kernel_cred|modprobe_path|core_pattern|copy_from_user|copy_to_user|__ksymtab|ioctl|seq_operations|n_tty_ops|unregister|request_module|call_usermodehelper|\/sbin\/modprobe|kallsyms|CONFIG_)/i.test(
        s,
      ),
    )
    .filter((s, i, arr) => arr.indexOf(s) === i)
    .slice(0, 60);

  const syscallHints: string[] = [];
  if (suspiciousStrings.some((s) => /copy_from_user/.test(s))) syscallHints.push('copy_from_user référencé (surface d’entrée utilisateur noyau).');
  if (suspiciousStrings.some((s) => /commit_creds|prepare_kernel_cred/.test(s))) syscallHints.push('Symboles de privilege escalation (commit_creds/prepare_kernel_cred) référencés.');
  if (suspiciousStrings.some((s) => /modprobe_path|call_usermodehelper/.test(s))) syscallHints.push('Chemin d’exécution usermode (modprobe_path/call_usermodehelper) détecté.');
  if (sections.some((s) => s.name === '.modinfo') || modinfo.vermagic) syscallHints.push('Module noyau chargeable : valider vermagic/version noyau avant chargement en VM.');
  if (kind === 'kernel_module' && modinfo.license && !/GPL/i.test(modinfo.license)) {
    notes.push(`Licence module « ${modinfo.license} » (non-GPL) : taint noyau attendu.`);
  }
  if (kind === 'unknown') notes.push('Signature ELF/bzImage non reconnue : artefact noyau non identifié.');
  if (kind === 'kernel_module' && !modinfo.vermagic) notes.push('Champ vermagic absent de .modinfo : chargement noyau probablement refusé.');

  const [qemuX86, qemuArm, qemuMisc] = await Promise.all([
    whichBinary('qemu-system-x86_64'),
    whichBinary('qemu-system-aarch64'),
    whichBinary('qemu-system-arm'),
  ]);
  const qemuBinary = qemuX86 || qemuArm || qemuMisc || undefined;

  return {
    artifactPath: resolved,
    fileName,
    sha256,
    sizeBytes: rawBytes.length,
    kind,
    format,
    machine,
    isElf,
    compressedKernel: gz.compressed,
    modinfo,
    sections,
    symbolCount,
    kernelSymbols,
    suspiciousStrings,
    initFunctions: [...initFunctions].slice(0, 40),
    syscallHints,
    hardening,
    qemuSystemAvailable: Boolean(qemuBinary),
    qemuBinary,
    notes,
  };
}

export interface QemuSystemRunResult {
  available: boolean;
  binary?: string;
  exitCode: number | null;
  signal: string | null;
  timedOut: boolean;
  stdout: string;
  stderr: string;
  durationMs: number;
  command: string[];
  note?: string;
}

export interface QemuSystemRunOptions {
  imagePath?: string;
  kernelPath?: string;
  initrdPath?: string;
  append?: string;
  machine?: string;
  cpu?: string;
  memoryMb?: number;
  display?: 'none' | 'nographic' | 'serial';
  timeoutMs?: number;
  extraArgs?: string[];
}

/**
 * Runs qemu-system-* in a bounded, headless, no-network configuration for kernel
 * boot/lab verification. Returns an honest `available: false` result when the
 * host/worker image lacks qemu-system.
 */
export async function runQemuSystemLocal(options: QemuSystemRunOptions): Promise<QemuSystemRunResult> {
  const start = Date.now();
  const binary = (await whichBinary('qemu-system-x86_64')) || (await whichBinary('qemu-system-aarch64'));
  if (!binary) {
    return {
      available: false,
      exitCode: null,
      signal: null,
      timedOut: false,
      stdout: '',
      stderr: '',
      durationMs: Date.now() - start,
      command: [],
      note: 'qemu-system absent de cet hôte : utilisez l’image worker dynamique (Dockerfile.dynamic) pour l’émulation noyau complète.',
    };
  }
  const imagePath = options.imagePath ? path.resolve(options.imagePath) : undefined;
  const kernelPath = options.kernelPath ? path.resolve(options.kernelPath) : undefined;
  if (!imagePath && !kernelPath) {
    throw new Error('runQemuSystemLocal requiert imagePath ou kernelPath.');
  }
  const memoryMb = Math.max(64, Math.min(options.memoryMb ?? 512, 4096));
  const timeoutMs = Math.max(1000, Math.min(options.timeoutMs ?? 20_000, 120_000));
  const args: string[] = [
    '-m',
    String(memoryMb),
    '-display',
    options.display === 'serial' ? 'none' : 'none',
    '-serial',
    'mon:stdio',
    '-monitor',
    'none',
    '-no-reboot',
    '-nic',
    'none',
  ];
  if (options.machine) args.push('-machine', options.machine);
  if (options.cpu) args.push('-cpu', options.cpu);
  if (kernelPath) {
    args.push('-kernel', kernelPath);
    if (options.append) args.push('-append', options.append);
  }
  if (options.initrdPath) args.push('-initrd', path.resolve(options.initrdPath));
  if (imagePath) args.push('-drive', `file=${imagePath},format=raw,if=virtio,readonly=on`);
  if (options.extraArgs) args.push(...options.extraArgs.map(String).slice(0, 32));

  const res = await new Promise<{ code: number | null; signal: string | null; stdout: string; stderr: string; timedOut: boolean }>(
    (resolve) => {
      const child = spawn(binary, args, {
        stdio: ['ignore', 'pipe', 'pipe'],
        env: { PATH: process.env.PATH || '/usr/bin:/bin', HOME: os.tmpdir(), LANG: 'C' },
      });
      let stdout = '';
      let stderr = '';
      let timedOut = false;
      let settled = false;
      const finish = (code: number | null, signal: string | null) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve({ code, signal, stdout, stderr, timedOut });
      };
      const timer = setTimeout(() => {
        timedOut = true;
        child.kill('SIGKILL');
      }, timeoutMs);
      child.stdout.on('data', (c: Buffer) => {
        if (stdout.length < 64 * 1024) stdout += c.toString('utf8');
      });
      child.stderr.on('data', (c: Buffer) => {
        if (stderr.length < 64 * 1024) stderr += c.toString('utf8');
      });
      child.on('error', (err) => {
        stderr = `${stderr}\n${err.message}`;
        finish(127, null);
      });
      child.on('close', (code, signal) => finish(code, signal));
    },
  );
  return {
    available: true,
    binary,
    exitCode: res.code,
    signal: res.signal,
    timedOut: res.timedOut,
    stdout: res.stdout.slice(-8000),
    stderr: res.stderr.slice(-8000),
    durationMs: Date.now() - start,
    command: [binary, ...args],
  };
}
