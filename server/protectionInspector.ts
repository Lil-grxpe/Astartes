import fs from 'node:fs/promises';
import path from 'node:path';
import { detectPackerSignature } from '../src/utils/binaryUnpacker.ts';
import { analyzeElfBinaryComplete, isElfBinary } from '../src/utils/elfAnalyzer.ts';
import { analyzePeBinaryComplete, computeShannonEntropy, isPeBinary } from '../src/utils/peAnalyzer.ts';

const ANTI_DEBUG_INDICATORS = [
  'ptrace',
  'IsDebuggerPresent',
  'CheckRemoteDebuggerPresent',
  'NtQueryInformationProcess',
  'OutputDebugString',
  '/proc/self/status',
  'TracerPid',
  'prctl',
  'sigaction',
  'INT 3',
  'anti_debug',
];

const LICENSE_AND_SIGNATURE_INDICATORS = [
  'license',
  'licence',
  'serial',
  'activation',
  'product_key',
  'productkey',
  'hwid',
  'trial',
  'expiration',
  'expired',
  'EVP_Verify',
  'RSA_verify',
  'ECDSA_verify',
  'crypto_sign_verify',
  'WinVerifyTrust',
  'CryptVerifySignature',
  'verify_signature',
  'check_license',
  'validate_key',
];

const WEAK_CRYPTO_INDICATORS = ['MD5_Init', 'MD5_Update', 'SHA1_Init', 'SHA1_Update', 'DES_ecb_encrypt', 'RC4'];

export interface ProtectionInspectionReport {
  mode: 'lightweight_readonly_detection';
  fileName: string;
  sizeBytes: number;
  overallEntropy: number;
  packerDetected: boolean;
  packerName: string | null;
  unpackableOffline: boolean;
  packerDetails: string;
  antiDebugIndicators: string[];
  licenseLogicIndicators: string[];
  weakCryptoIndicators: string[];
  auditFeasibility: 'direct' | 'needs_unpacking' | 'heavy_vm_external_dump';
  limitations: string[];
}

function findAsciiIndicators(bytes: Buffer, terms: string[]): string[] {
  const haystack = bytes.toString('latin1').toLowerCase();
  const hits: string[] = [];
  for (const term of terms) {
    if (haystack.includes(term.toLowerCase())) {
      hits.push(term);
    }
  }
  return hits;
}

/**
 * Lightweight, strictly READ-ONLY static inspection of packer, anti-debug,
 * weak-crypto, and license/signature-verification indicators (Method 6).
 *
 * Security scope: detection & feasibility assessment ONLY — does NOT provide
 * DRM circumvention, license bypasses, keygens, or binary patching.
 */
export async function inspectProtectionSurface(filePath: string): Promise<ProtectionInspectionReport> {
  const resolved = path.resolve(filePath);
  const fileName = path.basename(resolved);
  const bytes = await fs.readFile(resolved);
  const u8 = new Uint8Array(bytes);

  const packer = detectPackerSignature(u8);
  const sample = u8.subarray(0, Math.min(u8.length, 256 * 1024));
  const overallEntropy = Number(computeShannonEntropy(sample).toFixed(2));

  // Collect strings & imported symbol names lightly without executing anything
  const extraTokens: string[] = [];
  if (isElfBinary(u8)) {
    const elf = analyzeElfBinaryComplete(u8, fileName);
    for (const n of elf.project.nodes) extraTokens.push(n.name);
  } else if (isPeBinary(u8)) {
    const pe = analyzePeBinaryComplete(u8, fileName);
    for (const n of pe.project.nodes) extraTokens.push(n.name);
  }

  const scanBuf = extraTokens.length > 0
    ? Buffer.concat([bytes.subarray(0, Math.min(bytes.length, 2 * 1024 * 1024)), Buffer.from('\n' + extraTokens.join('\n'))])
    : bytes.subarray(0, Math.min(bytes.length, 2 * 1024 * 1024));

  const antiDebugIndicators = findAsciiIndicators(scanBuf, ANTI_DEBUG_INDICATORS);
  const licenseLogicIndicators = findAsciiIndicators(scanBuf, LICENSE_AND_SIGNATURE_INDICATORS);
  const weakCryptoIndicators = findAsciiIndicators(scanBuf, WEAK_CRYPTO_INDICATORS);

  let auditFeasibility: ProtectionInspectionReport['auditFeasibility'] = 'direct';
  if (packer.isPacked && !packer.unpackableOffline) {
    auditFeasibility = 'heavy_vm_external_dump';
  } else if (packer.isPacked || overallEntropy >= 7.3) {
    auditFeasibility = 'needs_unpacking';
  }

  return {
    mode: 'lightweight_readonly_detection',
    fileName,
    sizeBytes: bytes.length,
    overallEntropy,
    packerDetected: packer.isPacked,
    packerName: packer.packerName,
    unpackableOffline: packer.unpackableOffline,
    packerDetails: packer.details,
    antiDebugIndicators,
    licenseLogicIndicators,
    weakCryptoIndicators,
    auditFeasibility,
    limitations: [
      'Implémentation LÉGÈRE en lecture seule : détection statique des protections (packers/VM, anti-debug, crypto faible, indicateurs de validation de licence/signature) uniquement.',
      'Aucun bypass DRM, contournement de licence, keygen ni patch binaire n’est fourni ou supporté (hors périmètre bug bounty classique).',
    ],
  };
}
