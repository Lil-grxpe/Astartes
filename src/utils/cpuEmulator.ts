import { disassembleRange, decodeX86Instruction, type DecodedInstruction } from './x86Decoder';

export interface EmulatedApiResolution {
  hash: string;
  apiName: string;
  dll: string;
  algorithm: 'ror13' | 'djb2' | 'fnv1a' | 'sdbm' | 'crc32' | 'peb_iat';
}

export interface WrittenMemoryRegion {
  va: bigint;
  bytes: Uint8Array;
}

export interface FunctionEmulationResult {
  startVa: string;
  stepsExecuted: number;
  maxSteps: number;
  stopReason: 'ret' | 'step_limit' | 'end_of_code' | 'unsupported_halted';
  resolvedStrings: string[];
  resolvedApis: EmulatedApiResolution[];
  finalRegisters: Record<string, string>;
  executionLog: string[];
  writtenRegions?: Array<{ va: string; size: number }>;
  syscalls?: string[];
  stdout?: string;
  stderr?: string;
  exitCode?: number | null;
}

export interface LinuxElfEmulationResult {
  format: 'ELF32' | 'ELF64';
  machine: string;
  is64: boolean;
  entryVa: string;
  stepsExecuted: number;
  maxSteps: number;
  stopReason: 'exit' | 'ret' | 'step_limit' | 'halted' | 'unmapped' | 'unsupported_elf';
  exitCode: number | null;
  stdout: string;
  stderr: string;
  syscalls: string[];
  finalRegisters: Record<string, string>;
  executionLog: string[];
  mappedSegments: Array<{ va: string; size: number; fileSize: number }>;
  writtenRegions?: Array<{ va: string; size: number }>;
}

export interface PeStubEmulationResult {
  imageBase: bigint;
  entryVa: bigint;
  is64: boolean;
  oepVa: bigint | null;
  oepRva: number | null;
  stepsExecuted: number;
  stopReason: 'oep_jump' | 'ret' | 'step_limit' | 'halted';
  resolvedApis: EmulatedApiResolution[];
  writtenRegions: WrittenMemoryRegion[];
  totalWrittenBytes: number;
  executionLog: string[];
  readMappedSlice: (va: bigint, size: number) => Uint8Array;
  sections: Array<{
    name: string;
    virtualAddress: number;
    virtualSize: number;
    rawPointer: number;
    rawSize: number;
    characteristics: number;
  }>;
}

const KNOWN_WIN32_APIS: Array<{ dll: string; name: string }> = [
  // kernel32 / kernelbase
  { dll: 'kernel32.dll', name: 'LoadLibraryA' },
  { dll: 'kernel32.dll', name: 'LoadLibraryW' },
  { dll: 'kernel32.dll', name: 'LoadLibraryExA' },
  { dll: 'kernel32.dll', name: 'LoadLibraryExW' },
  { dll: 'kernel32.dll', name: 'FreeLibrary' },
  { dll: 'kernel32.dll', name: 'GetProcAddress' },
  { dll: 'kernel32.dll', name: 'GetModuleHandleA' },
  { dll: 'kernel32.dll', name: 'GetModuleHandleW' },
  { dll: 'kernel32.dll', name: 'GetModuleFileNameA' },
  { dll: 'kernel32.dll', name: 'GetModuleFileNameW' },
  { dll: 'kernel32.dll', name: 'VirtualAlloc' },
  { dll: 'kernel32.dll', name: 'VirtualAllocEx' },
  { dll: 'kernel32.dll', name: 'VirtualFree' },
  { dll: 'kernel32.dll', name: 'VirtualProtect' },
  { dll: 'kernel32.dll', name: 'VirtualProtectEx' },
  { dll: 'kernel32.dll', name: 'VirtualQuery' },
  { dll: 'kernel32.dll', name: 'HeapAlloc' },
  { dll: 'kernel32.dll', name: 'HeapCreate' },
  { dll: 'kernel32.dll', name: 'GetProcessHeap' },
  { dll: 'kernel32.dll', name: 'WriteProcessMemory' },
  { dll: 'kernel32.dll', name: 'ReadProcessMemory' },
  { dll: 'kernel32.dll', name: 'CreateRemoteThread' },
  { dll: 'kernel32.dll', name: 'CreateRemoteThreadEx' },
  { dll: 'kernel32.dll', name: 'QueueUserAPC' },
  { dll: 'kernel32.dll', name: 'CreateProcessA' },
  { dll: 'kernel32.dll', name: 'CreateProcessW' },
  { dll: 'kernel32.dll', name: 'CreateProcessInternalW' },
  { dll: 'kernel32.dll', name: 'WinExec' },
  { dll: 'kernel32.dll', name: 'OpenProcess' },
  { dll: 'kernel32.dll', name: 'OpenThread' },
  { dll: 'kernel32.dll', name: 'SuspendThread' },
  { dll: 'kernel32.dll', name: 'ResumeThread' },
  { dll: 'kernel32.dll', name: 'GetThreadContext' },
  { dll: 'kernel32.dll', name: 'SetThreadContext' },
  { dll: 'kernel32.dll', name: 'TerminateProcess' },
  { dll: 'kernel32.dll', name: 'CloseHandle' },
  { dll: 'kernel32.dll', name: 'CreateFileA' },
  { dll: 'kernel32.dll', name: 'CreateFileW' },
  { dll: 'kernel32.dll', name: 'WriteFile' },
  { dll: 'kernel32.dll', name: 'ReadFile' },
  { dll: 'kernel32.dll', name: 'DeleteFileA' },
  { dll: 'kernel32.dll', name: 'DeleteFileW' },
  { dll: 'kernel32.dll', name: 'CopyFileA' },
  { dll: 'kernel32.dll', name: 'CopyFileW' },
  { dll: 'kernel32.dll', name: 'MoveFileExW' },
  { dll: 'kernel32.dll', name: 'GetFileSize' },
  { dll: 'kernel32.dll', name: 'CreateFileMappingA' },
  { dll: 'kernel32.dll', name: 'MapViewOfFile' },
  { dll: 'kernel32.dll', name: 'UnmapViewOfFile' },
  { dll: 'kernel32.dll', name: 'FindFirstFileA' },
  { dll: 'kernel32.dll', name: 'FindFirstFileW' },
  { dll: 'kernel32.dll', name: 'FindNextFileW' },
  { dll: 'kernel32.dll', name: 'ExitProcess' },
  { dll: 'kernel32.dll', name: 'ExitThread' },
  { dll: 'kernel32.dll', name: 'Sleep' },
  { dll: 'kernel32.dll', name: 'GetTickCount' },
  { dll: 'kernel32.dll', name: 'GetTickCount64' },
  { dll: 'kernel32.dll', name: 'QueryPerformanceCounter' },
  { dll: 'kernel32.dll', name: 'IsDebuggerPresent' },
  { dll: 'kernel32.dll', name: 'CheckRemoteDebuggerPresent' },
  { dll: 'kernel32.dll', name: 'OutputDebugStringA' },
  { dll: 'kernel32.dll', name: 'GetTempPathA' },
  { dll: 'kernel32.dll', name: 'GetTempPathW' },
  { dll: 'kernel32.dll', name: 'GetSystemDirectoryA' },
  { dll: 'kernel32.dll', name: 'GetWindowsDirectoryA' },
  { dll: 'kernel32.dll', name: 'GetComputerNameA' },
  { dll: 'kernel32.dll', name: 'GetUserNameA' },
  { dll: 'kernel32.dll', name: 'CreateThread' },
  { dll: 'kernel32.dll', name: 'WaitForSingleObject' },
  { dll: 'kernel32.dll', name: 'WaitForMultipleObjects' },
  { dll: 'kernel32.dll', name: 'CreateMutexA' },
  { dll: 'kernel32.dll', name: 'OpenMutexA' },
  { dll: 'kernel32.dll', name: 'CreateEventA' },
  { dll: 'kernel32.dll', name: 'CreateNamedPipeA' },
  { dll: 'kernel32.dll', name: 'ConnectNamedPipe' },
  { dll: 'kernel32.dll', name: 'lstrlenA' },
  { dll: 'kernel32.dll', name: 'lstrcpyA' },
  { dll: 'kernel32.dll', name: 'ExpandEnvironmentStringsA' },
  { dll: 'kernel32.dll', name: 'GetCommandLineA' },
  { dll: 'kernel32.dll', name: 'GetCommandLineW' },
  { dll: 'kernel32.dll', name: 'AddVectoredExceptionHandler' },
  // ntdll
  { dll: 'ntdll.dll', name: 'NtAllocateVirtualMemory' },
  { dll: 'ntdll.dll', name: 'NtProtectVirtualMemory' },
  { dll: 'ntdll.dll', name: 'NtWriteVirtualMemory' },
  { dll: 'ntdll.dll', name: 'NtReadVirtualMemory' },
  { dll: 'ntdll.dll', name: 'NtCreateThreadEx' },
  { dll: 'ntdll.dll', name: 'NtCreateSection' },
  { dll: 'ntdll.dll', name: 'NtMapViewOfSection' },
  { dll: 'ntdll.dll', name: 'NtUnmapViewOfSection' },
  { dll: 'ntdll.dll', name: 'NtQuerySystemInformation' },
  { dll: 'ntdll.dll', name: 'NtQueryInformationProcess' },
  { dll: 'ntdll.dll', name: 'NtSetInformationThread' },
  { dll: 'ntdll.dll', name: 'NtDelayExecution' },
  { dll: 'ntdll.dll', name: 'NtResumeThread' },
  { dll: 'ntdll.dll', name: 'NtGetContextThread' },
  { dll: 'ntdll.dll', name: 'NtSetContextThread' },
  { dll: 'ntdll.dll', name: 'NtClose' },
  { dll: 'ntdll.dll', name: 'LdrLoadDll' },
  { dll: 'ntdll.dll', name: 'LdrGetProcedureAddress' },
  { dll: 'ntdll.dll', name: 'RtlDecompressBuffer' },
  { dll: 'ntdll.dll', name: 'RtlMoveMemory' },
  { dll: 'ntdll.dll', name: 'RtlZeroMemory' },
  { dll: 'ntdll.dll', name: 'EtwEventWrite' },
  // ws2_32 / wininet / winhttp / urlmon / dnsapi
  { dll: 'ws2_32.dll', name: 'WSAStartup' },
  { dll: 'ws2_32.dll', name: 'WSACleanup' },
  { dll: 'ws2_32.dll', name: 'WSASocketA' },
  { dll: 'ws2_32.dll', name: 'WSASocketW' },
  { dll: 'ws2_32.dll', name: 'socket' },
  { dll: 'ws2_32.dll', name: 'connect' },
  { dll: 'ws2_32.dll', name: 'bind' },
  { dll: 'ws2_32.dll', name: 'listen' },
  { dll: 'ws2_32.dll', name: 'accept' },
  { dll: 'ws2_32.dll', name: 'send' },
  { dll: 'ws2_32.dll', name: 'recv' },
  { dll: 'ws2_32.dll', name: 'sendto' },
  { dll: 'ws2_32.dll', name: 'recvfrom' },
  { dll: 'ws2_32.dll', name: 'closesocket' },
  { dll: 'ws2_32.dll', name: 'gethostbyname' },
  { dll: 'ws2_32.dll', name: 'getaddrinfo' },
  { dll: 'ws2_32.dll', name: 'inet_addr' },
  { dll: 'ws2_32.dll', name: 'htons' },
  { dll: 'wininet.dll', name: 'InternetOpenA' },
  { dll: 'wininet.dll', name: 'InternetOpenW' },
  { dll: 'wininet.dll', name: 'InternetOpenUrlA' },
  { dll: 'wininet.dll', name: 'InternetConnectA' },
  { dll: 'wininet.dll', name: 'HttpOpenRequestA' },
  { dll: 'wininet.dll', name: 'HttpSendRequestA' },
  { dll: 'wininet.dll', name: 'HttpQueryInfoA' },
  { dll: 'wininet.dll', name: 'InternetReadFile' },
  { dll: 'wininet.dll', name: 'InternetSetOptionA' },
  { dll: 'wininet.dll', name: 'InternetCloseHandle' },
  { dll: 'winhttp.dll', name: 'WinHttpOpen' },
  { dll: 'winhttp.dll', name: 'WinHttpConnect' },
  { dll: 'winhttp.dll', name: 'WinHttpOpenRequest' },
  { dll: 'winhttp.dll', name: 'WinHttpSendRequest' },
  { dll: 'winhttp.dll', name: 'WinHttpReceiveResponse' },
  { dll: 'winhttp.dll', name: 'WinHttpReadData' },
  { dll: 'urlmon.dll', name: 'URLDownloadToFileA' },
  { dll: 'urlmon.dll', name: 'URLDownloadToFileW' },
  // advapi32 / bcrypt / crypt32
  { dll: 'advapi32.dll', name: 'RegOpenKeyExA' },
  { dll: 'advapi32.dll', name: 'RegOpenKeyExW' },
  { dll: 'advapi32.dll', name: 'RegCreateKeyExA' },
  { dll: 'advapi32.dll', name: 'RegSetValueExA' },
  { dll: 'advapi32.dll', name: 'RegSetValueExW' },
  { dll: 'advapi32.dll', name: 'RegQueryValueExA' },
  { dll: 'advapi32.dll', name: 'RegCloseKey' },
  { dll: 'advapi32.dll', name: 'OpenProcessToken' },
  { dll: 'advapi32.dll', name: 'LookupPrivilegeValueA' },
  { dll: 'advapi32.dll', name: 'AdjustTokenPrivileges' },
  { dll: 'advapi32.dll', name: 'OpenSCManagerA' },
  { dll: 'advapi32.dll', name: 'CreateServiceA' },
  { dll: 'advapi32.dll', name: 'StartServiceA' },
  { dll: 'advapi32.dll', name: 'CryptAcquireContextA' },
  { dll: 'advapi32.dll', name: 'CryptCreateHash' },
  { dll: 'advapi32.dll', name: 'CryptHashData' },
  { dll: 'advapi32.dll', name: 'CryptDeriveKey' },
  { dll: 'advapi32.dll', name: 'CryptDecrypt' },
  { dll: 'advapi32.dll', name: 'CryptEncrypt' },
  { dll: 'bcrypt.dll', name: 'BCryptOpenAlgorithmProvider' },
  { dll: 'bcrypt.dll', name: 'BCryptDecrypt' },
  { dll: 'bcrypt.dll', name: 'BCryptEncrypt' },
  { dll: 'crypt32.dll', name: 'CryptStringToBinaryA' },
  { dll: 'crypt32.dll', name: 'CryptUnprotectData' },
  // shell32 / user32 / gdi32 / ole32
  { dll: 'shell32.dll', name: 'ShellExecuteA' },
  { dll: 'shell32.dll', name: 'ShellExecuteW' },
  { dll: 'shell32.dll', name: 'ShellExecuteExA' },
  { dll: 'shell32.dll', name: 'SHGetFolderPathA' },
  { dll: 'user32.dll', name: 'MessageBoxA' },
  { dll: 'user32.dll', name: 'MessageBoxW' },
  { dll: 'user32.dll', name: 'GetAsyncKeyState' },
  { dll: 'user32.dll', name: 'SetWindowsHookExA' },
  { dll: 'user32.dll', name: 'GetClipboardData' },
  { dll: 'user32.dll', name: 'FindWindowA' },
  { dll: 'user32.dll', name: 'EnumWindows' },
  { dll: 'user32.dll', name: 'ShowWindow' },
  { dll: 'ole32.dll', name: 'CoInitializeEx' },
  { dll: 'ole32.dll', name: 'CoCreateInstance' },
];

export function computeRor13Hash(name: string): number {
  let h = 0;
  for (let i = 0; i < name.length; i++) {
    h = (((h >>> 13) | (h << 19)) >>> 0) + name.charCodeAt(i);
    h = h >>> 0;
  }
  return h;
}

export function computeDjb2Hash(name: string): number {
  let h = 5381;
  for (let i = 0; i < name.length; i++) {
    h = (Math.imul(h, 33) + name.charCodeAt(i)) >>> 0;
  }
  return h;
}

export function computeFnv1aHash(name: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < name.length; i++) {
    h = Math.imul(h ^ name.charCodeAt(i), 0x01000193) >>> 0;
  }
  return h;
}

export function computeSdbmHash(name: string): number {
  let h = 0;
  for (let i = 0; i < name.length; i++) {
    h = (name.charCodeAt(i) + (h << 6) + (h << 16) - h) >>> 0;
  }
  return h;
}

export function computeCrc32Hash(name: string): number {
  let crc = 0xffffffff;
  for (let i = 0; i < name.length; i++) {
    crc ^= name.charCodeAt(i);
    for (let j = 0; j < 8; j++) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

const API_HASH_TABLE = (() => {
  const map = new Map<number, EmulatedApiResolution>();
  for (const api of KNOWN_WIN32_APIS) {
    const ror = computeRor13Hash(api.name);
    map.set(ror, {
      hash: `0x${ror.toString(16)}`,
      apiName: api.name,
      dll: api.dll,
      algorithm: 'ror13',
    });
    const djb = computeDjb2Hash(api.name);
    if (!map.has(djb)) {
      map.set(djb, {
        hash: `0x${djb.toString(16)}`,
        apiName: api.name,
        dll: api.dll,
        algorithm: 'djb2',
      });
    }
    const fnv = computeFnv1aHash(api.name);
    if (!map.has(fnv)) {
      map.set(fnv, {
        hash: `0x${fnv.toString(16)}`,
        apiName: api.name,
        dll: api.dll,
        algorithm: 'fnv1a',
      });
    }
    const sdbm = computeSdbmHash(api.name);
    if (!map.has(sdbm)) {
      map.set(sdbm, {
        hash: `0x${sdbm.toString(16)}`,
        apiName: api.name,
        dll: api.dll,
        algorithm: 'sdbm',
      });
    }
    const crc = computeCrc32Hash(api.name);
    if (!map.has(crc)) {
      map.set(crc, {
        hash: `0x${crc.toString(16)}`,
        apiName: api.name,
        dll: api.dll,
        algorithm: 'crc32',
      });
    }
  }
  return map;
})();

/**
 * Reconstructs contiguous machine bytes from a Jedi disassembly listing (`0xaddr  b0 b1 ... mnemonic`).
 */
export function extractMachineBytesFromDisassembly(listing: string): {
  bytes: Uint8Array;
  startVa: bigint;
  is64: boolean;
} {
  const byteChunks: number[] = [];
  let startVa = 0x1000n;
  let foundStart = false;
  let is64 = false;

  const lines = listing.split(/\r?\n/);
  for (const line of lines) {
    const m = /^\s*0x([0-9a-f]+)\s+((?:[0-9a-f]{2}\s+)+)/i.exec(line);
    if (!m) continue;
    if (!foundStart) {
      startVa = BigInt(`0x${m[1]}`);
      foundStart = true;
    }
    if (/\b(rax|rbx|rcx|rdx|rsi|rdi|rbp|rsp|r8|r9|r10|r11|r12|r13|r14|r15|rip)\b/i.test(line)) {
      is64 = true;
    }
    const hexTokens = m[2].trim().split(/\s+/);
    for (const h of hexTokens) {
      const val = parseInt(h, 16);
      if (!Number.isNaN(val)) byteChunks.push(val & 0xff);
    }
  }

  return {
    bytes: Uint8Array.from(byteChunks),
    startVa,
    is64,
  };
}

type GprName =
  | 'rax'
  | 'rcx'
  | 'rdx'
  | 'rbx'
  | 'rsp'
  | 'rbp'
  | 'rsi'
  | 'rdi'
  | 'r8'
  | 'r9'
  | 'r10'
  | 'r11'
  | 'r12'
  | 'r13'
  | 'r14'
  | 'r15';

interface RegSpec {
  base: GprName;
  width: 8 | 16 | 32 | 64;
  shiftBits: 0 | 8;
}

const REG_TABLE: Record<string, RegSpec> = {
  rax: { base: 'rax', width: 64, shiftBits: 0 },
  eax: { base: 'rax', width: 32, shiftBits: 0 },
  ax: { base: 'rax', width: 16, shiftBits: 0 },
  al: { base: 'rax', width: 8, shiftBits: 0 },
  ah: { base: 'rax', width: 8, shiftBits: 8 },
  rcx: { base: 'rcx', width: 64, shiftBits: 0 },
  ecx: { base: 'rcx', width: 32, shiftBits: 0 },
  cx: { base: 'rcx', width: 16, shiftBits: 0 },
  cl: { base: 'rcx', width: 8, shiftBits: 0 },
  ch: { base: 'rcx', width: 8, shiftBits: 8 },
  rdx: { base: 'rdx', width: 64, shiftBits: 0 },
  edx: { base: 'rdx', width: 32, shiftBits: 0 },
  dx: { base: 'rdx', width: 16, shiftBits: 0 },
  dl: { base: 'rdx', width: 8, shiftBits: 0 },
  dh: { base: 'rdx', width: 8, shiftBits: 8 },
  rbx: { base: 'rbx', width: 64, shiftBits: 0 },
  ebx: { base: 'rbx', width: 32, shiftBits: 0 },
  bx: { base: 'rbx', width: 16, shiftBits: 0 },
  bl: { base: 'rbx', width: 8, shiftBits: 0 },
  bh: { base: 'rbx', width: 8, shiftBits: 8 },
  rsp: { base: 'rsp', width: 64, shiftBits: 0 },
  esp: { base: 'rsp', width: 32, shiftBits: 0 },
  sp: { base: 'rsp', width: 16, shiftBits: 0 },
  spl: { base: 'rsp', width: 8, shiftBits: 0 },
  rbp: { base: 'rbp', width: 64, shiftBits: 0 },
  ebp: { base: 'rbp', width: 32, shiftBits: 0 },
  bp: { base: 'rbp', width: 16, shiftBits: 0 },
  bpl: { base: 'rbp', width: 8, shiftBits: 0 },
  rsi: { base: 'rsi', width: 64, shiftBits: 0 },
  esi: { base: 'rsi', width: 32, shiftBits: 0 },
  si: { base: 'rsi', width: 16, shiftBits: 0 },
  sil: { base: 'rsi', width: 8, shiftBits: 0 },
  rdi: { base: 'rdi', width: 64, shiftBits: 0 },
  edi: { base: 'rdi', width: 32, shiftBits: 0 },
  di: { base: 'rdi', width: 16, shiftBits: 0 },
  dil: { base: 'rdi', width: 8, shiftBits: 0 },
  r8: { base: 'r8', width: 64, shiftBits: 0 },
  r8d: { base: 'r8', width: 32, shiftBits: 0 },
  r8w: { base: 'r8', width: 16, shiftBits: 0 },
  r8b: { base: 'r8', width: 8, shiftBits: 0 },
  r9: { base: 'r9', width: 64, shiftBits: 0 },
  r9d: { base: 'r9', width: 32, shiftBits: 0 },
  r9w: { base: 'r9', width: 16, shiftBits: 0 },
  r9b: { base: 'r9', width: 8, shiftBits: 0 },
  r10: { base: 'r10', width: 64, shiftBits: 0 },
  r10d: { base: 'r10', width: 32, shiftBits: 0 },
  r10w: { base: 'r10', width: 16, shiftBits: 0 },
  r10b: { base: 'r10', width: 8, shiftBits: 0 },
  r11: { base: 'r11', width: 64, shiftBits: 0 },
  r11d: { base: 'r11', width: 32, shiftBits: 0 },
  r11w: { base: 'r11', width: 16, shiftBits: 0 },
  r11b: { base: 'r11', width: 8, shiftBits: 0 },
  r12: { base: 'r12', width: 64, shiftBits: 0 },
  r12d: { base: 'r12', width: 32, shiftBits: 0 },
  r12w: { base: 'r12', width: 16, shiftBits: 0 },
  r12b: { base: 'r12', width: 8, shiftBits: 0 },
  r13: { base: 'r13', width: 64, shiftBits: 0 },
  r13d: { base: 'r13', width: 32, shiftBits: 0 },
  r13w: { base: 'r13', width: 16, shiftBits: 0 },
  r13b: { base: 'r13', width: 8, shiftBits: 0 },
  r14: { base: 'r14', width: 64, shiftBits: 0 },
  r14d: { base: 'r14', width: 32, shiftBits: 0 },
  r14w: { base: 'r14', width: 16, shiftBits: 0 },
  r14b: { base: 'r14', width: 8, shiftBits: 0 },
  r15: { base: 'r15', width: 64, shiftBits: 0 },
  r15d: { base: 'r15', width: 32, shiftBits: 0 },
  r15w: { base: 'r15', width: 16, shiftBits: 0 },
  r15b: { base: 'r15', width: 8, shiftBits: 0 },
};

const ALL_GPRS: GprName[] = [
  'rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi',
  'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15',
];

function parseHexOrDec(token: string): bigint | null {
  const t = token.trim().replace(/^short\s+/i, '');
  try {
    if (t.startsWith('-0x')) return -BigInt(t.slice(1));
    if (t.startsWith('0x')) return BigInt(t);
    if (/^-?[0-9]+$/.test(t)) return BigInt(t);
  } catch {
    return null;
  }
  return null;
}

function scanPrintableAsciiRuns(buf: Uint8Array): string[] {
  const found = new Set<string>();
  let curr = '';
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i];
    if (b >= 0x20 && b <= 0x7e) {
      curr += String.fromCharCode(b);
    } else {
      if (curr.length >= 4 && !/^(.)\1+$/.test(curr)) {
        found.add(curr.trim());
      }
      curr = '';
    }
  }
  if (curr.length >= 4 && !/^(.)\1+$/.test(curr)) {
    found.add(curr.trim());
  }
  return [...found];
}

const PAGE_SIZE = 4096;
const PAGE_MASK = ~0xfffn;

/**
 * Sparse 4 KB paged virtual-memory controller supporting full 32-bit / 64-bit address spaces,
 * page mapping tracking, dirty write-range recording (for dynamic unpackers & self-modifying stubs),
 * and instruction cache invalidation.
 */
class PagedVirtualMemory {
  private pages = new Map<bigint, Uint8Array>();
  private dirtyBounds = new Map<bigint, { min: number; max: number }>();
  private mappedPages = new Set<bigint>();
  public dirtyAddrSet = new Set<bigint>();
  private addrMask: bigint;
  private maxPages: number;
  public totalWrittenBytes = 0;

  constructor(is64: boolean, maxPages = 16384) {
    this.addrMask = is64 ? 0xffffffffffffffffn : 0xffffffffn;
    this.maxPages = maxPages;
  }

  private norm(va: bigint): bigint {
    return va & this.addrMask;
  }

  private ensurePage(pageVa: bigint, markMapped = true): Uint8Array | null {
    let page = this.pages.get(pageVa);
    if (!page) {
      if (this.pages.size >= this.maxPages) return null;
      page = new Uint8Array(PAGE_SIZE);
      this.pages.set(pageVa, page);
    }
    if (markMapped) this.mappedPages.add(pageVa);
    return page;
  }

  public isMapped(va: bigint): boolean {
    const p = this.norm(va) & PAGE_MASK;
    return this.mappedPages.has(p);
  }

  public isAddressDirty(va: bigint): boolean {
    const a = this.norm(va);
    const p = a & PAGE_MASK;
    const b = this.dirtyBounds.get(p);
    if (!b) return false;
    const off = Number(a & 0xfffn);
    return off >= b.min && off <= b.max;
  }

  public readU8(va: bigint): number {
    const a = this.norm(va);
    const p = this.pages.get(a & PAGE_MASK);
    return p ? p[Number(a & 0xfffn)] : 0;
  }

  public writeU8(va: bigint, val: number, trackDirty = true) {
    const a = this.norm(va);
    const pVa = a & PAGE_MASK;
    const p = this.ensurePage(pVa, true);
    if (!p) return;
    const off = Number(a & 0xfffn);
    p[off] = val & 0xff;
    if (trackDirty) {
      this.totalWrittenBytes++;
      this.dirtyAddrSet.add(a);
      const b = this.dirtyBounds.get(pVa);
      if (!b) {
        this.dirtyBounds.set(pVa, { min: off, max: off });
      } else {
        if (off < b.min) b.min = off;
        if (off > b.max) b.max = off;
      }
    }
  }

  public readInt(va: bigint, width: 8 | 16 | 32 | 64): bigint {
    if (width === 8) return BigInt(this.readU8(va));
    let out = 0n;
    const nBytes = width >>> 3;
    for (let i = 0; i < nBytes; i++) {
      out |= BigInt(this.readU8(va + BigInt(i))) << BigInt(i * 8);
    }
    return out;
  }

  public writeInt(va: bigint, width: 8 | 16 | 32 | 64, val: bigint, trackDirty = true) {
    const nBytes = width >>> 3;
    let v = val;
    for (let i = 0; i < nBytes; i++) {
      this.writeU8(va + BigInt(i), Number(v & 0xffn), trackDirty);
      v >>= 8n;
    }
  }

  public writeBytes(va: bigint, data: Uint8Array, trackDirty = false) {
    for (let i = 0; i < data.length; i++) {
      this.writeU8(va + BigInt(i), data[i], trackDirty);
    }
  }

  public writeCString(va: bigint, str: string, trackDirty = false) {
    for (let i = 0; i < str.length; i++) {
      this.writeU8(va + BigInt(i), str.charCodeAt(i) & 0xff, trackDirty);
    }
    this.writeU8(va + BigInt(str.length), 0, trackDirty);
  }

  public writeUtf16String(va: bigint, str: string, trackDirty = false) {
    for (let i = 0; i < str.length; i++) {
      const code = str.charCodeAt(i);
      this.writeU8(va + BigInt(i * 2), code & 0xff, trackDirty);
      this.writeU8(va + BigInt(i * 2 + 1), (code >> 8) & 0xff, trackDirty);
    }
    this.writeInt(va + BigInt(str.length * 2), 16, 0n, trackDirty);
  }

  public readBytes(va: bigint, length: number): Uint8Array {
    const out = new Uint8Array(length);
    for (let i = 0; i < length; i++) {
      out[i] = this.readU8(va + BigInt(i));
    }
    return out;
  }

  public readCString(va: bigint, maxLen = 260): string {
    if (va === 0n) return '';
    let out = '';
    for (let i = 0; i < maxLen; i++) {
      const c = this.readU8(va + BigInt(i));
      if (c === 0) break;
      if (c >= 0x20 && c <= 0x7e) out += String.fromCharCode(c);
    }
    return out;
  }

  public readUtf16String(va: bigint, maxChars = 130): string {
    if (va === 0n) return '';
    let out = '';
    for (let i = 0; i < maxChars; i++) {
      const c = Number(this.readInt(va + BigInt(i * 2), 16));
      if (c === 0) break;
      if (c >= 0x20 && c <= 0x7e) out += String.fromCharCode(c);
    }
    return out;
  }

  public getWrittenRegions(excludeStackMin?: bigint, excludeStackMax?: bigint): WrittenMemoryRegion[] {
    const sortedPages = [...this.dirtyBounds.entries()].sort((a, b) =>
      a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0
    );
    const regions: WrittenMemoryRegion[] = [];
    for (const [pageVa, bounds] of sortedPages) {
      if (
        excludeStackMin !== undefined &&
        excludeStackMax !== undefined &&
        pageVa >= excludeStackMin &&
        pageVa < excludeStackMax
      ) {
        continue;
      }
      const startVa = pageVa + BigInt(bounds.min);
      const size = bounds.max - bounds.min + 1;
      const bytes = this.readBytes(startVa, size);
      const last = regions[regions.length - 1];
      if (last && last.va + BigInt(last.bytes.length) === startVa) {
        const merged = new Uint8Array(last.bytes.length + bytes.length);
        merged.set(last.bytes, 0);
        merged.set(bytes, last.bytes.length);
        last.bytes = merged;
      } else {
        regions.push({ va: startVa, bytes });
      }
    }
    return regions;
  }

  public collectDirtyStrings(excludeStackMin?: bigint, excludeStackMax?: bigint): string[] {
    const found = new Set<string>();
    for (const [pageVa, page] of this.pages.entries()) {
      const bounds = this.dirtyBounds.get(pageVa);
      if (!bounds) continue;
      if (
        excludeStackMin !== undefined &&
        excludeStackMax !== undefined &&
        pageVa >= excludeStackMin &&
        pageVa < excludeStackMax
      ) {
        // Also scan stack for inline stack-strings!
      }
      const slice = page.subarray(bounds.min, bounds.max + 1);
      for (const s of scanPrintableAsciiRuns(slice)) {
        found.add(s);
      }
    }
    return [...found].slice(0, 64);
  }
}

const I386_TO_X64_SYSCALL: Record<number, number> = {
  1: 60, // exit
  3: 0, // read
  4: 1, // write
  5: 2, // open
  6: 3, // close
  19: 8, // lseek
  20: 39, // getpid
  24: 102, // getuid
  33: 21, // access
  45: 12, // brk
  47: 104, // getgid
  49: 107, // geteuid
  50: 108, // getegid
  54: 16, // ioctl
  90: 9, // old_mmap
  91: 11, // munmap
  125: 10, // mprotect
  146: 20, // writev
  106: 4, // stat
  107: 6, // lstat
  108: 5, // fstat
  122: 63, // uname
  183: 79, // getcwd
  192: 9, // mmap2
  196: 6, // lstat64
  224: 186, // gettid
  252: 231, // exit_group
  295: 257, // openat
  355: 318, // getrandom
};

interface SyntheticApiEntry {
  stubVa: bigint;
  dll: string;
  name: string;
}

class X86CpuEngine {
  public is64: boolean;
  public ptrWidth: 32 | 64;
  public mem: PagedVirtualMemory;
  public regs = new Map<GprName, bigint>();
  public ip = 0n;
  public cf = false;
  public pf = false;
  public af = false;
  public zf = false;
  public sf = false;
  public of = false;
  public df = false;

  public fsBase: bigint;
  public gsBase: bigint;
  public heapCursor: bigint;
  public heapLimit: bigint;
  public stackMin: bigint;
  public stackMax: bigint;
  public tscCounter = 0x1000000n;

  public resolvedApisMap = new Map<string, EmulatedApiResolution>();
  public executionLog: string[] = [];
  public syscalls: string[] = [];
  public linuxStdin: Uint8Array = new Uint8Array(0);
  public linuxStdinPos = 0;
  public linuxStdout = '';
  public linuxStderr = '';
  public linuxOutputTruncated = false;
  private static readonly MAX_LINUX_IO_BYTES = 1024 * 1024;
  private appendLinuxOutput(fd: 1 | 2, bytes: Uint8Array): number {
    const current = fd === 1 ? this.linuxStdout : this.linuxStderr;
    const remaining = X86CpuEngine.MAX_LINUX_IO_BYTES - current.length;
    if (remaining <= 0) {
      this.linuxOutputTruncated = true;
      return bytes.length;
    }
    const text = Buffer.from(bytes).toString('utf8');
    if (text.length <= remaining) {
      if (fd === 1) this.linuxStdout += text;
      else this.linuxStderr += text;
    } else {
      const marker = '\n[output truncated]';
      const slice = text.slice(0, Math.max(0, remaining - marker.length)) + marker;
      if (fd === 1) this.linuxStdout += slice;
      else this.linuxStderr += slice;
      this.linuxOutputTruncated = true;
    }
    return bytes.length;
  }
  public linuxExitCode: number | null = null;
  public linuxFiles: Map<string, Uint8Array> = new Map();
  public linuxFds = new Map<number, { data: Uint8Array; pos: number; path: string }>();
  public linuxNextFd = 3;
  public linuxBrk = 0n;
  public linuxBrkStart = 0n;
  public apiByStubVa = new Map<bigint, SyntheticApiEntry>();
  public nextStubVa: bigint;
  private modByHandle = new Map<bigint, { dll: string; exports: Map<string, bigint> }>();

  constructor(is64: boolean, seedHeapBase?: bigint, seedStackTop?: bigint) {
    this.is64 = is64;
    this.ptrWidth = is64 ? 64 : 32;
    this.mem = new PagedVirtualMemory(is64);
    for (const r of ALL_GPRS) this.regs.set(r, 0n);

    this.stackMax = seedStackTop ?? (is64 ? 0x00007ffffff00000n : 0x00200000n);
    this.stackMin = this.stackMax - 0x40000n;
    const initialSp = this.stackMax - 0x8000n;
    this.regs.set('rsp', initialSp);
    this.regs.set('rbp', initialSp);

    this.heapCursor = seedHeapBase ?? (is64 ? 0x0000000020000000n : 0x10000000n);
    this.heapLimit = this.heapCursor + 0x10000000n;
    this.fsBase = is64 ? 0x00007ffff0000000n : 0x7ffde000n;
    this.gsBase = is64 ? 0x00007ffff0000000n : 0x7ffdf000n;
    this.nextStubVa = is64 ? 0x00007ff800001000n : 0x7fff0000n;
  }

  public maskWidth(val: bigint, width: 8 | 16 | 32 | 64): bigint {
    return BigInt.asUintN(width, val);
  }

  public signWidth(val: bigint, width: 8 | 16 | 32 | 64): bigint {
    return BigInt.asIntN(width, val);
  }

  public readReg(name: string): bigint {
    const spec = REG_TABLE[name.trim().toLowerCase()];
    if (!spec) return 0n;
    const full = this.regs.get(spec.base) ?? 0n;
    const shifted = spec.shiftBits ? full >> BigInt(spec.shiftBits) : full;
    return this.maskWidth(shifted, spec.width);
  }

  public writeReg(name: string, val: bigint) {
    const spec = REG_TABLE[name.trim().toLowerCase()];
    if (!spec) return;
    const cur = this.regs.get(spec.base) ?? 0n;
    let next = cur;
    if (spec.width === 64) {
      next = BigInt.asUintN(64, val);
    } else if (spec.width === 32) {
      // x86-64 architectural rule: writing 32-bit GPR zero-extends to 64-bit
      next = BigInt.asUintN(32, val);
    } else if (spec.width === 16) {
      next = (cur & ~0xffffn) | (val & 0xffffn);
    } else if (spec.shiftBits === 8) {
      next = (cur & ~0xff00n) | ((val & 0xffn) << 8n);
    } else {
      next = (cur & ~0xffn) | (val & 0xffn);
    }
    this.regs.set(spec.base, BigInt.asUintN(this.ptrWidth, next));
  }

  public checkApiHash(val: bigint) {
    const u32 = Number(val & 0xffffffffn) >>> 0;
    const hit = API_HASH_TABLE.get(u32);
    if (hit) {
      this.resolvedApisMap.set(`${hit.algorithm}:${hit.apiName}`, hit);
    }
  }

  public recordWinApiResolution(dll: string, apiName: string) {
    this.resolvedApisMap.set(`peb_iat:${apiName}`, {
      hash: 'IAT/PEB',
      apiName,
      dll,
      algorithm: 'peb_iat',
    });
  }

  public allocSyntheticStub(dll: string, name: string): bigint {
    const existingMod = [...this.modByHandle.values()].find(
      (m) => m.dll.toLowerCase() === dll.toLowerCase()
    );
    const hit = existingMod?.exports.get(name);
    if (hit !== undefined) return hit;

    const va = this.nextStubVa;
    this.nextStubVa += 16n;
    this.mem.writeU8(va, 0xc3, false); // RET byte in RAM as sentinel
    this.apiByStubVa.set(va, { stubVa: va, dll, name });
    return va;
  }

  /**
   * Constructs realistic Win32 TEB -> PEB -> PEB_LDR_DATA + synthetic kernel32.dll, ntdll.dll,
   * user32.dll, advapi32.dll, ws2_32.dll PE export directories in virtual RAM so PEB-walking shellcode & packers work.
   */
  public setupWin32PebAndModules(imageBase: bigint, imageName = 'target.exe') {
    const ptrBytes = this.is64 ? 8 : 4;
    const tebVa = this.is64 ? this.gsBase : this.fsBase;
    const pebVa = tebVa + 0x2000n;
    const ldrVa = pebVa + 0x400n;

    // TEB self + SEH + PEB pointer
    this.mem.writeInt(tebVa + 0x00n, this.ptrWidth, 0xffffffffn, false);
    this.mem.writeInt(tebVa + (this.is64 ? 0x30n : 0x18n), this.ptrWidth, tebVa, false);
    this.mem.writeInt(tebVa + (this.is64 ? 0x60n : 0x30n), this.ptrWidth, pebVa, false);

    // PEB fields: BeingDebugged=0, ImageBaseAddress, Ldr
    this.mem.writeU8(pebVa + 0x02n, 0, false);
    this.mem.writeInt(pebVa + (this.is64 ? 0x10n : 0x08n), this.ptrWidth, imageBase, false);
    this.mem.writeInt(pebVa + (this.is64 ? 0x18n : 0x0cn), this.ptrWidth, ldrVa, false);

    // Build synthetic system DLL images in memory with genuine PE Export Directories
    const dllSpecs: Array<{ dll: string; base: bigint; apis: string[] }> = [
      {
        dll: 'ntdll.dll',
        base: this.is64 ? 0x7ff910000000n : 0x77000000n,
        apis: KNOWN_WIN32_APIS.filter((a) => a.dll === 'ntdll.dll').map((a) => a.name),
      },
      {
        dll: 'kernel32.dll',
        base: this.is64 ? 0x7ff920000000n : 0x76000000n,
        apis: KNOWN_WIN32_APIS.filter((a) => a.dll === 'kernel32.dll').map((a) => a.name),
      },
      {
        dll: 'user32.dll',
        base: this.is64 ? 0x7ff930000000n : 0x75000000n,
        apis: KNOWN_WIN32_APIS.filter((a) => a.dll === 'user32.dll').map((a) => a.name),
      },
      {
        dll: 'advapi32.dll',
        base: this.is64 ? 0x7ff940000000n : 0x74000000n,
        apis: KNOWN_WIN32_APIS.filter((a) => a.dll === 'advapi32.dll').map((a) => a.name),
      },
      {
        dll: 'ws2_32.dll',
        base: this.is64 ? 0x7ff950000000n : 0x73000000n,
        apis: KNOWN_WIN32_APIS.filter((a) => a.dll === 'ws2_32.dll').map((a) => a.name),
      },
    ];

    interface LdrModule {
      entryVa: bigint;
      dllBase: bigint;
      dllName: string;
    }
    const ldrModules: LdrModule[] = [
      { entryVa: ldrVa + 0x100n, dllBase: imageBase, dllName: imageName },
    ];

    for (let idx = 0; idx < dllSpecs.length; idx++) {
      const spec = dllSpecs[idx];
      const base = spec.base;
      const exportRva = 0x1000;
      // Write minimal DOS + PE headers at base
      this.mem.writeInt(base, 16, 0x5a4dn, false); // 'MZ'
      this.mem.writeInt(base + 0x3cn, 32, 0x80n, false);
      const peOff = base + 0x80n;
      this.mem.writeInt(peOff, 32, 0x4550n, false); // 'PE\0\0'
      this.mem.writeInt(peOff + 4n, 16, this.is64 ? 0x8664n : 0x14cn, false);
      this.mem.writeInt(peOff + 20n, 16, this.is64 ? 0xf0n : 0xe0n, false);
      const optOff = peOff + 24n;
      this.mem.writeInt(optOff, 16, this.is64 ? 0x20bn : 0x10bn, false);
      const ddExportOff = optOff + (this.is64 ? 112n : 96n);
      this.mem.writeInt(ddExportOff, 32, BigInt(exportRva), false);
      this.mem.writeInt(ddExportOff + 4n, 32, 0x800n, false);

      // Export directory at base + 0x1000
      const expBase = base + BigInt(exportRva);
      const count = spec.apis.length;
      const addrFuncsRva = 0x1040;
      const addrNamesRva = addrFuncsRva + count * 4;
      const addrOrdsRva = addrNamesRva + count * 4;
      let strCursorRva = addrOrdsRva + count * 2;
      let codeCursorRva = 0x4000;

      this.mem.writeInt(expBase + 16n, 32, 1n, false); // Base = 1
      this.mem.writeInt(expBase + 20n, 32, BigInt(count), false);
      this.mem.writeInt(expBase + 24n, 32, BigInt(count), false);
      this.mem.writeInt(expBase + 28n, 32, BigInt(addrFuncsRva), false);
      this.mem.writeInt(expBase + 32n, 32, BigInt(addrNamesRva), false);
      this.mem.writeInt(expBase + 36n, 32, BigInt(addrOrdsRva), false);

      const exportMap = new Map<string, bigint>();
      const sortedNames = [...spec.apis].sort();
      for (let i = 0; i < sortedNames.length; i++) {
        const apiName = sortedNames[i];
        const fnRva = codeCursorRva;
        codeCursorRva += 16;
        const fnVa = base + BigInt(fnRva);
        this.mem.writeU8(fnVa, 0xc3, false); // RET
        this.apiByStubVa.set(fnVa, { stubVa: fnVa, dll: spec.dll, name: apiName });
        exportMap.set(apiName, fnVa);

        this.mem.writeInt(base + BigInt(addrFuncsRva + i * 4), 32, BigInt(fnRva), false);
        this.mem.writeInt(base + BigInt(addrNamesRva + i * 4), 32, BigInt(strCursorRva), false);
        this.mem.writeInt(base + BigInt(addrOrdsRva + i * 2), 16, BigInt(i), false);
        this.mem.writeCString(base + BigInt(strCursorRva), apiName, false);
        strCursorRva += apiName.length + 1;
      }

      this.modByHandle.set(base, { dll: spec.dll, exports: exportMap });
      ldrModules.push({
        entryVa: ldrVa + BigInt(0x100 + (idx + 1) * 0x100),
        dllBase: base,
        dllName: spec.dll,
      });
    }

    // Wire LDR_DATA_TABLE_ENTRY circular lists (InLoadOrderModuleList + InMemoryOrderModuleList + InInitializationOrderModuleList)
    const inLoadHead = ldrVa + (this.is64 ? 0x10n : 0x0cn);
    const inMemHead = ldrVa + (this.is64 ? 0x20n : 0x14n);
    const inInitHead = ldrVa + (this.is64 ? 0x30n : 0x1cn);

    for (let i = 0; i < ldrModules.length; i++) {
      const curr = ldrModules[i];
      const next = ldrModules[(i + 1) % ldrModules.length];
      const prev = ldrModules[(i - 1 + ldrModules.length) % ldrModules.length];

      const linkStride = this.is64 ? 0x10n : 0x08n;
      const writeLink = (head: bigint, offsetInEntry: bigint) => {
        const nextPtr = i === ldrModules.length - 1 ? head : next.entryVa + offsetInEntry;
        const prevPtr = i === 0 ? head : prev.entryVa + offsetInEntry;
        this.mem.writeInt(curr.entryVa + offsetInEntry, this.ptrWidth, nextPtr, false);
        this.mem.writeInt(
          curr.entryVa + offsetInEntry + BigInt(ptrBytes),
          this.ptrWidth,
          prevPtr,
          false
        );
      };

      writeLink(inLoadHead, 0n);
      writeLink(inMemHead, linkStride);
      writeLink(inInitHead, linkStride * 2n);

      const dllBaseOff = this.is64 ? 0x30n : 0x18n;
      const baseDllNameOff = this.is64 ? 0x58n : 0x2cn;
      const fullDllNameOff = this.is64 ? 0x48n : 0x24n;
      const strVa = curr.entryVa + 0x90n;
      this.mem.writeInt(curr.entryVa + dllBaseOff, this.ptrWidth, curr.dllBase, false);
      this.mem.writeUtf16String(strVa, curr.dllName, false);
      // UNICODE_STRING { USHORT Length, MaximumLength, [pad], PWSTR Buffer }
      const byteLen = BigInt(curr.dllName.length * 2);
      for (const nameOff of [baseDllNameOff, fullDllNameOff]) {
        this.mem.writeInt(curr.entryVa + nameOff, 16, byteLen, false);
        this.mem.writeInt(curr.entryVa + nameOff + 2n, 16, byteLen + 2n, false);
        this.mem.writeInt(curr.entryVa + nameOff + BigInt(ptrBytes), this.ptrWidth, strVa, false);
      }
    }

    // List Heads -> first/last entries
    const setHead = (head: bigint, offsetInEntry: bigint) => {
      this.mem.writeInt(head, this.ptrWidth, ldrModules[0].entryVa + offsetInEntry, false);
      this.mem.writeInt(
        head + BigInt(ptrBytes),
        this.ptrWidth,
        ldrModules[ldrModules.length - 1].entryVa + offsetInEntry,
        false
      );
    };
    const stride = this.is64 ? 0x10n : 0x08n;
    setHead(inLoadHead, 0n);
    setHead(inMemHead, stride);
    setHead(inInitHead, stride * 2n);
  }

  public allocHeap(size: number): bigint {
    const aligned = Math.max(0x1000, (size + 0xfff) & ~0xfff);
    const addr = this.heapCursor;
    this.heapCursor = this.heapCursor + BigInt(aligned);
    if (this.heapCursor > this.heapLimit) {
      this.heapCursor = addr;
    }
    return addr;
  }

  private getCallArg(index: number, isStdcallOrStack: boolean): bigint {
    if (this.is64 && !isStdcallOrStack) {
      if (index === 0) return this.regs.get('rcx') ?? 0n;
      if (index === 1) return this.regs.get('rdx') ?? 0n;
      if (index === 2) return this.regs.get('r8') ?? 0n;
      if (index === 3) return this.regs.get('r9') ?? 0n;
      const rsp = this.regs.get('rsp') ?? 0n;
      return this.mem.readInt(rsp + BigInt((index + 1) * 8), 64);
    }
    const sp = this.regs.get('rsp') ?? 0n;
    // Before ret address pop: [sp] = retAddr, [sp+4] = arg0, ...
    return this.mem.readInt(sp + BigInt((index + 1) * (this.is64 ? 8 : 4)), this.ptrWidth);
  }

  /**
   * Executes a synthetic Win32 API thunk hook inside the sandbox and adjusts stack pointer on stdcall (x86-32).
   * Returns `false` if process exited (`ExitProcess` / `ExitThread`).
   */
  public invokeWin32Api(api: SyntheticApiEntry, insnVa: bigint): boolean {
    this.recordWinApiResolution(api.dll, api.name);
    const sp = this.regs.get('rsp') ?? 0n;
    const isWin32 = !this.is64;
    let stdcallArgs = 0;
    let retVal = 0n;
    let alive = true;

    const n = api.name;
    if (n === 'VirtualAlloc' || n === 'VirtualAllocEx') {
      const isEx = n === 'VirtualAllocEx';
      const sz = Number(this.getCallArg(isEx ? 2 : 1, isWin32) & 0xffffffn);
      retVal = this.allocHeap(Math.min(4 * 1024 * 1024, Math.max(4096, sz)));
      stdcallArgs = isEx ? 5 : 4;
    } else if (n === 'VirtualProtect' || n === 'VirtualProtectEx') {
      const isEx = n === 'VirtualProtectEx';
      const oldProtPtr = this.getCallArg(isEx ? 4 : 3, isWin32);
      if (oldProtPtr !== 0n) this.mem.writeInt(oldProtPtr, 32, 0x20n, false);
      retVal = 1n;
      stdcallArgs = isEx ? 5 : 4;
    } else if (n === 'VirtualFree') {
      retVal = 1n;
      stdcallArgs = 3;
    } else if (n === 'GetProcessHeap') {
      retVal = 0x00150000n;
      stdcallArgs = 0;
    } else if (n === 'HeapAlloc') {
      const sz = Number(this.getCallArg(2, isWin32) & 0xffffffn);
      retVal = this.allocHeap(Math.min(1024 * 1024, Math.max(64, sz)));
      stdcallArgs = 3;
    } else if (n === 'LoadLibraryA' || n === 'GetModuleHandleA') {
      const namePtr = this.getCallArg(0, isWin32);
      const rawName = this.mem.readCString(namePtr).toLowerCase() || 'kernel32.dll';
      const normalized = rawName.endsWith('.dll') ? rawName : `${rawName}.dll`;
      const mod = [...this.modByHandle.entries()].find(([, m]) => m.dll.toLowerCase() === normalized);
      if (mod) {
        retVal = mod[0];
      } else {
        const fakeMod = this.allocHeap(0x2000);
        this.modByHandle.set(fakeMod, { dll: normalized, exports: new Map() });
        retVal = fakeMod;
      }
      stdcallArgs = 1;
    } else if (n === 'LoadLibraryW' || n === 'GetModuleHandleW') {
      const namePtr = this.getCallArg(0, isWin32);
      const rawName = this.mem.readUtf16String(namePtr).toLowerCase() || 'kernel32.dll';
      const normalized = rawName.endsWith('.dll') ? rawName : `${rawName}.dll`;
      const mod = [...this.modByHandle.entries()].find(([, m]) => m.dll.toLowerCase() === normalized);
      if (mod) {
        retVal = mod[0];
      } else {
        const fakeMod = this.allocHeap(0x2000);
        this.modByHandle.set(fakeMod, { dll: normalized, exports: new Map() });
        retVal = fakeMod;
      }
      stdcallArgs = 1;
    } else if (n === 'GetProcAddress') {
      const hMod = this.getCallArg(0, isWin32);
      const procArg = this.getCallArg(1, isWin32);
      const mod = this.modByHandle.get(hMod);
      const dllName = mod?.dll ?? 'kernel32.dll';
      const procName =
        procArg > 0xffffn ? this.mem.readCString(procArg) : `Ordinal_${procArg.toString(10)}`;
      if (procName) {
        this.recordWinApiResolution(dllName, procName);
        retVal = mod?.exports.get(procName) ?? this.allocSyntheticStub(dllName, procName);
      } else {
        retVal = 0n;
      }
      stdcallArgs = 2;
    } else if (n === 'IsDebuggerPresent') {
      retVal = 0n;
      stdcallArgs = 0;
    } else if (n === 'CheckRemoteDebuggerPresent') {
      const outPtr = this.getCallArg(1, isWin32);
      if (outPtr !== 0n) this.mem.writeInt(outPtr, 32, 0n, false);
      retVal = 1n;
      stdcallArgs = 2;
    } else if (n === 'GetTickCount' || n === 'GetTickCount64') {
      this.tscCounter += 100n;
      retVal = this.tscCounter & 0xffffffffn;
      stdcallArgs = 0;
    } else if (n === 'lstrlenA') {
      const ptr = this.getCallArg(0, isWin32);
      retVal = BigInt(this.mem.readCString(ptr, 4096).length);
      stdcallArgs = 1;
    } else if (n === 'lstrcpyA') {
      const dst = this.getCallArg(0, isWin32);
      const src = this.getCallArg(1, isWin32);
      const str = this.mem.readCString(src, 4096);
      this.mem.writeCString(dst, str, true);
      retVal = dst;
      stdcallArgs = 2;
    } else if (n === 'RtlMoveMemory' || n === 'memcpy') {
      const dst = this.getCallArg(0, isWin32);
      const src = this.getCallArg(1, isWin32);
      const len = Math.min(65536, Number(this.getCallArg(2, isWin32) & 0xfffffn));
      for (let i = 0; i < len; i++) {
        this.mem.writeU8(dst + BigInt(i), this.mem.readU8(src + BigInt(i)), true);
      }
      retVal = dst;
      stdcallArgs = n === 'RtlMoveMemory' ? 3 : 0;
    } else if (n === 'RtlZeroMemory' || n === 'memset') {
      const dst = this.getCallArg(0, isWin32);
      const val = n === 'memset' ? Number(this.getCallArg(1, isWin32) & 0xffn) : 0;
      const len = Math.min(
        65536,
        Number(this.getCallArg(n === 'memset' ? 2 : 1, isWin32) & 0xfffffn)
      );
      for (let i = 0; i < len; i++) {
        this.mem.writeU8(dst + BigInt(i), val, true);
      }
      retVal = dst;
      stdcallArgs = n === 'RtlZeroMemory' ? 2 : 0;
    } else if (n === 'ExitProcess' || n === 'ExitThread' || n === 'TerminateProcess') {
      retVal = this.getCallArg(0, isWin32);
      alive = false;
      stdcallArgs = 1;
    } else {
      retVal = this.allocHeap(0x1000);
      stdcallArgs = 0;
    }

    this.writeReg('rax', retVal);
    if (isWin32 && stdcallArgs > 0) {
      // Pop stdcall arguments (return address already popped by RET or simulated CALL)
      this.regs.set('rsp', BigInt.asUintN(32, sp + BigInt(stdcallArgs * 4)));
    }
    this.executionLog.push(
      `0x${insnVa.toString(16)}: API ${api.dll}!${api.name}() -> rax=0x${retVal.toString(16)}`
    );
    return alive;
  }

  private setParityAndSignFlags(res: bigint, width: 8 | 16 | 32 | 64) {
    const masked = this.maskWidth(res, width);
    this.zf = masked === 0n;
    const msb = (masked >> BigInt(width - 1)) & 1n;
    this.sf = msb === 1n;
    let low = Number(masked & 0xffn);
    low ^= low >> 4;
    low ^= low >> 2;
    low ^= low >> 1;
    this.pf = (low & 1) === 0;
  }

  public evalCondition(cc: string): boolean {
    if (cc === 'o') return this.of;
    if (cc === 'no') return !this.of;
    if (cc === 'b' || cc === 'c' || cc === 'nae') return this.cf;
    if (cc === 'ae' || cc === 'nb' || cc === 'nc') return !this.cf;
    if (cc === 'e' || cc === 'z') return this.zf;
    if (cc === 'ne' || cc === 'nz') return !this.zf;
    if (cc === 'be' || cc === 'na') return this.cf || this.zf;
    if (cc === 'a' || cc === 'nbe') return !this.cf && !this.zf;
    if (cc === 's') return this.sf;
    if (cc === 'ns') return !this.sf;
    if (cc === 'p' || cc === 'pe') return this.pf;
    if (cc === 'np' || cc === 'po') return !this.pf;
    if (cc === 'l' || cc === 'nge') return this.sf !== this.of;
    if (cc === 'ge' || cc === 'nl') return this.sf === this.of;
    if (cc === 'le' || cc === 'ng') return this.zf || this.sf !== this.of;
    if (cc === 'g' || cc === 'jnle' || cc === 'nle') return !this.zf && this.sf === this.of;
    return false;
  }

  private inferWidthFromOperands(op0: string, op1: string, insn: DecodedInstruction): 8 | 16 | 32 | 64 {
    const spec0 = REG_TABLE[op0.trim().toLowerCase()];
    if (spec0) return spec0.width;
    const spec1 = REG_TABLE[op1.trim().toLowerCase()];
    if (spec1) return spec1.width;
    if (insn.mnemonic === 'movzx' || insn.mnemonic === 'movsx') {
      const s0 = REG_TABLE[op0.trim().toLowerCase()];
      return s0 ? s0.width : 32;
    }
    if (insn.bytesHex.startsWith('c6') || insn.bytesHex.startsWith('80') || insn.bytesHex.startsWith('fe')) {
      return 8;
    }
    if (insn.bytesHex.startsWith('66')) return 16;
    if (this.is64 && /^4[89abcdef]\s/i.test(insn.bytesHex)) return 64;
    return 32;
  }

  private resolveMemAddress(expr: string, insn?: DecodedInstruction): bigint | null {
    const trimmed = expr.trim();
    let segOffset = 0n;
    let body = trimmed;
    if (body.startsWith('fs:')) {
      segOffset = this.fsBase;
      body = body.slice(3);
    } else if (body.startsWith('gs:')) {
      segOffset = this.gsBase;
      body = body.slice(3);
    } else if (/^[ceds]s:/.test(body)) {
      body = body.slice(3);
    }
    if (insn?.ripTargetVa !== undefined && body.startsWith('[rip')) {
      return BigInt.asUintN(this.ptrWidth, insn.ripTargetVa + segOffset);
    }
    const inner = body.replace(/^\[|\]$/g, '').trim();
    if (!inner || inner.startsWith('rip')) return null;

    const tokens = inner.replace(/-/g, '+-').split('+').filter(Boolean);
    let addr = 0n;
    for (const tok of tokens) {
      const mulParts = tok.split('*');
      if (mulParts.length === 2) {
        const regVal = this.readReg(mulParts[0]);
        const scale = parseHexOrDec(mulParts[1]) ?? 1n;
        addr += regVal * scale;
        continue;
      }
      const imm = parseHexOrDec(tok);
      if (imm !== null) {
        addr += imm;
      } else {
        addr += this.readReg(tok);
      }
    }
    return BigInt.asUintN(this.ptrWidth, addr + segOffset);
  }

  private readOperand(
    tok: string,
    width: 8 | 16 | 32 | 64,
    insn?: DecodedInstruction
  ): bigint {
    const t = tok.trim();
    const imm = parseHexOrDec(t);
    if (imm !== null) return this.maskWidth(imm, width);
    if (t.includes('[')) {
      const addr = this.resolveMemAddress(t, insn);
      return addr !== null ? this.mem.readInt(addr, width) : 0n;
    }
    return this.readReg(t);
  }

  private writeOperand(
    tok: string,
    width: 8 | 16 | 32 | 64,
    val: bigint,
    insn?: DecodedInstruction
  ) {
    const t = tok.trim();
    if (t.includes('[')) {
      const addr = this.resolveMemAddress(t, insn);
      if (addr !== null) this.mem.writeInt(addr, width, val, true);
      return;
    }
    this.writeReg(t, val);
  }

  public pushValue(val: bigint) {
    const step = BigInt(this.is64 ? 8 : 4);
    const sp = BigInt.asUintN(this.ptrWidth, (this.regs.get('rsp') ?? 0n) - step);
    this.regs.set('rsp', sp);
    this.mem.writeInt(sp, this.ptrWidth, val, true);
  }

  public popValue(): bigint {
    const step = BigInt(this.is64 ? 8 : 4);
    const sp = this.regs.get('rsp') ?? 0n;
    const val = this.mem.readInt(sp, this.ptrWidth);
    this.regs.set('rsp', BigInt.asUintN(this.ptrWidth, sp + step));
    return val;
  }

  private packFlags(): bigint {
    let f = 0x2n;
    if (this.cf) f |= 1n;
    if (this.pf) f |= 4n;
    if (this.af) f |= 0x10n;
    if (this.zf) f |= 0x40n;
    if (this.sf) f |= 0x80n;
    if (this.df) f |= 0x400n;
    if (this.of) f |= 0x800n;
    return f;
  }

  private unpackFlags(f: bigint) {
    this.cf = (f & 1n) !== 0n;
    this.pf = (f & 4n) !== 0n;
    this.af = (f & 0x10n) !== 0n;
    this.zf = (f & 0x40n) !== 0n;
    this.sf = (f & 0x80n) !== 0n;
    this.df = (f & 0x400n) !== 0n;
    this.of = (f & 0x800n) !== 0n;
  }

  /**
   * Executes a single instruction decoded dynamically from virtual RAM (falling back to `preDecodedMap` if unmapped).
   */
  public step(
    preDecodedMap?: Map<bigint, DecodedInstruction>,
    sentinelRetVa?: bigint
  ): { status: 'ok' | 'ret' | 'halted' | 'unmapped'; prevIp: bigint; nextIp: bigint; targetJump?: bigint } {
    const prevIp = this.ip;
    let insn: DecodedInstruction | undefined;

    if (this.mem.isMapped(this.ip)) {
      const win = this.mem.readBytes(this.ip, 15);
      insn = decodeX86Instruction(win, 0, win.length, this.ip, this.is64);
    } else if (preDecodedMap) {
      insn = preDecodedMap.get(this.ip);
    }

    if (!insn) {
      return { status: 'unmapped', prevIp, nextIp: this.ip };
    }

    const nextSeqIp = BigInt.asUintN(this.ptrWidth, insn.va + BigInt(insn.length));
    const parts = insn.operands
      ? insn.operands.split(',').map((p) => p.trim())
      : [];
    const op0 = parts[0] ?? '';
    const op1 = parts[1] ?? '';
    const m = insn.mnemonic;

    // RET / RET imm16
    if (insn.flow.kind === 'ret') {
      const retTarget = this.popValue();
      if (insn.operands) {
        const imm = parseHexOrDec(op0);
        if (imm !== null) {
          this.regs.set('rsp', BigInt.asUintN(this.ptrWidth, (this.regs.get('rsp') ?? 0n) + imm));
        }
      }
      if (retTarget === 0n || (sentinelRetVa !== undefined && retTarget === sentinelRetVa)) {
        this.executionLog.push(
          `0x${insn.va.toString(16)}: ret -> rax=0x${(this.regs.get('rax') ?? 0n).toString(16)}`
        );
        return { status: 'ret', prevIp, nextIp: retTarget };
      }
      const api = this.apiByStubVa.get(retTarget);
      if (api) {
        const alive = this.invokeWin32Api(api, insn.va);
        if (!alive) return { status: 'ret', prevIp, nextIp: 0n };
        const callerRet = this.popValue();
        this.ip = callerRet;
        return { status: 'ok', prevIp, nextIp: callerRet, targetJump: callerRet };
      }
      this.ip = retTarget;
      return { status: 'ok', prevIp, nextIp: retTarget, targetJump: retTarget };
    }

    // CALL (direct, indirect mem, indirect reg)
    if (m === 'call') {
      let targetVa: bigint | null = null;
      if (insn.flow.kind === 'call_rel') {
        targetVa = insn.flow.targetVa;
      } else if (insn.flow.kind === 'call_mem_abs_or_rip') {
        targetVa = this.mem.readInt(insn.flow.slotVa, this.ptrWidth);
      } else {
        targetVa = this.readOperand(op0, this.ptrWidth, insn);
      }

      if (targetVa !== null) {
        const api = this.apiByStubVa.get(targetVa);
        if (api) {
          this.pushValue(nextSeqIp);
          const alive = this.invokeWin32Api(api, insn.va);
          const retTo = this.popValue();
          this.ip = retTo;
          if (!alive) return { status: 'ret', prevIp, nextIp: this.ip };
          return { status: 'ok', prevIp, nextIp: this.ip };
        }
        const targetMapped = this.mem.isMapped(targetVa) || Boolean(preDecodedMap?.has(targetVa));
        if (targetMapped && targetVa !== 0n) {
          this.pushValue(nextSeqIp);
          this.ip = targetVa;
          return { status: 'ok', prevIp, nextIp: targetVa, targetJump: targetVa };
        }
      }

      // Stubbed external unknown call: advance & return simulated heap pointer
      const allocPtr = this.allocHeap(0x1000);
      this.writeReg('rax', allocPtr);
      this.executionLog.push(
        `0x${insn.va.toString(16)}: call ${insn.operands} (stubbed -> 0x${allocPtr.toString(16)})`
      );
      this.ip = nextSeqIp;
      return { status: 'ok', prevIp, nextIp: nextSeqIp };
    }

    // JMP (direct, indirect mem, indirect reg)
    if (m === 'jmp') {
      let targetVa: bigint | null = null;
      if (insn.flow.kind === 'jmp_rel') {
        targetVa = insn.flow.targetVa;
      } else if (insn.flow.kind === 'jmp_mem_abs_or_rip') {
        targetVa = this.mem.readInt(insn.flow.slotVa, this.ptrWidth);
      } else {
        targetVa = this.readOperand(op0, this.ptrWidth, insn);
      }

      if (targetVa !== null && targetVa !== 0n) {
        const api = this.apiByStubVa.get(targetVa);
        if (api) {
          const alive = this.invokeWin32Api(api, insn.va);
          const retTo = this.popValue();
          this.ip = retTo;
          if (!alive) return { status: 'ret', prevIp, nextIp: this.ip };
          return { status: 'ok', prevIp, nextIp: this.ip };
        }
        this.ip = targetVa;
        return { status: 'ok', prevIp, nextIp: targetVa, targetJump: targetVa };
      }
      return { status: 'halted', prevIp, nextIp: this.ip };
    }

    // LOOP / LOOPE / LOOPNE / JECXZ / JRCXZ
    if (m === 'loop' || m === 'loope' || m === 'loopne' || m === 'jecxz' || m === 'jrcxz') {
      const target =
        insn.flow.kind === 'jcc_rel' ? insn.flow.targetVa : parseHexOrDec(op0) ?? nextSeqIp;
      if (m === 'jecxz' || m === 'jrcxz') {
        const count = this.readReg(this.is64 ? 'rcx' : 'ecx');
        this.ip = count === 0n ? target : nextSeqIp;
        return { status: 'ok', prevIp, nextIp: this.ip };
      }
      const cWidth = this.is64 ? 64 : 32;
      const cnt = this.maskWidth((this.regs.get('rcx') ?? 0n) - 1n, cWidth);
      this.writeReg(this.is64 ? 'rcx' : 'ecx', cnt);
      let take = cnt !== 0n;
      if (m === 'loope') take = take && this.zf;
      else if (m === 'loopne') take = take && !this.zf;
      this.ip = take ? target : nextSeqIp;
      return { status: 'ok', prevIp, nextIp: this.ip };
    }

    // Jcc
    if (insn.flow.kind === 'jcc_rel') {
      const cc = m.slice(1);
      this.ip = this.evalCondition(cc) ? insn.flow.targetVa : nextSeqIp;
      return { status: 'ok', prevIp, nextIp: this.ip };
    }

    // Stack & frame ops
    if (m === 'push') {
      const val = this.readOperand(op0, this.ptrWidth, insn);
      this.pushValue(val);
      this.checkApiHash(val);
    } else if (m === 'pop') {
      const val = this.popValue();
      this.writeOperand(op0, this.ptrWidth, val, insn);
    } else if (m === 'pushad') {
      const spSnap = this.readReg('esp');
      for (const r of ['eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi']) {
        this.pushValue(r === 'esp' ? spSnap : this.readReg(r));
      }
    } else if (m === 'popad') {
      for (const r of ['edi', 'esi', 'ebp', 'esp', 'ebx', 'edx', 'ecx', 'eax']) {
        const v = this.popValue();
        if (r !== 'esp') this.writeReg(r, v);
      }
    } else if (m === 'pushfd' || m === 'pushfq') {
      this.pushValue(this.packFlags());
    } else if (m === 'popfd' || m === 'popfq') {
      this.unpackFlags(this.popValue());
    } else if (m === 'enter') {
      const alloc = Number(parseHexOrDec(op0) ?? 0n);
      this.pushValue(this.regs.get('rbp') ?? 0n);
      const frame = this.regs.get('rsp') ?? 0n;
      this.regs.set('rbp', frame);
      this.regs.set('rsp', BigInt.asUintN(this.ptrWidth, frame - BigInt(alloc)));
    } else if (m === 'leave') {
      this.regs.set('rsp', this.regs.get('rbp') ?? 0n);
      const savedBp = this.popValue();
      this.regs.set('rbp', savedBp);
    } else if (m === 'sahf') {
      const ah = this.readReg('ah');
      this.cf = (ah & 1n) !== 0n;
      this.pf = (ah & 4n) !== 0n;
      this.af = (ah & 0x10n) !== 0n;
      this.zf = (ah & 0x40n) !== 0n;
      this.sf = (ah & 0x80n) !== 0n;
    } else if (m === 'lahf') {
      this.writeReg('ah', this.packFlags() & 0xffn);
    } else if (m === 'clc') {
      this.cf = false;
    } else if (m === 'stc') {
      this.cf = true;
    } else if (m === 'cld') {
      this.df = false;
    } else if (m === 'std') {
      this.df = true;
    } else if (m === 'cbw') {
      this.writeReg('ax', BigInt.asUintN(16, BigInt.asIntN(8, this.readReg('al'))));
    } else if (m === 'cwde') {
      this.writeReg('eax', BigInt.asUintN(32, BigInt.asIntN(16, this.readReg('ax'))));
    } else if (m === 'cdqe') {
      this.writeReg('rax', BigInt.asUintN(64, BigInt.asIntN(32, this.readReg('eax'))));
    } else if (m === 'cdq') {
      const sign = (this.readReg('eax') & 0x80000000n) !== 0n;
      this.writeReg('edx', sign ? 0xffffffffn : 0n);
    } else if (m === 'cqo') {
      const sign = (this.readReg('rax') & 0x8000000000000000n) !== 0n;
      this.writeReg('rdx', sign ? 0xffffffffffffffffn : 0n);
    } else if (m === 'xlatb') {
      const base = this.regs.get('rbx') ?? 0n;
      const al = this.readReg('al');
      this.writeReg('al', BigInt(this.mem.readU8(base + al)));
    } else if (m === 'bswap') {
      const w = REG_TABLE[op0.toLowerCase()]?.width === 64 ? 64 : 32;
      const v = this.readReg(op0);
      let out = 0n;
      const nBytes = w >>> 3;
      for (let i = 0; i < nBytes; i++) {
        const byte = (v >> BigInt(i * 8)) & 0xffn;
        out |= byte << BigInt((nBytes - 1 - i) * 8);
      }
      this.writeReg(op0, out);
    } else if (m.startsWith('cmov')) {
      const cc = m.slice(4);
      if (this.evalCondition(cc)) {
        const w = this.inferWidthFromOperands(op0, op1, insn);
        this.writeOperand(op0, w, this.readOperand(op1, w, insn), insn);
      }
    } else if (m.startsWith('set')) {
      const cc = m.slice(3);
      this.writeOperand(op0, 8, this.evalCondition(cc) ? 1n : 0n, insn);
    } else if (m === 'mov' || m === 'movzx' || m === 'movsx' || m === 'movsxd') {
      if (m === 'mov') {
        const w = this.inferWidthFromOperands(op0, op1, insn);
        const val = this.readOperand(op1, w, insn);
        this.writeOperand(op0, w, val, insn);
        if (!op0.includes('[')) this.checkApiHash(val);
      } else {
        const dstSpec = REG_TABLE[op0.toLowerCase()];
        const dstW: 16 | 32 | 64 = dstSpec && dstSpec.width >= 16 ? (dstSpec.width as 16 | 32 | 64) : 32;
        const srcSpec = REG_TABLE[op1.toLowerCase()];
        const srcW: 8 | 16 | 32 =
          m === 'movsxd'
            ? 32
            : srcSpec
              ? (Math.min(32, srcSpec.width) as 8 | 16 | 32)
              : insn.bytesHex.includes('b6') || insn.bytesHex.includes('be')
                ? 8
                : 16;
        const raw = this.readOperand(op1, srcW, insn);
        const ext =
          m === 'movsx' || m === 'movsxd'
            ? this.maskWidth(this.signWidth(raw, srcW), dstW)
            : raw;
        this.writeReg(op0, ext);
      }
    } else if (m === 'lea') {
      if (insn.ripTargetVa !== undefined) {
        this.writeReg(op0, BigInt.asUintN(this.ptrWidth, insn.ripTargetVa));
      } else {
        const addr = this.resolveMemAddress(op1, insn);
        if (addr !== null) {
          const w = REG_TABLE[op0.toLowerCase()]?.width ?? this.ptrWidth;
          this.writeReg(op0, this.maskWidth(addr, w));
        }
      }
    } else if (m === 'xchg') {
      const w = this.inferWidthFromOperands(op0, op1, insn);
      const a = this.readOperand(op0, w, insn);
      const b = this.readOperand(op1, w, insn);
      this.writeOperand(op0, w, b, insn);
      this.writeOperand(op1, w, a, insn);
    } else if (m === 'add' || m === 'adc' || m === 'sub' || m === 'sbb' || m === 'cmp') {
      const w = this.inferWidthFromOperands(op0, op1, insn);
      const a = this.readOperand(op0, w, insn);
      const b = this.readOperand(op1, w, insn);
      const carryIn = m === 'adc' || m === 'sbb' ? (this.cf ? 1n : 0n) : 0n;
      const isSub = m === 'sub' || m === 'sbb' || m === 'cmp';
      const raw = isSub ? a - b - carryIn : a + b + carryIn;
      const res = this.maskWidth(raw, w);
      if (m !== 'cmp') this.writeOperand(op0, w, res, insn);
      const sA = this.signWidth(a, w);
      const sB = this.signWidth(b, w);
      const sR = this.signWidth(res, w);
      if (isSub) {
        this.cf = a < b + carryIn;
        this.of = (sA >= 0n && sB < 0n && sR < 0n) || (sA < 0n && sB >= 0n && sR >= 0n);
      } else {
        this.cf = raw >= 1n << BigInt(w);
        this.of = (sA >= 0n && sB >= 0n && sR < 0n) || (sA < 0n && sB < 0n && sR >= 0n);
      }
      this.setParityAndSignFlags(res, w);
      if (m === 'cmp') this.checkApiHash(b);
    } else if (m === 'xor' || m === 'and' || m === 'or' || m === 'test') {
      const w = this.inferWidthFromOperands(op0, op1, insn);
      if (m === 'xor' && insn.isSelfXor) {
        this.writeReg(op0, 0n);
        this.zf = true;
        this.pf = true;
        this.cf = false;
        this.sf = false;
        this.of = false;
      } else {
        const a = this.readOperand(op0, w, insn);
        const b = this.readOperand(op1, w, insn);
        const res = this.maskWidth(
          m === 'xor' ? a ^ b : m === 'or' ? a | b : a & b,
          w
        );
        if (m !== 'test') this.writeOperand(op0, w, res, insn);
        this.cf = false;
        this.of = false;
        this.setParityAndSignFlags(res, w);
      }
    } else if (m === 'not') {
      const w = this.inferWidthFromOperands(op0, '', insn);
      const res = this.maskWidth(~this.readOperand(op0, w, insn), w);
      this.writeOperand(op0, w, res, insn);
    } else if (m === 'neg') {
      const w = this.inferWidthFromOperands(op0, '', insn);
      const a = this.readOperand(op0, w, insn);
      const res = this.maskWidth(-a, w);
      this.writeOperand(op0, w, res, insn);
      this.cf = a !== 0n;
      this.of = a === 1n << BigInt(w - 1);
      this.setParityAndSignFlags(res, w);
    } else if (m === 'inc' || m === 'dec') {
      const w = this.inferWidthFromOperands(op0, '', insn);
      const a = this.readOperand(op0, w, insn);
      const res = this.maskWidth(m === 'inc' ? a + 1n : a - 1n, w);
      this.writeOperand(op0, w, res, insn);
      this.of = m === 'inc' ? res === 1n << BigInt(w - 1) : a === 1n << BigInt(w - 1);
      this.setParityAndSignFlags(res, w);
    } else if (m === 'mul' || m === 'imul') {
      if (parts.length >= 2) {
        const w = this.inferWidthFromOperands(op0, op1, insn);
        const lhs = parts.length >= 3 ? this.readOperand(parts[1], w, insn) : this.readOperand(op0, w, insn);
        const rhs = parts.length >= 3 ? this.readOperand(parts[2], w, insn) : this.readOperand(op1, w, insn);
        const prod = this.signWidth(lhs, w) * this.signWidth(rhs, w);
        const res = this.maskWidth(prod, w);
        this.writeReg(op0, res);
        this.setParityAndSignFlags(res, w);
      } else {
        const w = this.inferWidthFromOperands(op0, '', insn);
        const src = this.readOperand(op0, w, insn);
        const acc = this.readReg(w === 8 ? 'al' : w === 16 ? 'ax' : w === 64 ? 'rax' : 'eax');
        const full =
          m === 'imul'
            ? BigInt.asUintN(w * 2, this.signWidth(acc, w) * this.signWidth(src, w))
            : acc * src;
        if (w === 8) {
          this.writeReg('ax', full & 0xffffn);
        } else if (w === 16) {
          this.writeReg('ax', full & 0xffffn);
          this.writeReg('dx', (full >> 16n) & 0xffffn);
        } else if (w === 32) {
          this.writeReg('eax', full & 0xffffffffn);
          this.writeReg('edx', (full >> 32n) & 0xffffffffn);
        } else {
          this.writeReg('rax', full & 0xffffffffffffffffn);
          this.writeReg('rdx', (full >> 64n) & 0xffffffffffffffffn);
        }
      }
    } else if (m === 'div' || m === 'idiv') {
      const w = this.inferWidthFromOperands(op0, '', insn);
      const divisorRaw = this.readOperand(op0, w, insn);
      const divisor = m === 'idiv' ? this.signWidth(divisorRaw, w) : divisorRaw;
      if (divisor !== 0n) {
        if (w === 8) {
          const ax = m === 'idiv' ? this.signWidth(this.readReg('ax'), 16) : this.readReg('ax');
          this.writeReg('al', this.maskWidth(ax / divisor, 8));
          this.writeReg('ah', this.maskWidth(ax % divisor, 8));
        } else {
          const loName = w === 16 ? 'ax' : w === 64 ? 'rax' : 'eax';
          const hiName = w === 16 ? 'dx' : w === 64 ? 'rdx' : 'edx';
          const combinedUnsigned =
            (this.readReg(hiName) << BigInt(w)) | this.readReg(loName);
          const dividend =
            m === 'idiv'
              ? BigInt.asIntN(w * 2, combinedUnsigned)
              : combinedUnsigned;
          this.writeReg(loName, this.maskWidth(dividend / divisor, w));
          this.writeReg(hiName, this.maskWidth(dividend % divisor, w));
        }
      }
    } else if (
      m === 'shl' ||
      m === 'sal' ||
      m === 'shr' ||
      m === 'sar' ||
      m === 'rol' ||
      m === 'ror' ||
      m === 'rcl' ||
      m === 'rcr'
    ) {
      const w = this.inferWidthFromOperands(op0, '', insn);
      const rawCnt = op1 ? Number(this.readOperand(op1, 8, insn)) : 1;
      const maskBits = w === 64 ? 63 : 31;
      const cnt = rawCnt & maskBits;
      let val = this.readOperand(op0, w, insn);
      if (cnt > 0) {
        const modCnt = cnt % w;
        if (m === 'shl' || m === 'sal') {
          this.cf = ((val >> BigInt(w - modCnt)) & 1n) === 1n;
          val = this.maskWidth(val << BigInt(cnt), w);
        } else if (m === 'shr') {
          this.cf = ((val >> BigInt(modCnt - 1)) & 1n) === 1n;
          val = this.maskWidth(val >> BigInt(cnt), w);
        } else if (m === 'sar') {
          const signed = this.signWidth(val, w);
          this.cf = ((val >> BigInt(Math.min(w - 1, modCnt - 1))) & 1n) === 1n;
          val = this.maskWidth(signed >> BigInt(cnt), w);
        } else if (m === 'rol') {
          val = this.maskWidth((val << BigInt(modCnt)) | (val >> BigInt(w - modCnt)), w);
          this.cf = (val & 1n) === 1n;
        } else if (m === 'ror') {
          val = this.maskWidth((val >> BigInt(modCnt)) | (val << BigInt(w - modCnt)), w);
          this.cf = ((val >> BigInt(w - 1)) & 1n) === 1n;
        } else if (m === 'rcl' || m === 'rcr') {
          let carry = this.cf ? 1n : 0n;
          for (let k = 0; k < cnt; k++) {
            if (m === 'rcl') {
              const nextCarry = (val >> BigInt(w - 1)) & 1n;
              val = this.maskWidth((val << 1n) | carry, w);
              carry = nextCarry;
            } else {
              const nextCarry = val & 1n;
              val = this.maskWidth((val >> 1n) | (carry << BigInt(w - 1)), w);
              carry = nextCarry;
            }
          }
          this.cf = carry === 1n;
        }
        this.writeOperand(op0, w, val, insn);
        if (m !== 'rol' && m !== 'ror' && m !== 'rcl' && m !== 'rcr') {
          this.setParityAndSignFlags(val, w);
        }
      }
    } else if (m === 'bt' || m === 'bts' || m === 'btr' || m === 'btc') {
      const w = this.inferWidthFromOperands(op0, op1, insn);
      const val = this.readOperand(op0, w, insn);
      const bitIdx = Number(this.readOperand(op1, 8, insn)) % w;
      const bitMask = 1n << BigInt(bitIdx);
      this.cf = (val & bitMask) !== 0n;
      if (m === 'bts') this.writeOperand(op0, w, val | bitMask, insn);
      else if (m === 'btr') this.writeOperand(op0, w, val & ~bitMask, insn);
      else if (m === 'btc') this.writeOperand(op0, w, val ^ bitMask, insn);
    } else if (
      m.startsWith('rep ') ||
      m.startsWith('repne ') ||
      /^(movs|stos|lods|scas|cmps)[bwdq]$/.test(m)
    ) {
      const hasRep = m.startsWith('rep ');
      const hasRepne = m.startsWith('repne ');
      const core = m.replace(/^(repne |rep )/, '');
      const unitChar = core.slice(-1);
      const unitBytes = unitChar === 'q' ? 8 : unitChar === 'd' ? 4 : unitChar === 'w' ? 2 : 1;
      const unitWidth = (unitBytes * 8) as 8 | 16 | 32 | 64;
      const stepDelta = BigInt(this.df ? -unitBytes : unitBytes);
      const cName = this.is64 ? 'rcx' : 'ecx';
      let count = hasRep || hasRepne ? Number(this.readReg(cName) & 0xfffffn) : 1;
      count = Math.min(262144, count);
      let si = this.regs.get('rsi') ?? 0n;
      let di = this.regs.get('rdi') ?? 0n;
      let executed = 0;

      for (let i = 0; i < count; i++) {
        executed++;
        if (core.startsWith('stos')) {
          this.mem.writeInt(di, unitWidth, this.readReg('rax'), true);
          di = BigInt.asUintN(this.ptrWidth, di + stepDelta);
        } else if (core.startsWith('movs')) {
          const val = this.mem.readInt(si, unitWidth);
          this.mem.writeInt(di, unitWidth, val, true);
          si = BigInt.asUintN(this.ptrWidth, si + stepDelta);
          di = BigInt.asUintN(this.ptrWidth, di + stepDelta);
        } else if (core.startsWith('lods')) {
          const val = this.mem.readInt(si, unitWidth);
          this.writeReg(unitBytes === 1 ? 'al' : unitBytes === 2 ? 'ax' : unitBytes === 8 ? 'rax' : 'eax', val);
          si = BigInt.asUintN(this.ptrWidth, si + stepDelta);
        } else if (core.startsWith('scas')) {
          const acc = this.maskWidth(this.readReg('rax'), unitWidth);
          const memVal = this.mem.readInt(di, unitWidth);
          this.zf = acc === memVal;
          this.cf = acc < memVal;
          di = BigInt.asUintN(this.ptrWidth, di + stepDelta);
          if (hasRep && !this.zf) break;
          if (hasRepne && this.zf) break;
        } else if (core.startsWith('cmps')) {
          const a = this.mem.readInt(si, unitWidth);
          const b = this.mem.readInt(di, unitWidth);
          this.zf = a === b;
          this.cf = a < b;
          si = BigInt.asUintN(this.ptrWidth, si + stepDelta);
          di = BigInt.asUintN(this.ptrWidth, di + stepDelta);
          if (hasRep && !this.zf) break;
          if (hasRepne && this.zf) break;
        }
      }

      this.regs.set('rsi', si);
      this.regs.set('rdi', di);
      if (hasRep || hasRepne) {
        this.writeReg(cName, this.maskWidth(this.readReg(cName) - BigInt(executed), this.ptrWidth));
      }
    } else if (m === 'rdtsc') {
      this.tscCounter += 0x1000n;
      this.writeReg('eax', this.tscCounter & 0xffffffffn);
      this.writeReg('edx', (this.tscCounter >> 32n) & 0xffffffffn);
    } else if (m === 'cpuid') {
      const leaf = Number(this.readReg('eax'));
      if (leaf === 0) {
        this.writeReg('eax', 0x0dn);
        this.writeReg('ebx', 0x756e6547n); // "Genu"
        this.writeReg('edx', 0x49656e69n); // "ineI"
        this.writeReg('ecx', 0x6c65746en); // "ntel"
      } else {
        this.writeReg('eax', 0x000906ean);
        this.writeReg('ebx', 0x00100800n);
        this.writeReg('ecx', 0x00000001n); // clear hypervisor bit 31
        this.writeReg('edx', 0xbfebfbffn);
      }
    } else if (m === 'syscall' || (m === 'int' && insn.immValue === 0x80n)) {
      const isInt80 = m === 'int';
      const isNativeSyscall = !isInt80;
      const rawNo = Number(this.readReg('eax'));
      // Translate i386 syscall numbers to the normalized x86-64 numbering used internally.
      const sysNo = isNativeSyscall ? rawNo : I386_TO_X64_SYSCALL[rawNo] ?? rawNo;
      this.syscalls.push(`sys_${rawNo}`);
      // int 0x80 uses the i386 register ABI (ebx, ecx, edx, esi, edi, ebp), not SysV x64.
      const arg0 = isInt80 ? this.readReg('ebx') : this.readReg('rdi');
      const arg1 = isInt80 ? this.readReg('ecx') : this.readReg('rsi');
      const arg2 = isInt80 ? this.readReg('edx') : this.readReg('rdx');
      const arg3 = isInt80 ? this.readReg('esi') : this.readReg('r10');
      const arg4 = isInt80 ? this.readReg('edi') : this.readReg('r8');
      const arg5 = isInt80 ? this.readReg('ebp') : this.readReg('r9');
      const retSigned = (v: bigint) => BigInt.asUintN(this.ptrWidth, v);
      const log = (msg: string) =>
        void (this.executionLog.length < 200 && this.executionLog.push(`0x${insn.va.toString(16)}: ${msg}`));

      if (sysNo === 60 || sysNo === 231) {
        // exit / exit_group
        this.linuxExitCode = Number(arg0 & 0xffn);
        log(`syscall exit(${this.linuxExitCode})`);
        return { status: 'ret', prevIp, nextIp: 0n };
      } else if (sysNo === 0) {
        // read(fd, buf, count)
        const fd = Number(BigInt.asIntN(32, arg0));
        const buf = arg1;
        const count = Math.min(1024 * 1024, Number(arg2 & 0x7fffffffn));
        let data: Uint8Array | undefined;
        let pos = 0;
        if (fd === 0) {
          data = this.linuxStdin;
          pos = this.linuxStdinPos;
        } else {
          const f = this.linuxFds.get(fd);
          if (f) {
            data = f.data;
            pos = f.pos;
          }
        }
        if (!data) {
          this.writeReg('rax', retSigned(-9n)); // -EBADF
        } else {
          const slice = data.subarray(pos, Math.min(data.length, pos + count));
          this.mem.writeBytes(buf, slice, true);
          if (fd === 0) this.linuxStdinPos = pos + slice.length;
          else {
            const f = this.linuxFds.get(fd)!;
            f.pos = pos + slice.length;
          }
          this.writeReg('rax', BigInt(slice.length));
          log(`read(fd=${fd}, n=${slice.length})`);
        }
      } else if (sysNo === 1) {
        // write(fd, buf, count)
        const fd = Number(BigInt.asIntN(32, arg0));
        const count = Math.min(1024 * 1024, Number(arg2 & 0x7fffffffn));
        const bytes = this.mem.readBytes(arg1, count);
        let written = 0;
        if (fd === 1) {
          written = this.appendLinuxOutput(1, bytes);
        } else if (fd === 2) {
          written = this.appendLinuxOutput(2, bytes);
        } else {
          const f = this.linuxFds.get(fd);
          if (f) {
            const next = new Uint8Array(Math.max(f.data.length, f.pos + count));
            next.set(f.data, 0);
            next.set(bytes, f.pos);
            f.data = next;
            f.pos += count;
            written = count;
          }
        }
        if (written === 0 && fd !== 1 && fd !== 2) {
          this.writeReg('rax', retSigned(-9n));
        } else {
          this.writeReg('rax', BigInt(written));
          log(`write(fd=${fd}, n=${written})`);
        }
      } else if (sysNo === 19) {
        // readv(fd, iov, iovcnt)
        const fd = Number(BigInt.asIntN(32, arg0));
        const iov = arg1;
        const cnt = Math.min(32, Number(arg2 & 0xffn));
        let total = 0;
        for (let i = 0; i < cnt; i++) {
          const base = this.mem.readInt(iov + BigInt(i * 16), 64);
          const len = Math.min(65536, Number(this.mem.readInt(iov + BigInt(i * 16 + 8), 64) & 0xfffffn));
          let data: Uint8Array | undefined;
          let pos = 0;
          if (fd === 0) {
            data = this.linuxStdin;
            pos = this.linuxStdinPos;
          } else {
            const f = this.linuxFds.get(fd);
            if (f) {
              data = f.data;
              pos = f.pos;
            }
          }
          if (!data) {
            if (total === 0) this.writeReg('rax', retSigned(-9n));
            break;
          }
          const slice = data.subarray(pos, Math.min(data.length, pos + len));
          this.mem.writeBytes(base, slice, true);
          if (fd === 0) this.linuxStdinPos = pos + slice.length;
          else this.linuxFds.get(fd)!.pos = pos + slice.length;
          total += slice.length;
          if (slice.length < len) break;
        }
        if (total > 0) this.writeReg('rax', BigInt(total));
        log(`readv(fd=${fd}, n=${total})`);
      } else if (sysNo === 20) {
        // writev(fd, iov, iovcnt)
        const fd = Number(BigInt.asIntN(32, arg0));
        const iov = arg1;
        const cnt = Math.min(32, Number(arg2 & 0xffn));
        let total = 0;
        for (let i = 0; i < cnt; i++) {
          const base = this.mem.readInt(iov + BigInt(i * 16), 64);
          const len = Math.min(1024 * 1024, Number(this.mem.readInt(iov + BigInt(i * 16 + 8), 64) & 0xffffffn));
          const bytes = this.mem.readBytes(base, len);
          if (fd === 1) this.appendLinuxOutput(1, bytes);
          else if (fd === 2) this.appendLinuxOutput(2, bytes);
          total += len;
        }
        this.writeReg('rax', BigInt(total));
        log(`writev(fd=${fd}, n=${total})`);
      } else if (sysNo === 2 || sysNo === 257) {
        // open / openat
        const flags = sysNo === 2 ? Number(arg1 & 0xffffn) : Number(arg2 & 0xffffn);
        const pathPtr = sysNo === 2 ? arg0 : arg1;
        const filePath = this.mem.readCString(pathPtr, 512);
        const virtual = this.linuxFiles.get(filePath);
        if (!virtual) {
          this.writeReg('rax', retSigned(-2n)); // -ENOENT
          log(`open(${filePath}) -> -ENOENT`);
        } else {
          const fd = this.linuxNextFd++;
          const writable = (flags & 0x3) !== 0; // O_WRONLY(1) / O_RDWR(2)
          this.linuxFds.set(fd, { data: writable ? new Uint8Array(virtual) : virtual, pos: 0, path: filePath });
          this.writeReg('rax', BigInt(fd));
          log(`open(${filePath}) -> fd=${fd}`);
        }
      } else if (sysNo === 3) {
        // close(fd)
        const fd = Number(BigInt.asIntN(32, arg0));
        this.linuxFds.delete(fd);
        this.writeReg('rax', 0n);
      } else if (sysNo === 8) {
        // lseek(fd, offset, whence)
        const fd = Number(BigInt.asIntN(32, arg0));
        const off = Number(BigInt.asIntN(64, arg1));
        const whence = Number(arg2 & 0x7n);
        const f = this.linuxFds.get(fd);
        if (!f) {
          this.writeReg('rax', retSigned(-9n));
        } else {
          const next = whence === 1 ? f.pos + off : whence === 2 ? f.data.length + off : off;
          f.pos = Math.max(0, Math.min(f.data.length, next));
          this.writeReg('rax', BigInt(f.pos));
        }
      } else if (sysNo === 9) {
        // mmap(addr, length, prot, flags, fd, offset)
        const sz = Math.max(1, Math.min(4 * 1024 * 1024, Number(arg1 & 0xffffffn)));
        const ptr = this.allocHeap(sz);
        // Anonymous private mappings are zeroed; file-backed mappings read from virtual files.
        const mapsAnon = (Number(arg3) & 0x20) !== 0 || Number(arg3) === 0; // MAP_ANONYMOUS / old_mmap
        const fd = Number(BigInt.asIntN(32, arg4));
        const f = !mapsAnon && fd > 2 ? this.linuxFds.get(fd) : undefined;
        if (f) {
          const off = Math.max(0, Number(arg5));
          const slice = f.data.subarray(off, off + sz);
          this.mem.writeBytes(ptr, slice, true);
        }
        this.writeReg('rax', ptr);
        log(`mmap(len=${sz}) -> 0x${ptr.toString(16)}`);
      } else if (sysNo === 10 || sysNo === 11) {
        // mprotect / munmap
        this.writeReg('rax', 0n);
      } else if (sysNo === 4 || sysNo === 5 || sysNo === 6 || sysNo === 262 || sysNo === 332) {
        // stat / fstat / lstat / newfstatat / statx: synthesize a minimal zeroed buffer
        const isFd = sysNo === 5;
        let valid = true;
        if (isFd) valid = this.linuxFds.has(Number(BigInt.asIntN(32, arg0)));
        else {
          const p = sysNo === 4 || sysNo === 6 ? arg0 : sysNo === 262 ? arg1 : arg1;
          const fp = this.mem.readCString(p, 512);
          valid = this.linuxFiles.has(fp) || fp === '/' || fp === '.' || fp.startsWith('/proc/');
        }
        const outPtr = isFd ? arg1 : sysNo === 4 || sysNo === 6 ? arg1 : arg2;
        if (!valid) {
          this.writeReg('rax', retSigned(-2n));
        } else {
          const structLen = sysNo === 332 ? 256 : this.is64 ? 144 : 64;
          for (let i = 0; i < structLen; i++) this.mem.writeU8(outPtr + BigInt(i), 0, true);
          // st_mode at offset 24 (x86-64) / 16 (i386): regular file 0100644
          const modeOff = this.is64 && sysNo !== 332 ? 24n : 16n;
          this.mem.writeInt(outPtr + modeOff, 32, 0o100644n, true);
          this.mem.writeInt(outPtr + modeOff - 8n, 64, 1n, true); // st_nlink
          this.mem.writeInt(outPtr + modeOff + 24n, 64, 4096n, true); // st_size
          this.writeReg('rax', 0n);
        }
      } else if (sysNo === 79) {
        // getcwd(buf, size)
        this.mem.writeCString(arg0, '/');
        this.writeReg('rax', arg0);
      } else if (sysNo === 80 || sysNo === 81) {
        this.writeReg('rax', 0n);
      } else if (sysNo === 89) {
        // readlink(path, buf, bufsiz)
        const fp = this.mem.readCString(arg0, 512);
        const target = fp === '/proc/self/exe' || fp === '/proc/self/cwd' ? '/target.elf' : '';
        if (!target) {
          this.writeReg('rax', retSigned(-22n)); // -EINVAL
        } else {
          const n = Math.min(Number(arg2), target.length);
          this.mem.writeBytes(arg1, new TextEncoder().encode(target.slice(0, n)), true);
          this.writeReg('rax', BigInt(n));
        }
      } else if (sysNo === 96) {
        // gettimeofday(tv, tz)
        this.mem.writeInt(arg0, 64, 1700000000n, true);
        this.mem.writeInt(arg0 + 8n, 64, 0n, true);
        this.writeReg('rax', 0n);
      } else if (sysNo === 21) {
        // access(path, mode)
        const filePath = this.mem.readCString(arg0, 512);
        this.writeReg('rax', this.linuxFiles.has(filePath) ? 0n : retSigned(-2n));
      } else if (sysNo === 39 || sysNo === 186) {
        this.writeReg('rax', 1337n);
      } else if (sysNo === 102 || sysNo === 104 || sysNo === 107 || sysNo === 108) {
        this.writeReg('rax', 1000n);
      } else if (sysNo === 63) {
        // uname(buf)
        this.mem.writeCString(arg0, 'Linux');
        this.mem.writeCString(arg0 + 65n, 'jedi');
        this.mem.writeCString(arg0 + 130n, '4.19.0-jedi');
        this.mem.writeCString(arg0 + 195n, '#1 SMP');
        this.mem.writeCString(arg0 + 260n, this.is64 ? 'x86_64' : 'i686');
        this.writeReg('rax', 0n);
      } else if (sysNo === 158) {
        // arch_prctl(ARCH_SET_FS=0x1002 / ARCH_GET_FS=0x1003 / ARCH_SET_GS / ARCH_GET_GS)
        const code = Number(arg0);
        if (code === 0x1002) {
          this.fsBase = BigInt.asUintN(this.ptrWidth, arg1);
          this.writeReg('rax', 0n);
        } else if (code === 0x1003) {
          this.mem.writeInt(arg1, this.is64 ? 64 : 32, this.fsBase, true);
          this.writeReg('rax', 0n);
        } else if (code === 0x1001) {
          this.gsBase = BigInt.asUintN(this.ptrWidth, arg1);
          this.writeReg('rax', 0n);
        } else if (code === 0x1004) {
          this.mem.writeInt(arg1, this.is64 ? 64 : 32, this.gsBase, true);
          this.writeReg('rax', 0n);
        } else {
          this.writeReg('rax', retSigned(-22n));
        }
        log(`arch_prctl(0x${code.toString(16)})`);
      } else if (sysNo === 228) {
        // clock_gettime(clk_id, timespec*)
        this.mem.writeInt(arg1, 64, 1700000000n, true);
        this.mem.writeInt(arg1 + 8n, 64, 0n, true);
        this.writeReg('rax', 0n);
      } else if (sysNo === 318) {
        // getrandom(buf, buflen, flags): deterministic PRNG bytes
        const len = Math.min(4096, Number(arg1 & 0xfffn));
        for (let i = 0; i < len; i++) {
          this.tscCounter = (this.tscCounter * 6364136223846793005n + 1442695040888963407n) & 0xffffffffffffffffn;
          this.mem.writeU8(arg0 + BigInt(i), Number((this.tscCounter >> 33n) & 0xffn), true);
        }
        this.writeReg('rax', BigInt(len));
      } else if (sysNo === 72) {
        // fcntl(fd, cmd, ...) : report blocking flags for open fds
        const fd = Number(BigInt.asIntN(32, arg0));
        const cmd = Number(arg1);
        if (fd <= 2 || this.linuxFds.has(fd)) {
          this.writeReg('rax', cmd === 1 || cmd === 3 ? 0n : 0n); // F_GETFD/F_GETFL -> 0
        } else {
          this.writeReg('rax', retSigned(-9n));
        }
      } else if (sysNo === 16 || sysNo === 25) {
        // ioctl / mremap: benign no-op
        this.writeReg('rax', 0n);
      } else if (sysNo === 202) {
        // futex: single-threaded emulation wakes/returns EAGAIN for wait
        this.writeReg('rax', retSigned(-11n));
      } else if (sysNo === 218 || sysNo === 273) {
        // set_tid_address / set_robust_list
        this.writeReg('rax', sysNo === 218 ? 1337n : 0n);
      } else if (sysNo === 302) {
        // prlimit64(pid, resource, new_limit, old_limit)
        if (arg3 !== 0n) {
          this.mem.writeInt(arg3, 64, 0xffffffffffffffffn, true);
          this.mem.writeInt(arg3 + 8n, 64, 0xffffffffffffffffn, true);
        }
        this.writeReg('rax', 0n);
      } else if (sysNo === 334) {
        // rseq: report not supported (glibc falls back gracefully)
        this.writeReg('rax', retSigned(-38n));
      } else {
        this.writeReg('rax', retSigned(-38n)); // -ENOSYS
      }
    } else if (m === 'int3' || m === 'ud2' || m === 'hlt') {
      return { status: 'halted', prevIp, nextIp: this.ip };
    }

    this.ip = nextSeqIp;
    return { status: 'ok', prevIp, nextIp: nextSeqIp };
  }
}

/**
 * Isolated bounded x86/x64 virtual-memory CPU sandbox emulator.
 * Supports all 16 GPRs with exact 8/16/32/64-bit sub-registers, PEB/TEB + Win32 API hooks,
 * self-modifying RAM decoding, and Linux syscalls (zero host execution).
 */
export function emulateFunctionInSandbox(
  codeBytes: Uint8Array,
  startVa: bigint,
  is64: boolean,
  options?: {
    maxSteps?: number;
    seedData?: Array<{ va: bigint; bytes: Uint8Array }>;
    stdin?: string | Uint8Array;
    files?: Record<string, string | Uint8Array>;
  }
): FunctionEmulationResult {
  const maxSteps = Math.max(1, Math.min(100_000, options?.maxSteps ?? 10_000));
  const dataRegionStart = is64 ? 0x0000000010010000n : 0x00010000n;
  const cpu = new X86CpuEngine(is64);
  if (options?.stdin !== undefined) {
    cpu.linuxStdin = typeof options.stdin === 'string' ? new TextEncoder().encode(options.stdin) : options.stdin;
  }
  if (options?.files) {
    for (const [k, v] of Object.entries(options.files)) {
      cpu.linuxFiles.set(k, typeof v === 'string' ? new TextEncoder().encode(v) : v);
    }
  }
  cpu.writeReg(is64 ? 'rcx' : 'ecx', dataRegionStart);
  cpu.writeReg(is64 ? 'rsi' : 'esi', dataRegionStart);
  cpu.writeReg(is64 ? 'rdi' : 'edi', dataRegionStart + 0x4000n);
  cpu.setupWin32PebAndModules(startVa & ~0xfffn);

  // Map codeBytes into virtual RAM at startVa (so RAM writes & self-modifying stubs work!)
  cpu.mem.writeBytes(startVa, codeBytes, false);

  for (const seg of options?.seedData ?? []) {
    cpu.mem.writeBytes(seg.va, seg.bytes, false);
  }

  // Push sentinel return address so top-level RET stops cleanly
  const sentinelRet = 0x00dead00n;
  cpu.pushValue(sentinelRet);

  // Fast scan of static immediates for API hash hints
  const decoded = disassembleRange(codeBytes, 0, codeBytes.length, startVa, is64, 16_000);
  const preDecodedMap = new Map<bigint, DecodedInstruction>();
  for (const insn of decoded) {
    preDecodedMap.set(insn.va, insn);
    if (insn.immValue !== undefined) {
      cpu.checkApiHash(insn.immValue);
    }
  }

  cpu.ip = startVa;
  let steps = 0;
  let stopReason: FunctionEmulationResult['stopReason'] = 'end_of_code';

  const deadline = Date.now() + 5000;
  while (steps < maxSteps) {
    if ((steps & 0x3ff) === 0 && Date.now() > deadline) {
      stopReason = 'step_limit';
      break;
    }
    steps++;
    const res = cpu.step(preDecodedMap, sentinelRet);
    if (res.status === 'ret') {
      stopReason = 'ret';
      break;
    }
    if (res.status === 'unmapped') {
      stopReason = 'end_of_code';
      break;
    }
    if (res.status === 'halted') {
      stopReason = 'unsupported_halted';
      break;
    }
  }

  if (steps >= maxSteps) {
    stopReason = 'step_limit';
  }

  const resolvedStringsSet = new Set<string>(cpu.mem.collectDirtyStrings());
  // Also scan ASCII packed directly into sequential `mov [mem], imm32` stack-string immediates
  let inlineBytes: number[] = [];
  const flushInline = () => {
    if (inlineBytes.length >= 4) {
      const ascii = String.fromCharCode(...inlineBytes.filter((b) => b >= 0x20 && b <= 0x7e)).trim();
      if (ascii.length >= 4) resolvedStringsSet.add(ascii);
    }
    inlineBytes = [];
  };
  for (const insn of decoded) {
    if (insn.mnemonic === 'mov' && insn.immValue !== undefined && insn.operands.includes('[')) {
      let v = insn.immValue;
      for (let k = 0; k < 4; k++) {
        const b = Number(v & 0xffn);
        if (b >= 0x20 && b <= 0x7e) {
          inlineBytes.push(b);
        } else if (b === 0) {
          flushInline();
          break;
        }
        v >>= 8n;
      }
    } else if (insn.mnemonic !== 'nop') {
      flushInline();
    }
  }
  flushInline();

  const finalRegisters: Record<string, string> = {};
  for (const r of ALL_GPRS) {
    finalRegisters[r] = `0x${(cpu.regs.get(r) ?? 0n).toString(16)}`;
  }

  const writtenRegions = cpu.mem
    .getWrittenRegions(cpu.stackMin, cpu.stackMax)
    .map((r) => ({ va: `0x${r.va.toString(16)}`, size: r.bytes.length }));

  return {
    startVa: `0x${startVa.toString(16)}`,
    stepsExecuted: steps,
    maxSteps,
    stopReason,
    resolvedStrings: [...resolvedStringsSet],
    resolvedApis: [...cpu.resolvedApisMap.values()],
    finalRegisters,
    executionLog: cpu.executionLog.slice(0, 50),
    writtenRegions,
    syscalls: cpu.syscalls,
    stdout: cpu.linuxStdout,
    stderr: cpu.linuxStderr,
    exitCode: cpu.linuxExitCode,
  };
}


const ELF_MACHINE_NAMES: Record<number, string> = {
  3: 'x86',
  62: 'x86-64',
};

/**
 * Bounded static Linux ELF loader + syscall emulator (x86 and x86-64) with zero host
 * execution. Maps PT_LOAD segments into sparse virtual RAM, builds a SysV initial stack
 * (argc/argv/envp/auxv), and intercepts Linux syscalls (read/write/open/brk/mmap/exit...).
 * Best suited to static ET_EXEC / simple ET_DYN binaries and raw syscall harnesses.
 */
export function emulateLinuxElfInSandbox(
  elfBytes: Uint8Array,
  options?: {
    argv?: string[];
    env?: Record<string, string>;
    stdin?: string | Uint8Array;
    files?: Record<string, string | Uint8Array>;
    maxSteps?: number;
    baseAddress?: bigint;
  },
): LinuxElfEmulationResult {
  const emptyResult = (
    overrides: Partial<LinuxElfEmulationResult>,
  ): LinuxElfEmulationResult => ({
    format: 'ELF64',
    machine: 'unknown',
    is64: true,
    entryVa: '0x0',
    stepsExecuted: 0,
    maxSteps: 0,
    stopReason: 'unsupported_elf',
    exitCode: null,
    stdout: '',
    stderr: '',
    syscalls: [],
    finalRegisters: {},
    executionLog: [],
    mappedSegments: [],
    ...overrides,
  });

  const len = elfBytes.length;
  if (len < 52) return emptyResult({});
  const view = new DataView(elfBytes.buffer, elfBytes.byteOffset, elfBytes.byteLength);
  if (!(elfBytes[0] === 0x7f && elfBytes[1] === 0x45 && elfBytes[2] === 0x4c && elfBytes[3] === 0x46)) {
    return emptyResult({});
  }
  const elfClass = elfBytes[4]; // 1=32, 2=64
  const is64 = elfClass === 2;
  if (elfClass !== 1 && elfClass !== 2) return emptyResult({});
  if (elfBytes[5] !== 1) return emptyResult({}); // little-endian only
  const machineId = view.getUint16(18, true);
  const machineName = ELF_MACHINE_NAMES[machineId];
  const reportedMachine = machineName || `EM_${machineId}`;
  if (!machineName) {
    return emptyResult({ format: is64 ? 'ELF64' : 'ELF32', machine: reportedMachine, is64 });
  }
  const eType = view.getUint16(16, true);
  const maxSteps = Math.max(50, Math.min(500_000, options?.maxSteps ?? 120_000));

  const entry = is64 ? view.getBigUint64(24, true) : BigInt(view.getUint32(24, true));
  const phoff = is64 ? view.getBigUint64(32, true) : BigInt(view.getUint32(28, true));
  const phentsize = is64 ? view.getUint16(54, true) : view.getUint16(42, true);
  const phnum = is64 ? view.getUint16(56, true) : view.getUint16(44, true);

  const cpu = new X86CpuEngine(is64);
  // Place heap well above typical static loading addresses (ET_EXEC) / load bias.
  const baseBias = options?.baseAddress ?? (eType === 3 ? (is64 ? 0x555555554000n : 0x00400000n) : 0n);
  cpu.heapCursor = eType === 3
    ? baseBias + 0x4000000n
    : (is64 ? 0x0000000003000000n : 0x03000000n);
  cpu.heapLimit = cpu.heapCursor + 0x4000000n;
  cpu.linuxBrkStart = cpu.heapCursor;
  cpu.linuxBrk = cpu.heapCursor;

  if (options?.stdin !== undefined) {
    cpu.linuxStdin = typeof options.stdin === 'string' ? new TextEncoder().encode(options.stdin) : options.stdin;
  }
  if (options?.files) {
    for (const [k, v] of Object.entries(options.files)) {
      cpu.linuxFiles.set(k, typeof v === 'string' ? new TextEncoder().encode(v) : v);
    }
  }

  const mappedSegments: Array<{ va: string; size: number; fileSize: number }> = [];
  if (eType !== 2 && eType !== 3) {
    return emptyResult({ format: is64 ? 'ELF64' : 'ELF32', machine: reportedMachine, is64, maxSteps });
  }
  if (phoff + BigInt(phnum) * BigInt(phentsize) > BigInt(len)) {
    return emptyResult({ format: is64 ? 'ELF64' : 'ELF32', machine: reportedMachine, is64, maxSteps });
  }

  // Map a copy of the ELF header so AT_PHDR-style header reads and dynamic metadata work.
  const headerSize = Math.min(len, 64 * 1024);
  cpu.mem.writeBytes(baseBias, elfBytes.subarray(0, headerSize), false);

  for (let i = 0; i < phnum; i++) {
    const off = Number(phoff) + i * phentsize;
    if (off + phentsize > len) break;
    const pType = view.getUint32(off, true);
    if (pType !== 1) continue; // PT_LOAD
    const pFlags = is64 ? view.getUint32(off + 4, true) : view.getUint32(off + 24, true);
    void pFlags;
    const pOffset = is64 ? Number(view.getBigUint64(off + 8, true)) : view.getUint32(off + 4, true);
    const pVaddr = is64 ? view.getBigUint64(off + 16, true) : BigInt(view.getUint32(off + 8, true));
    const pFilesz = is64 ? Number(view.getBigUint64(off + 32, true)) : view.getUint32(off + 16, true);
    const pMemsz = is64 ? Number(view.getBigUint64(off + 40, true)) : view.getUint32(off + 20, true);
    if (pMemsz <= 0 || pMemsz > 512 * 1024 * 1024) continue;
    const va = pVaddr + baseBias;
    const filePart = Math.min(pFilesz, pMemsz, Math.max(0, len - pOffset));
    if (filePart > 0) {
      cpu.mem.writeBytes(va, elfBytes.subarray(pOffset, pOffset + filePart), false);
    }
    // Ensure BSS pages are mapped (sparse memory already reads as zero; only mark
    // pages strictly past the file-backed tail, never overwrite file data at va).
    if (pMemsz > filePart) {
      cpu.mem.writeU8(va + BigInt(filePart), 0, false);
      cpu.mem.writeU8(va + BigInt(pMemsz - 1), 0, false);
      for (let pg = (filePart + 0xfff) & ~0xfff; pg < pMemsz; pg += 0x1000) {
        cpu.mem.writeU8(va + BigInt(pg), 0, false);
      }
    }
    mappedSegments.push({ va: `0x${va.toString(16)}`, size: pMemsz, fileSize: filePart });
  }

  // Build initial SysV stack: argc, argv[], NULL, envp[], NULL, auxv[].
  const argv = [options?.argv?.[0] ?? 'target.elf', ...(options?.argv?.slice(1) ?? [])];
  const envPairs = Object.entries(options?.env ?? {}).map(([k, v]) => `${k}=${v}`);
  const rndAddr = cpu.stackMax - 0x800n;
  for (let i = 0; i < 16; i++) cpu.mem.writeU8(rndAddr + BigInt(i), (i * 37 + 11) & 0xff, false);
  const randomVa = rndAddr;

  const strPtrs: bigint[] = [];
  let strCursor = rndAddr - 0x10n;
  const writeStackStr = (text: string): bigint => {
    const bytes = new TextEncoder().encode(text + '\0');
    strCursor -= BigInt(bytes.length);
    strCursor &= ~0x7n;
    cpu.mem.writeBytes(strCursor, bytes, false);
    return strCursor;
  };
  const argvPtrs = argv.map((a) => writeStackStr(a));
  const envPtrs = envPairs.map((e) => writeStackStr(e));

  const auxv: Array<[number, bigint]> = [
    [3, baseBias + phoff], // AT_PHDR
    [4, BigInt(phentsize)], // AT_PHENT
    [5, BigInt(phnum)], // AT_PHNUM
    [6, 4096n], // AT_PAGESZ
    [9, entry + baseBias], // AT_ENTRY
    [11, 1000n], // AT_UID
    [12, 1000n], // AT_EUID
    [13, 1000n], // AT_GID
    [14, 1000n], // AT_EGID
    [23, 0n], // AT_SECURE
    [25, randomVa], // AT_RANDOM
    [0, 0n], // AT_NULL
  ];
  const wordSize = is64 ? 8 : 4;
  const words: bigint[] = [
    BigInt(argv.length),
    ...argvPtrs,
    0n,
    ...envPtrs,
    0n,
    ...auxv.flatMap(([k, v]) => [BigInt(k), v]),
  ];
  let sp = (strCursor - BigInt(words.length * wordSize) - 0x40n) & ~0xfn;
  // SysV ABI requires RSP 16-byte aligned at _start entry.
  if (sp % 16n !== 0n) sp -= 8n;
  for (let i = 0; i < words.length; i++) {
    cpu.mem.writeInt(sp + BigInt(i * wordSize), wordSize * 8 as 32 | 64, words[i], false);
  }
  cpu.regs.set('rsp', sp);
  cpu.regs.set('rbp', 0n);
  cpu.ip = entry + baseBias;
  strPtrs.length = 0;

  let stopReason: LinuxElfEmulationResult['stopReason'] = 'step_limit';
  let steps = 0;
  const deadline = Date.now() + 5000;
  while (steps < maxSteps) {
    if ((steps & 0x3ff) === 0 && Date.now() > deadline) {
      stopReason = 'step_limit';
      break;
    }
    steps++;
    const res = cpu.step();
    if (cpu.linuxExitCode !== null) {
      stopReason = 'exit';
      break;
    }
    if (res.status === 'ret') {
      stopReason = 'ret';
      break;
    }
    if (res.status === 'halted') {
      stopReason = 'halted';
      break;
    }
    if (res.status === 'unmapped') {
      stopReason = 'unmapped';
      break;
    }
  }

  const finalRegisters: Record<string, string> = {};
  for (const r of ALL_GPRS) {
    finalRegisters[r] = `0x${(cpu.regs.get(r) ?? 0n).toString(16)}`;
  }

  return {
    format: is64 ? 'ELF64' : 'ELF32',
    machine: reportedMachine,
    is64,
    entryVa: `0x${(entry + baseBias).toString(16)}`,
    stepsExecuted: steps,
    maxSteps,
    stopReason,
    exitCode: cpu.linuxExitCode,
    stdout: cpu.linuxStdout,
    stderr: cpu.linuxStderr,
    syscalls: cpu.syscalls,
    finalRegisters,
    executionLog: cpu.executionLog.slice(0, 120),
    mappedSegments,
    writtenRegions: cpu.mem
      .getWrittenRegions(cpu.stackMin, cpu.stackMax)
      .map((r) => ({ va: `0x${r.va.toString(16)}`, size: r.bytes.length })),
  };
}

function readAscii(bytes: Uint8Array, off: number, max = 8): string {
  let out = '';
  for (let i = 0; i < max && off + i < bytes.length; i++) {
    const c = bytes[off + i];
    if (c === 0) break;
    out += String.fromCharCode(c);
  }
  return out;
}

/**
 * Full isolated PE32/PE32+ image emulator designed for generic unpacker-stub emulation (OEP + section dump).
 * Maps headers + all sections at their authentic `ImageBase` VA, sets up Win32 PEB + TEB + IAT thunks,
 * and steps from `AddressOfEntryPoint` until control transfers into newly written/unpacked memory or another section.
 */
export function emulatePeImageInSandbox(
  peBytes: Uint8Array,
  options?: { maxSteps?: number }
): PeStubEmulationResult | null {
  if (peBytes.length < 0x80 || peBytes[0] !== 0x4d || peBytes[1] !== 0x5a) return null;
  const view = new DataView(peBytes.buffer, peBytes.byteOffset, peBytes.byteLength);
  const eLfanew = view.getUint32(0x3c, true);
  if (eLfanew < 0x40 || eLfanew + 24 > peBytes.length) return null;
  if (view.getUint32(eLfanew, true) !== 0x00004550) return null;

  const coff = eLfanew + 4;
  const machine = view.getUint16(coff, true);
  if (machine !== 0x14c && machine !== 0x8664) return null;
  const numSections = view.getUint16(coff + 2, true);
  const optSize = view.getUint16(coff + 16, true);
  const opt = coff + 20;
  const magic = view.getUint16(opt, true);
  const is64 = magic === 0x20b;
  if (!is64 && magic !== 0x10b) return null;

  const sizeOfHeaders = Math.min(peBytes.length, view.getUint32(opt + 60, true) || optSize + opt);
  const entryRva = view.getUint32(opt + 16, true);
  const imageBase = is64 ? view.getBigUint64(opt + 24, true) : BigInt(view.getUint32(opt + 28, true));

  const sections: PeStubEmulationResult['sections'] = [];
  const shOff = opt + optSize;
  for (let i = 0; i < numSections; i++) {
    const o = shOff + i * 40;
    if (o + 40 > peBytes.length) break;
    sections.push({
      name: readAscii(peBytes, o, 8),
      virtualSize: view.getUint32(o + 8, true),
      virtualAddress: view.getUint32(o + 12, true),
      rawSize: view.getUint32(o + 16, true),
      rawPointer: view.getUint32(o + 20, true),
      characteristics: view.getUint32(o + 36, true),
    });
  }

  const cpu = new X86CpuEngine(is64);
  cpu.setupWin32PebAndModules(imageBase);

  // Map PE headers + all sections at ImageBase
  cpu.mem.writeBytes(imageBase, peBytes.subarray(0, sizeOfHeaders), false);
  for (const sec of sections) {
    if (sec.rawPointer > 0 && sec.rawSize > 0 && sec.rawPointer < peBytes.length) {
      const end = Math.min(peBytes.length, sec.rawPointer + sec.rawSize);
      cpu.mem.writeBytes(
        imageBase + BigInt(sec.virtualAddress),
        peBytes.subarray(sec.rawPointer, end),
        false
      );
    } else if (sec.virtualSize > 0) {
      // Zero-reserve virtual sections (e.g. UPX0) so reads/writes map cleanly
      cpu.mem.writeU8(imageBase + BigInt(sec.virtualAddress), 0, false);
    }
  }

  // Bind declared IAT slots if present so stub calls into kernel32 imports resolve dynamically
  const rvaToOff = (rva: number): number | null => {
    for (const s of sections) {
      const span = Math.max(s.virtualSize, s.rawSize);
      if (rva >= s.virtualAddress && rva < s.virtualAddress + span) {
        const delta = rva - s.virtualAddress;
        if (delta < s.rawSize) return s.rawPointer + delta;
      }
    }
    return null;
  };
  const ddBase = opt + (is64 ? 112 : 96);
  const impDirRva = ddBase + 12 <= peBytes.length ? view.getUint32(ddBase + 8, true) : 0;
  const impDirOff = impDirRva > 0 ? rvaToOff(impDirRva) : null;
  if (impDirOff !== null) {
    for (let d = impDirOff; d + 20 <= peBytes.length; d += 20) {
      const nameRva = view.getUint32(d + 12, true);
      const firstThunkRva = view.getUint32(d + 16, true);
      if (nameRva === 0 && firstThunkRva === 0) break;
      const nameOff = rvaToOff(nameRva);
      const dllName = nameOff !== null ? readAscii(peBytes, nameOff, 64) || 'kernel32.dll' : 'kernel32.dll';
      const origThunkRva = view.getUint32(d, true) || firstThunkRva;
      let iatCursor = firstThunkRva;
      let intCursor = origThunkRva;
      const stride = is64 ? 8 : 4;
      for (let k = 0; k < 512; k++) {
        const intOff = rvaToOff(intCursor);
        if (intOff === null || intOff + stride > peBytes.length) break;
        const val = is64 ? view.getBigUint64(intOff, true) : BigInt(view.getUint32(intOff, true));
        if (val === 0n) break;
        const ordFlag = is64 ? 0x8000000000000000n : 0x80000000n;
        let fnName = '';
        if ((val & ordFlag) !== 0n) {
          fnName = `Ordinal_${(val & 0xffffn).toString(10)}`;
        } else {
          const hintOff = rvaToOff(Number(val & 0x7fffffffn));
          if (hintOff !== null) fnName = readAscii(peBytes, hintOff + 2, 128);
        }
        if (fnName) {
          const stubVa = cpu.allocSyntheticStub(dllName, fnName);
          cpu.mem.writeInt(imageBase + BigInt(iatCursor), cpu.ptrWidth, stubVa, false);
        }
        iatCursor += stride;
        intCursor += stride;
      }
    }
  }

  const entryVa = imageBase + BigInt(entryRva);
  const entrySection = sections.find(
    (s) => entryRva >= s.virtualAddress && entryRva < s.virtualAddress + Math.max(s.virtualSize, s.rawSize)
  );
  const sentinelRet = 0x00dead01n;
  cpu.pushValue(sentinelRet);
  cpu.ip = entryVa;

  const maxSteps = Math.max(100, Math.min(200_000, options?.maxSteps ?? 120_000));
  let steps = 0;
  let oepVa: bigint | null = null;
  let stopReason: PeStubEmulationResult['stopReason'] = 'step_limit';

  const deadline = Date.now() + 5000;
  while (steps < maxSteps) {
    if ((steps & 0x3ff) === 0 && Date.now() > deadline) {
      stopReason = 'step_limit';
      break;
    }
    steps++;
    const res = cpu.step(undefined, sentinelRet);
    if (res.targetJump !== undefined && res.targetJump !== 0n) {
      const target = res.targetJump;
      // Detect OEP jump: either jumping directly into dynamically written/decrypted memory
      // OR leaving the packed EP section after unpacking writes.
      if (cpu.mem.totalWrittenBytes >= 1) {
        const targetDirty = cpu.mem.isAddressDirty(target);
        const targetRva = Number(target - imageBase);
        const leftEpSection =
          cpu.mem.totalWrittenBytes >= 16 &&
          entrySection &&
          (targetRva < entrySection.virtualAddress ||
            targetRva >= entrySection.virtualAddress + Math.max(entrySection.virtualSize, entrySection.rawSize)) &&
          targetRva >= 0x1000 &&
          targetRva < 0x2000000;
        if (targetDirty || leftEpSection) {
          oepVa = target;
          stopReason = 'oep_jump';
          cpu.executionLog.push(
            `0x${res.prevIp.toString(16)}: OEP détecté -> 0x${target.toString(16)} (${cpu.mem.totalWrittenBytes} o décompressés)`
          );
          break;
        }
      }
    }
    if (res.status === 'ret') {
      stopReason = 'ret';
      break;
    }
    if (res.status === 'halted' || res.status === 'unmapped') {
      stopReason = 'halted';
      break;
    }
  }

  return {
    imageBase,
    entryVa,
    is64,
    oepVa,
    oepRva: oepVa !== null ? Number(oepVa - imageBase) : null,
    stepsExecuted: steps,
    stopReason,
    resolvedApis: [...cpu.resolvedApisMap.values()],
    writtenRegions: cpu.mem.getWrittenRegions(cpu.stackMin, cpu.stackMax),
    totalWrittenBytes: cpu.mem.totalWrittenBytes,
    executionLog: cpu.executionLog.slice(0, 60),
    readMappedSlice: (va: bigint, size: number) => cpu.mem.readBytes(va, size),
    sections,
  };
}
