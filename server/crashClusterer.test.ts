import assert from 'node:assert/strict';
import test from 'node:test';
import {
  clusterCrashes,
  normalizeBacktraceFrame,
  normalizeFaultingInstruction,
  normalizeOrigin,
  summarizeCrashClusters,
  type CrashSample,
} from './crashClusterer.ts';

test('crashClusterer: normalise instruction, cadre de pile et origines', () => {
  assert.equal(normalizeFaultingInstruction('0x4012ab: mov eax, [rcx+0x10]'), 'mov eax, [rcx]');
  assert.equal(normalizeFaultingInstruction('4012ab: MOV EAX, [RCX+0x8]'), 'mov eax, [rcx]');
  assert.equal(normalizeFaultingInstruction('mov eax, [rcx+0x28] @ 0x4099ff'), 'mov eax, [rcx]');
  assert.equal(normalizeBacktraceFrame('#0 0x555555556789 in parse_packet /src/parser.c:42'), 'parse_packet');
  assert.equal(normalizeBacktraceFrame('parse_packet (src/parser.c:42)'), 'parse_packet');
  assert.equal(normalizeBacktraceFrame('0x4012ab in parse_packet+0x1a'), 'parse_packet');
  assert.equal(normalizeOrigin('malloc@0x401020'), 'malloc');
  assert.equal(normalizeOrigin('malloc (src/alloc.c:17)'), 'malloc');
  assert.equal(normalizeOrigin('fread (src/http.c:42)'), 'fread');
  assert.deepEqual(clusterCrashes([]), []);
});

test('crashClusterer: regroupe 20 crashs synthétiques en 6 clusters dont 4 groupes de doublons', () => {
  const items: CrashSample[] = [
    // Groupe 1 : 6 doublons SIGSEGV heap-buffer-overflow dans parse_packet
    {
      id: 'g1-0',
      signal: 'SIGSEGV',
      asanType: 'heap-buffer-overflow',
      faultingInstruction: '0x4012ab: mov eax, [rcx+0x10]',
      backtrace: ['#0 0x555555556789 in parse_packet /src/parser.c:42', '#1 main /src/main.c:10'],
      allocationOrigin: 'malloc@0x401020',
      inputOrigin: 'read_packet@0x402100',
    },
    {
      id: 'g1-1',
      signal: 'sigsegv',
      asanType: 'AddressSanitizer: heap buffer overflow',
      faultingInstruction: '0x4099ff: mov eax, [rcx+0x28]',
      backtrace: ['parse_packet (src/parser.c:42)'],
      allocationOrigin: 'malloc (src/alloc.c:17)',
      inputOrigin: 'read_packet (src/net.c:99)',
    },
    {
      id: 'g1-2',
      signal: 'SIGSEGV',
      asanType: 'heap_buffer_overflow',
      faultingInstruction: 'mov eax, [rcx+0x0] @ 0x555555556789',
      backtrace: ['__asan_report_load4', '0x4012ab in parse_packet+0x1a'],
      allocationOrigin: 'malloc@0x401030',
      inputOrigin: 'read_packet@0x402180',
    },
    {
      id: 'g1-3',
      signal: 'SIGSEGV',
      asanType: 'heap-buffer-overflow',
      faultingInstruction: '0x00000000004012ab: MOV EAX, [RCX + 0x20]',
      backtrace: ['#0 0x4012ab in parse_packet', '#1 0x401000 in main'],
      allocationOrigin: 'malloc@0x401040',
      inputOrigin: 'read_packet@0x402200',
    },
    {
      id: 'g1-4',
      signal: 'SIGSEGV',
      asanType: 'heap-buffer-overflow',
      faultingInstruction: 'mov eax, [rcx] @ 0x4012ab',
      backtrace: ['parse_packet+0x12 (/build/src/parser.c:42)'],
      allocationOrigin: 'malloc@0x401050',
      inputOrigin: 'read_packet@0x402300',
    },
    {
      id: 'g1-5',
      signal: 'SIGSEGV',
      asanType: 'heap-buffer-overflow',
      faultingInstruction: '0x4012ab: mov eax, [rcx+0x8]',
      backtrace: ['#0 parse_packet /src/parser.c:42'],
      allocationOrigin: 'malloc@0x401060',
      inputOrigin: 'read_packet@0x402400',
    },

    // Groupe 2 : 5 doublons stack-buffer-overflow dans decode_frame
    {
      id: 'g2-0',
      signal: 'SIGSEGV',
      asanType: 'stack-buffer-overflow',
      faultingInstruction: '0x402100: movzx edx, byte ptr [rdi+rax*1+0x0]',
      backtrace: ['#0 0x402100 in decode_frame /src/decode.c:88'],
      allocationOrigin: 'stack_alloc@0x402000',
      inputOrigin: 'recv_frame@0x403000',
    },
    {
      id: 'g2-1',
      signal: 'SIGSEGV',
      asanType: 'stack_buffer_overflow',
      faultingInstruction: '0x4021ff: movzx edx, byte ptr [rdi+rax*1+0x10]',
      backtrace: ['decode_frame (src/decode.c:88)'],
      allocationOrigin: 'stack_alloc (src/decode.c:77)',
      inputOrigin: 'recv_frame (src/net.c:12)',
    },
    {
      id: 'g2-2',
      signal: 'SIGSEGV',
      asanType: 'stack-buffer-overflow',
      faultingInstruction: 'movzx edx, byte ptr [rdi+rax*1+0x20] @ 0x402100',
      backtrace: ['__asan_report_load1', 'decode_frame+0x2f'],
      allocationOrigin: 'stack_alloc@0x402080',
      inputOrigin: 'recv_frame@0x403100',
    },
    {
      id: 'g2-3',
      signal: 'SIGSEGV',
      asanType: 'stack-buffer-overflow',
      faultingInstruction: '0x402200: movzx edx, byte ptr [rdi+rax*1+0x8]',
      backtrace: ['#0 0x402200 in decode_frame /src/decode.c:88'],
      allocationOrigin: 'stack_alloc@0x402090',
      inputOrigin: 'recv_frame@0x403200',
    },
    {
      id: 'g2-4',
      signal: 'SIGSEGV',
      asanType: 'stack-buffer-overflow',
      faultingInstruction: 'movzx edx, byte ptr [rdi+rax*1+0x4]',
      backtrace: ['decode_frame (src/decode.c:90)'],
      allocationOrigin: 'stack_alloc@0x4020a0',
      inputOrigin: 'recv_frame@0x403300',
    },

    // Groupe 3 : 4 doublons use-after-free dans dispatch_event
    {
      id: 'g3-0',
      signal: 'SIGSEGV',
      asanType: 'heap-use-after-free',
      faultingInstruction: '0x403100: mov rax, [rdi+0x18]',
      backtrace: ['#0 0x403100 in dispatch_event /src/event.c:120'],
      allocationOrigin: 'alloc_event@0x404000',
      inputOrigin: 'poll_events@0x404100',
    },
    {
      id: 'g3-1',
      signal: 'SIGSEGV',
      asanType: 'heap_use_after_free',
      faultingInstruction: '0x4031ff: mov rax, [rdi+0x20]',
      backtrace: ['dispatch_event (src/event.c:120)'],
      allocationOrigin: 'alloc_event (src/event.c:80)',
      inputOrigin: 'poll_events (src/event.c:150)',
    },
    {
      id: 'g3-2',
      signal: 'SIGSEGV',
      asanType: 'heap-use-after-free',
      faultingInstruction: 'mov rax, [rdi+0x8] @ 0x403100',
      backtrace: ['__asan_report_load8', 'dispatch_event+0x11'],
      allocationOrigin: 'alloc_event@0x404020',
      inputOrigin: 'poll_events@0x404200',
    },
    {
      id: 'g3-3',
      signal: 'SIGSEGV',
      asanType: 'heap-use-after-free',
      faultingInstruction: '0x403180: mov rax, [rdi+0x10]',
      backtrace: ['#0 dispatch_event /src/event.c:120'],
      allocationOrigin: 'alloc_event@0x404040',
      inputOrigin: 'poll_events@0x404300',
    },

    // Groupe 4 : 3 doublons sans origine (confiance moyenne)
    {
      id: 'g4-0',
      signal: 'SIGSEGV',
      faultingInstruction: '0x405100: rep movsb',
      backtrace: ['#0 0x405100 in copy_payload /src/copy.c:12'],
    },
    {
      id: 'g4-1',
      signal: 'SIGSEGV',
      faultingInstruction: '0x4051ff: rep movsb',
      backtrace: ['copy_payload (src/copy.c:12)'],
    },
    {
      id: 'g4-2',
      signal: 'SIGSEGV',
      faultingInstruction: 'rep movsb @ 0x405100',
      backtrace: ['__asan_memcpy', 'copy_payload+0x20'],
    },

    // Deux singletons distincts
    {
      id: 'u1',
      signal: 'SIGILL',
      asanType: 'illegal-instruction',
      faultingInstruction: '0x406000: ud2',
      backtrace: ['#0 0x406000 in trap_handler /src/trap.c:5'],
      allocationOrigin: 'jit_compile@0x407000',
      inputOrigin: 'eval_expr@0x408000',
    },
    {
      id: 'u2',
      signal: 'SIGFPE',
      faultingInstruction: '0x406100: div ecx',
      backtrace: ['#0 0x406100 in divide_numbers /src/math.c:9'],
    },
  ];

  assert.equal(items.length, 20);
  const clusters = clusterCrashes(items);
  assert.equal(clusters.length, 6);
  assert.deepEqual(
    clusters.map((c) => c.size),
    [6, 5, 4, 3, 1, 1],
  );

  const first = clusters[0];
  assert.equal(first.memberIds.length, 6);
  assert.ok(first.memberIds.includes('g1-0') && first.memberIds.includes('g1-5'));
  assert.equal(first.representative.id, 'g1-0');
  assert.equal(first.confidence, 'haute');
  assert.equal(first.normalized.instruction, 'mov eax, [rcx]');
  assert.equal(first.normalized.mainFrame, 'parse_packet');
  assert.equal(first.normalized.allocationOrigin, 'malloc');
  assert.equal(first.normalized.inputOrigin, 'read_packet');
  assert.match(first.rootCause, /SIGSEGV/);
  assert.match(first.rootCause, /heap-buffer-overflow/);
  assert.match(first.rootCause, /parse_packet/);
  assert.match(first.rootCause, /malloc/);
  assert.match(first.rootCause, /read_packet/);

  assert.equal(clusters[1].normalized.asanType, 'stack-buffer-overflow');
  assert.equal(clusters[1].normalized.mainFrame, 'decode_frame');
  assert.equal(clusters[1].confidence, 'haute');

  assert.equal(clusters[2].normalized.asanType, 'heap-use-after-free');
  assert.equal(clusters[2].normalized.mainFrame, 'dispatch_event');
  assert.equal(clusters[2].confidence, 'haute');

  assert.equal(clusters[3].normalized.mainFrame, 'copy_payload');
  assert.equal(clusters[3].confidence, 'moyenne');
  assert.match(clusters[3].rootCause, /rep movsb/);

  assert.deepEqual(
    clusters.slice(4).map((c) => c.representative.id).sort(),
    ['u1', 'u2'],
  );
  const singletonU1 = clusters.find((c) => c.representative.id === 'u1')!;
  assert.equal(singletonU1.confidence, 'haute');
  const singletonU2 = clusters.find((c) => c.representative.id === 'u2')!;
  assert.equal(singletonU2.confidence, 'moyenne');

  const summary = summarizeCrashClusters(items);
  assert.equal(summary.totalCrashes, 20);
  assert.equal(summary.uniqueClusters, 6);
  assert.equal(summary.duplicatesRemoved, 14);
});

test('crashClusterer: mêmes instruction/signal mais origine d’entrée différente => clusters séparés', () => {
  const base = {
    signal: 'SIGSEGV',
    faultingInstruction: '0x401000: mov eax, [rcx+0x8]',
    backtrace: ['crash_here (src/a.c:10)'],
  };
  const clusters = clusterCrashes([
    { ...base, id: 'a', inputOrigin: 'input_a@0x402000' },
    { ...base, id: 'b', inputOrigin: 'input_b@0x403000' },
    { ...base, id: 'c', inputOrigin: 'input_a@0x402100' },
  ]);
  assert.equal(clusters.length, 2);
  assert.equal(clusters[0].size, 2);
  assert.deepEqual(clusters[0].memberIds, ['a', 'c']);
  assert.equal(clusters[1].size, 1);
  assert.equal(clusters[1].memberIds[0], 'b');
  assert.match(clusters[0].rootCause, /input_a/);
});
