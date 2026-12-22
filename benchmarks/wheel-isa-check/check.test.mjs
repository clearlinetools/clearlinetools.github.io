import assert from 'node:assert/strict';
import test from 'node:test';
import zlib from 'node:zlib';
import {
  analyzeElf64, analyzeWheelBytes, claimedGlibc, classifyBinary, isElf64X86_64, ruleThresholds, scanX86_64Code, version,
} from './check.mjs';

const hex = (s) => Buffer.from(s, 'hex');
const repeat = (buf, n) => Buffer.concat(Array(n).fill(buf));
const SSE = hex('660f6f00'); // movdqa
const AVX2 = hex('c5fc2800'); // vmovaps ymm
const AVX512 = hex('62f17e486f00'); // vmovdqu32 zmm
const CPUID = hex('0fa2');
const XGETBV = hex('0f01d0');
const AX = 0x6; // SHF_ALLOC | SHF_EXECINSTR
const SO = 'demo/_native.cpython-312-x86_64-linux-gnu.so';
const WHL = 'demo-1.0-cp312-cp312-manylinux_2_17_x86_64.whl';
const inflate = { nodeInflate: (b) => new Uint8Array(zlib.inflateRawSync(b)) };

// One instruction per entry: [hex bytes, class]. Shared verbatim with test_wheel_isa_check.py.
const GOLDEN = [
  ['55', ''], ['4889e5', ''], ['4883ec20', ''], ['488b042578563412', ''],
  ['48b88877665544332211', ''], ['66b83412', ''], ['f6050000000001', ''], ['f7d8', ''],
  ['e800000000', ''], ['0f8400000000', ''], ['662e0f1f840000000000', ''], ['f30f1efa', ''],
  ['c5f877', ''], ['c4e278f2c1', ''], ['c5f890c8', 'mask'], ['62f17c4858c1', 'evex'],
  ['62f37d4825c1ff', 'evex'], ['c5fc58c1', 'vex'], ['c4e37d06c120', 'vex'], ['c5f9d6442410', 'vex'],
  ['660f3a0fc104', 'legacy'], ['660f3800c1', 'legacy'], ['0f58c1', 'legacy'], ['f20f104c2408', 'legacy'],
  ['0fa2', 'cpuid'], ['0f01d0', 'xgetbv'], ['c3', ''],
];

/**
 * Build an ELF64 x86-64 .so (port of make_elf64 in test_wheel_isa_check.py).
 * `code` is .text bytes or a list of [name, bytes, sh_flags].
 */
function makeElf64(code, { ifunc = false, glibc = ['GLIBC_2.17'], segment = false, irelative = 0, imports = [] } = {}) {
  if (Buffer.isBuffer(code)) code = [['.text', code, AX]];
  const offsets = {};
  let dynstr = Buffer.from([0]);
  for (const s of ['PyInit_demo', ...glibc, ...imports]) {
    offsets[s] = dynstr.length;
    dynstr = Buffer.concat([dynstr, Buffer.from(`${s}\0`, 'latin1')]);
  }
  const sym = (name, info, shndx) => {
    const b = Buffer.alloc(24);
    b.writeUInt32LE(name, 0);
    b[4] = info;
    b.writeUInt16LE(shndx, 6);
    return b;
  };
  const syms = [Buffer.alloc(24), sym(offsets.PyInit_demo, 0x12, 1)];
  if (ifunc) syms.push(sym(offsets.PyInit_demo, 0x1a, 1));
  for (const name of imports) syms.push(sym(offsets[name], 0x10, 0));
  const dynsym = Buffer.concat(syms);

  const verneed = Buffer.alloc(16 + 16 * glibc.length);
  verneed.writeUInt16LE(1, 0);
  verneed.writeUInt16LE(glibc.length, 2);
  verneed.writeUInt32LE(16, 8);
  glibc.forEach((g, i) => {
    verneed.writeUInt32LE(offsets[g], 16 + 16 * i + 8);
    verneed.writeUInt32LE(i + 1 < glibc.length ? 16 : 0, 16 + 16 * i + 12);
  });

  const relaEntry = (offset, type) => {
    const b = Buffer.alloc(24);
    b.writeBigUInt64LE(BigInt(offset), 0);
    b.writeBigUInt64LE(BigInt(type), 8);
    return b;
  };
  const rela = Buffer.concat([relaEntry(0x1000, 8), ...Array.from({ length: irelative }, (_, i) => relaEntry(0x2000 + 8 * i, 37))]);

  const n = code.length;
  const sections = [['', 0, 0, Buffer.alloc(0), 0, 0]];
  for (const [name, blob, flags] of code) sections.push([name, 1, flags, blob, 0, 0]);
  sections.push(['.dynsym', 11, 2, dynsym, n + 2, 24]);
  sections.push(['.dynstr', 3, 2, dynstr, 0, 0]);
  sections.push(['.gnu.version_r', 0x6ffffffe, 2, verneed, n + 2, 0]);
  if (irelative) sections.push(['.rela.plt', 4, 2, rela, n + 1, 24]);
  let names = Buffer.alloc(0);
  const nameOffs = [];
  for (const name of [...sections.map((s) => s[0]), '.shstrtab']) {
    nameOffs.push(names.length);
    names = Buffer.concat([names, Buffer.from(`${name}\0`, 'latin1')]);
  }
  sections.push(['.shstrtab', 3, 0, names, 0, 0]);

  const parts = [Buffer.alloc(64 + 56)];
  let length = 64 + 56;
  const headers = sections.map(([, type, flags, blob, link, entsize], i) => {
    const h = Buffer.alloc(64);
    h.writeUInt32LE(nameOffs[i], 0);
    h.writeUInt32LE(type, 4);
    h.writeBigUInt64LE(BigInt(flags), 8);
    h.writeBigUInt64LE(BigInt(length), 24);
    h.writeBigUInt64LE(BigInt(blob.length), 32);
    h.writeUInt32LE(link, 40);
    h.writeBigUInt64LE(1n, 48);
    h.writeBigUInt64LE(BigInt(entsize), 56);
    parts.push(blob);
    length += blob.length;
    return h;
  });
  const shoff = length;
  const out = Buffer.concat([...parts, ...headers]);
  if (segment) {
    const size = code.reduce((acc, c) => acc + c[1].length, 0);
    out.writeUInt32LE(1, 64); // PT_LOAD
    out.writeUInt32LE(5, 68); // R+X
    out.writeBigUInt64LE(120n, 72);
    out.writeBigUInt64LE(BigInt(size), 96);
    out.writeBigUInt64LE(BigInt(size), 104);
  }
  out.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1], 0);
  out.writeUInt16LE(3, 16);
  out.writeUInt16LE(62, 18);
  out.writeUInt32LE(1, 20);
  out.writeBigUInt64LE(segment ? 64n : 0n, 32);
  out.writeBigUInt64LE(BigInt(shoff), 40);
  out.writeUInt16LE(64, 52);
  out.writeUInt16LE(56, 54);
  out.writeUInt16LE(segment ? 1 : 0, 56);
  out.writeUInt16LE(64, 58);
  out.writeUInt16LE(headers.length, 60);
  out.writeUInt16LE(headers.length - 1, 62);
  return new Uint8Array(out);
}

/** Like `sstrip`: drop the section table and clear the header fields that point to it. */
function stripSectionHeaders(elf) {
  const buf = Buffer.from(elf);
  const out = Buffer.from(buf.subarray(0, Number(buf.readBigUInt64LE(40))));
  out.writeBigUInt64LE(0n, 40);
  out.writeUInt16LE(0, 60);
  out.writeUInt16LE(0, 62);
  return new Uint8Array(out);
}

function makePe() {
  const out = Buffer.alloc(256);
  out.write('MZ', 0, 'latin1');
  out.writeUInt32LE(128, 60);
  out.write('PE\0\0', 128, 'latin1');
  return new Uint8Array(out);
}

/** Build a ZIP archive (.whl). Entries: { name, data, deflate?, corrupt? }. */
function makeZip(entries) {
  const local = [];
  const central = [];
  let offset = 0;
  for (const { name, data, deflate = true, corrupt = false } of entries) {
    const nameBuf = Buffer.from(name, 'utf-8');
    const raw = Buffer.from(data);
    const comp = deflate ? zlib.deflateRawSync(raw) : raw;
    const crc = (zlib.crc32 ? zlib.crc32(raw) : 0) ^ (corrupt ? 1 : 0);
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(deflate ? 8 : 0, 8);
    lh.writeUInt32LE(crc >>> 0, 14);
    lh.writeUInt32LE(comp.length, 18);
    lh.writeUInt32LE(raw.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26);
    local.push(lh, nameBuf, comp);
    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(20, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt16LE(deflate ? 8 : 0, 10);
    cd.writeUInt32LE(crc >>> 0, 16);
    cd.writeUInt32LE(comp.length, 20);
    cd.writeUInt32LE(raw.length, 24);
    cd.writeUInt16LE(nameBuf.length, 28);
    cd.writeUInt32LE(offset, 42);
    central.push(cd, nameBuf);
    offset += lh.length + nameBuf.length + comp.length;
  }
  const cdBuf = Buffer.concat(central);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return new Uint8Array(Buffer.concat([...local, cdBuf, eocd]));
}

const analyzeOne = (elf) => analyzeElf64(SO, elf);
const wheel = (members, name = WHL) => analyzeWheelBytes(name, makeZip(Object.entries(members).map(([n, data]) => ({ name: n, data }))), inflate);

test('flags widespread AVX2 and reports version 0.3.0', async () => {
  assert.equal(version(), '0.3.0');
  assert.deepEqual([ruleThresholds().widespreadRatioPct, ruleThresholds().noOsGuardRatioPct], [80, 75]);
  const elf = makeElf64(repeat(AVX2, 60));
  assert.equal(isElf64X86_64(elf), true);
  const rep = await wheel({ [SO]: elf });
  assert.deepEqual([rep.verdict, rep.flaggedCount, rep.elfCount], ['flagged', 1, 1]);
  assert.equal(rep.members[0].rule, 'widespread-avx');
});

test('passes a runtime-dispatched fat binary (CPUID + XGETBV + IFUNC)', () => {
  const m = analyzeOne(makeElf64(Buffer.concat([repeat(SSE, 80), CPUID, XGETBV, repeat(AVX2, 14)]), { ifunc: true }));
  assert.equal(m.status, 'clean');
  assert.equal(m.ifuncCount, 1);
  assert.match(m.reason, /runtime dispatch/);
});

test('warns on localized AVX-512 without any dispatch evidence', () => {
  const m = analyzeOne(makeElf64(Buffer.concat([repeat(SSE, 90), repeat(AVX512, 12)])));
  assert.deepEqual([m.status, m.rule, m.stats.evexTotal], ['warning', 'localized-avx', 12]);
});

test('skips an _avx2 sibling only when the baseline file exists', async () => {
  const base = makeElf64(repeat(SSE, 50));
  const avx = makeElf64(repeat(AVX2, 60));
  let rep = await wheel({ 'codec/core.so': base, 'codec/core_avx2.so': avx });
  assert.deepEqual([rep.verdict, rep.skippedSiblings, rep.elfCount], ['clean', 1, 1]);
  rep = await wheel({ 'codec/core_avx2.so': avx });
  assert.deepEqual([rep.verdict, rep.skippedSiblings], ['flagged', 0]);
});

test('decoder: golden instruction stream gives exact lengths and classes', () => {
  const code = hex(GOLDEN.map(([h]) => h).join(''));
  const kinds = GOLDEN.map(([, k]) => k);
  const count = (k) => kinds.filter((x) => x === k).length;
  const s = scanX86_64Code(code);
  assert.deepEqual([s.insnCount, s.invalidCount], [GOLDEN.length, 0]);
  assert.deepEqual([s.legacyTotal, s.vexTotal, s.evexTotal, s.maskTotal], [count('legacy'), count('vex'), count('evex') + count('mask'), count('mask')]);
  assert.deepEqual([s.cpuidCount, s.xgetbvCount], [1, 1]);
  let offset = 0;
  GOLDEN.forEach(([h], k) => {
    assert.equal(scanX86_64Code(code.subarray(offset)).insnCount, GOLDEN.length - k, h);
    offset += h.length / 2;
  });
});

test('decoder: VEX/EVEX look-alike bytes inside immediates and displacements are not counted', () => {
  // v0.2.0 matched raw bytes and reported 3 x 40 "AVX/AVX-512 instructions" here.
  const lookalikes = Buffer.concat([hex('b862f17c48'), hex('488d0562f17d48'), hex('b8c5fc2800')]);
  const s = scanX86_64Code(Buffer.concat([repeat(SSE, 40), repeat(lookalikes, 40)]));
  assert.deepEqual([s.vexTotal, s.evexTotal, s.invalidCount, s.legacyTotal, s.insnCount], [0, 0, 0, 40, 160]);
  assert.equal(analyzeOne(makeElf64(Buffer.concat([repeat(SSE, 40), repeat(lookalikes, 40)]))).status, 'clean');
});

test('decoder: truncated tails and invalid opcodes neither crash nor count', () => {
  for (const tail of ['62', '62f17c', 'c5fc', 'c4e2', '0f', '660f38', '48', 'e800']) {
    const s = scanX86_64Code(Buffer.concat([repeat(SSE, 3), hex(tail)]));
    assert.deepEqual([s.legacyTotal, s.vexTotal, s.evexTotal], [3, 0, 0], tail);
  }
  assert.ok(scanX86_64Code(Buffer.concat([hex('06620000000000'), AVX2])).invalidCount >= 2);
  assert.equal(scanX86_64Code(new Uint8Array(0)).insnCount, 0);
});

test('R_X86_64_IRELATIVE relocations count as dispatch evidence', () => {
  const localized = Buffer.concat([repeat(SSE, 90), repeat(AVX512, 12)]);
  const m = analyzeOne(makeElf64(localized, { irelative: 3 }));
  assert.deepEqual([m.status, m.irelativeCount, m.ifuncCount], ['clean', 3, 0]);
  assert.match(m.reason, /IRELATIVE=3/);
});

test('imported CPU-feature symbols count as dispatch evidence', () => {
  const localized = Buffer.concat([repeat(SSE, 90), repeat(AVX512, 12)]);
  const m = analyzeOne(makeElf64(localized, { imports: ['__cpu_model', 'memcpy'] }));
  assert.deepEqual([m.status, m.cpuFeatureImports], ['clean', ['__cpu_model']]);
  assert.equal(analyzeOne(makeElf64(localized, { imports: ['memcpy'] })).status, 'warning');
});

test('AVX majority without an OS-support guard is a warning even with CPUID', () => {
  const body = Buffer.concat([repeat(AVX2, 78), repeat(SSE, 22)]); // 78 % VEX: below the 80 % widespread rule
  const m = analyzeOne(makeElf64(Buffer.concat([repeat(CPUID, 5), body])));
  assert.deepEqual([m.status, m.rule], ['warning', 'avx-without-os-guard']);
  assert.match(m.reason, /XGETBV=0/);
  for (const guarded of [
    makeElf64(Buffer.concat([CPUID, XGETBV, body])),
    makeElf64(Buffer.concat([CPUID, body]), { ifunc: true }),
    makeElf64(Buffer.concat([CPUID, body]), { irelative: 1 }),
    makeElf64(Buffer.concat([CPUID, body]), { imports: ['__cpu_model'] }),
  ]) assert.equal(analyzeOne(guarded).status, 'clean');
  // CPUID-only dispatch below 75 % stays clean, and so does a tiny sample.
  assert.equal(analyzeOne(makeElf64(Buffer.concat([repeat(CPUID, 3), repeat(AVX2, 62), repeat(SSE, 38)]))).status, 'clean');
  assert.equal(analyzeOne(makeElf64(Buffer.concat([repeat(AVX2, 20), repeat(SSE, 5)]))).status, 'clean');
});

test('an OS guard never downgrades a widespread flag', () => {
  const code = Buffer.concat([CPUID, XGETBV, repeat(AVX2, 95), repeat(SSE, 5)]);
  const m = analyzeOne(makeElf64(code, { ifunc: true, irelative: 2, imports: ['__cpu_model'] }));
  assert.deepEqual([m.status, m.rule], ['flagged', 'widespread-avx']);
});

test('every executable section is scanned; .plt/.init/.fini and data are not', () => {
  let m = analyzeOne(makeElf64([['.text', Buffer.alloc(16, 0xc3), AX], ['.text.hot', repeat(AVX2, 60), AX]]));
  assert.deepEqual([m.status, m.sectionsScanned], ['flagged', ['.text', '.text.hot']]);
  const baseline = ['.text', repeat(SSE, 5000), AX];
  m = analyzeOne(makeElf64([baseline, ['.text.hot', repeat(AVX2, 60), AX]]));
  assert.equal(m.status, 'warning');
  assert.match(m.reason, /\.text\.hot/);
  m = analyzeOne(makeElf64([baseline, ['.text.startup', Buffer.concat([CPUID, XGETBV]), AX], ['.text.avx2', repeat(AVX2, 60), AX]]));
  assert.equal(m.status, 'clean');
  const ignored = ['.plt', '.plt.sec', '.plt.got', '.init', '.fini'].map((n) => [n, repeat(AVX2, 300), AX]);
  m = analyzeOne(makeElf64([['.text', repeat(SSE, 50), AX], ...ignored, ['.rodata', repeat(AVX2, 300), 2]]));
  assert.deepEqual([m.status, m.sectionsScanned], ['clean', ['.text']]);
});

test('GLIBC floor uses SHT_GNU_verneed and numeric version order', async () => {
  const rep = await wheel({ [SO]: makeElf64(repeat(SSE, 50), { glibc: ['GLIBC_2.9', 'GLIBC_2.28', 'GLIBC_PRIVATE'] }) });
  assert.deepEqual([rep.maxGlibc, rep.claimedManlinux, rep.glibcMismatch], ['2.28', '2.17', true]);
  assert.equal(claimedGlibc('a-1-py3-none-manylinux_2_28_x86_64.manylinux_2_17_x86_64.whl'), '2.17');
  assert.equal(claimedGlibc('a-1-py3-none-manylinux2010_x86_64.whl'), '2.12');
  assert.equal(claimedGlibc('a-1-py3-none-manylinux1_x86_64.whl'), '2.5');
  assert.equal(claimedGlibc('a-1-py3-none-linux_x86_64.whl'), null);
});

test('Mach-O, PE and non-x86-64 ELF are counted as skipped, never as checked', async () => {
  const fat = Buffer.alloc(72);
  fat.writeUInt32BE(0xcafebabe, 0);
  fat.writeUInt32BE(2, 4);
  const arm = Buffer.from(makeElf64(SSE));
  arm.writeUInt16LE(183, 18);
  const rep = await wheel({
    'p/a.cpython-312-darwin.so': Buffer.concat([hex('cffaedfe'), Buffer.alloc(64)]),
    'p/.dylibs/libz.dylib': fat,
    'p/b.cp312-win_amd64.pyd': makePe(),
    'p/arm.so': arm,
    'p/stub.so': Buffer.from('INPUT(libfoo.so.1)'),
    'p/x.sort.py': Buffer.from('#'),
    'p/d.so': makeElf64(repeat(SSE, 50)),
  });
  assert.deepEqual([rep.verdict, rep.elfCount, rep.skippedNonLinuxBinaries, rep.skippedOtherBinaries], ['clean', 1, 3, 2]);
  const java = Buffer.alloc(72);
  java.writeUInt32BE(0xcafebabe, 0);
  java.writeUInt16BE(61, 6);
  assert.equal(classifyBinary(java).kind, 'unknown');
  const onlyPe = await wheel({ 'p/b.pyd': makePe() }, 'demo-1.0-cp312-cp312-win_amd64.whl');
  assert.deepEqual([onlyPe.verdict, onlyPe.skippedNonLinuxBinaries], ['no_elf', 1]);
});

test('stripped, truncated and damaged inputs are unreadable or errors, never clean', async () => {
  const elf = makeElf64(repeat(AVX2, 60), { segment: true });
  let m = analyzeOne(stripSectionHeaders(elf));
  assert.deepEqual([m.status, m.codeSource], ['flagged', 'segments']);
  assert.match(m.reason, /GLIBC, IFUNC and IRELATIVE were not checked/);
  assert.equal(analyzeOne(stripSectionHeaders(makeElf64(repeat(AVX2, 60)))).status, 'unreadable');
  for (let size = 4; size < elf.length; size++) {
    m = analyzeOne(elf.subarray(0, size));
    assert.notEqual(m.status, 'clean', `truncated to ${size} bytes`);
  }
  const bad = await analyzeWheelBytes(WHL, makeZip([{ name: SO, data: makeElf64(repeat(SSE, 50)), corrupt: true }]), inflate);
  assert.equal(bad.verdict, 'unreadable');
  assert.match(bad.members[0].reason, /CRC/);
  const lenient = await analyzeWheelBytes(WHL, makeZip([{ name: SO, data: makeElf64(repeat(SSE, 50)), corrupt: true }]), { ...inflate, verifyCrc: false });
  assert.equal(lenient.verdict, 'clean');
  await assert.rejects(analyzeWheelBytes(WHL, new TextEncoder().encode('not a zip'), inflate), /not a valid \.whl/);
});

test('corrupted header and section bytes do not crash', () => {
  const elf = makeElf64(repeat(SSE, 20), { segment: true });
  const shoff = Number(Buffer.from(elf).readBigUInt64LE(40));
  const positions = [...Array.from({ length: 104 }, (_, i) => 16 + i), ...Array.from({ length: elf.length - shoff }, (_, i) => shoff + i)];
  for (const pos of positions) {
    for (const value of [0x00, 0x7f, 0xff]) {
      const copy = new Uint8Array(elf);
      copy[pos] = value;
      analyzeElf64('x.so', copy);
    }
  }
});
