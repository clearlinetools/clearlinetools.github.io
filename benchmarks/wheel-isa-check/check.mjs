/**
 * wheel-isa-check v0.3.0 — zero-network, zero-dependency Linux x86-64 Python wheel (.whl) and
 * ELF64 (.so) analyzer for AVX/AVX2/AVX-512 code that can crash with SIGILL, plus GLIBC floors.
 *
 * Mirrors wheel_isa_check.py member for member: every executable section is decoded with a
 * linear-sweep x86-64 instruction-length decoder (no raw byte matching), runtime-dispatch evidence
 * is CPUID, XGETBV, STT_GNU_IFUNC symbols, R_X86_64_IRELATIVE relocations and imported CPU-feature
 * symbols such as libgcc's __cpu_model, and Mach-O, PE and non-x86-64 ELF files are counted as
 * skipped, never as checked.
 *
 * Runs in modern browsers (DecompressionStream) and Node.js 18+ (pass opts.nodeInflate).
 * Only `export function` declarations are used, so the lab's build.mjs can inline this file.
 * Clearline Tools · MIT License · https://clearlinetools.github.io/wheel-native-abi-guard-lab.html
 */

const VERSION = '0.3.0';

const EM_X86_64 = 62;
const SHT_RELA = 4;
const SHT_NOBITS = 8;
const SHT_DYNSYM = 11;
const SHT_GNU_VERNEED = 0x6ffffffe; // 0x6fffffff is SHT_GNU_versym
const SHF_EXECINSTR = 0x4;
const PT_LOAD = 1;
const PF_X = 0x1;
const STT_GNU_IFUNC = 10;
const R_X86_64_IRELATIVE = 37;
const MAX_VERNEED_RECORDS = 65536;

// Rule thresholds.
const WIDESPREAD_MIN_MODERN = 24; // v0.1.0 value, unchanged
const WIDESPREAD_RATIO_PCT = 80; // v0.1.0 value, unchanged
const LOCALIZED_EVEX_MIN = 8; // v0.1.0 value, unchanged
// v0.3.0 warning for binaries with no OS-support guard: the 75 % / 32-instruction rule that the
// 2026-12-20 prebuild test fixed for its objdump comparator before scoring.
const NO_OS_GUARD_RATIO_PCT = 75;
const NO_OS_GUARD_MIN_MODERN = 32;

/**
 * Undefined dynamic symbols that deliver CPU features checked elsewhere (the provider runs CPUID and
 * XGETBV): libgcc (__builtin_cpu_supports, target_clones), glibc, FFmpeg and OpenSSL.
 */
const CPU_FEATURE_IMPORTS = ['__cpu_model', '__cpu_indicator_init', '__cpu_features2',
  '__x86_get_cpuid_feature_leaf', '_dl_x86_get_cpu_features', 'av_get_cpu_flags', 'OPENSSL_ia32cap_P'];

const ELF_MACHINES = { 3: 'x86', 21: 'ppc64', 22: 's390x', 40: 'arm', 62: 'x86-64', 183: 'aarch64', 243: 'riscv' };
const SIBLING_RE = /[_-](?:avx(?:2|512)?|sse\d+)(?=\.)/i;
const BINARY_NAME_RE = /\.(?:so(?:\.\d+)*|pyd|dll|dylib)$/i;
const GLIBC_RE = /^GLIBC_([0-9]{1,4})\.([0-9]{1,4})(?:\.([0-9]{1,4}))?$/;
const MANYLINUX_RE = /manylinux_(\d{1,4})_(\d{1,4})_x86_64/gi;
const LEGACY_MANYLINUX = { manylinux1_x86_64: '2.5', manylinux2010_x86_64: '2.12', manylinux2014_x86_64: '2.17' };

const utf8 = new TextDecoder('utf-8', { fatal: false });

function view(bytes) { return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength); }
function readU64(v, o) { return v.getUint32(o + 4, true) * 0x100000000 + v.getUint32(o, true); }

function readCString(bytes, offset) {
  if (offset < 0 || offset >= bytes.length) return '';
  let end = offset;
  while (end < bytes.length && bytes[end] !== 0) end++;
  return utf8.decode(bytes.subarray(offset, end));
}

function glibcKey(ver) {
  const p = ver.split('.').map(Number);
  return [p[0] || 0, p[1] || 0, p[2] || 0];
}

function compareGlibc(a, b) {
  const ka = glibcKey(a);
  const kb = glibcKey(b);
  for (let i = 0; i < 3; i++) if (ka[i] !== kb[i]) return ka[i] - kb[i];
  return 0;
}

/** Version and rule constants (functions, not `export const`, so the lab build can inline this module). */
export function version() { return VERSION; }
export function ruleThresholds() {
  return {
    widespreadMinModern: WIDESPREAD_MIN_MODERN,
    widespreadRatioPct: WIDESPREAD_RATIO_PCT,
    localizedEvexMin: LOCALIZED_EVEX_MIN,
    noOsGuardRatioPct: NO_OS_GUARD_RATIO_PCT,
    noOsGuardMinModern: NO_OS_GUARD_MIN_MODERN,
    cpuFeatureImports: [...CPU_FEATURE_IMPORTS],
  };
}

// ------------------------------------------------------------------------- format detection

export function isElf64X86_64(bytes) {
  if (!bytes || bytes.length < 64) return false;
  if (bytes[0] !== 0x7f || bytes[1] !== 0x45 || bytes[2] !== 0x4c || bytes[3] !== 0x46) return false;
  if (bytes[4] !== 2 || bytes[5] !== 1) return false;
  return view(bytes).getUint16(18, true) === EM_X86_64;
}

/** Returns { kind, label }. kind: elf64-x86-64 | elf-truncated | elf-other | macho | pe | unknown. */
export function classifyBinary(bytes) {
  const n = bytes.length;
  const magic = n >= 4 ? ((bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]) >>> 0 : -1;
  if (magic === 0x7f454c46) {
    if (n < 20) return { kind: 'elf-truncated', label: 'ELF (truncated header)' };
    const machine = view(bytes).getUint16(18, bytes[5] !== 2);
    if (bytes[4] === 2 && bytes[5] === 1 && machine === EM_X86_64) {
      return n >= 64 ? { kind: 'elf64-x86-64', label: 'ELF64 x86-64' } : { kind: 'elf-truncated', label: 'ELF (truncated header)' };
    }
    const bits = { 1: '32', 2: '64' }[bytes[4]] || '?';
    return { kind: 'elf-other', label: `ELF${bits} ${ELF_MACHINES[machine] || `machine ${machine}`}` };
  }
  if (magic === 0xfeedface || magic === 0xcefaedfe || magic === 0xfeedfacf || magic === 0xcffaedfe) {
    return { kind: 'macho', label: 'Mach-O' };
  }
  // Java class files share 0xCAFEBABE; there the next word is a version >= 45, not an arch count.
  if ((magic === 0xcafebabe || magic === 0xcafebabf) && n >= 8) {
    const count = view(bytes).getUint32(4, false);
    if (count > 0 && count < 45) return { kind: 'macho', label: 'Mach-O universal' };
  }
  if (n >= 64 && bytes[0] === 0x4d && bytes[1] === 0x5a) {
    const pe = view(bytes).getUint32(60, true);
    if (pe + 4 <= n && bytes[pe] === 0x50 && bytes[pe + 1] === 0x45 && bytes[pe + 2] === 0 && bytes[pe + 3] === 0) {
      return { kind: 'pe', label: 'Windows PE' };
    }
  }
  return { kind: 'unknown', label: 'unrecognized format' };
}

// ------------------------------------------------------------------------- ELF parsing

class ElfError extends Error {}

function need(bytes, end) {
  if (end > bytes.length) throw new ElfError(`read past end of file (${end} > ${bytes.length})`);
}

function isCodeSection(sec) {
  const name = sec.name;
  if (sec.type === 0 || sec.type === SHT_NOBITS || !sec.size) return false;
  if (name === '.init' || name === '.fini' || name === '.iplt' || name === '.plt' || name.startsWith('.plt.')) return false;
  return (sec.flagsLow & SHF_EXECINSTR) !== 0 || name === '.text' || name.startsWith('.text.');
}

function sectionBytes(bytes, sec) {
  const end = sec.offset + sec.size;
  return end <= bytes.length ? bytes.subarray(sec.offset, end) : new Uint8Array(0);
}

function readSectionTable(bytes) {
  const v = view(bytes);
  const shoff = readU64(v, 40);
  const shentsize = v.getUint16(58, true);
  let shnum = v.getUint16(60, true);
  let shstrndx = v.getUint16(62, true);
  if (!shoff || shentsize < 64 || shoff + shentsize > bytes.length) return [];
  if (shnum === 0) shnum = readU64(v, shoff + 32); // extended numbering: the real count is in section 0
  if (shstrndx === 0xffff) shstrndx = v.getUint32(shoff + 40, true);
  if (!shnum || shoff + shnum * shentsize > bytes.length) return [];
  const secs = [];
  for (let i = 0; i < shnum; i++) {
    const o = shoff + i * shentsize;
    secs.push({
      nameOff: v.getUint32(o, true),
      type: v.getUint32(o + 4, true),
      flagsLow: v.getUint32(o + 8, true),
      addr: readU64(v, o + 16),
      offset: readU64(v, o + 24),
      size: readU64(v, o + 32),
      link: v.getUint32(o + 40, true),
      entsize: readU64(v, o + 56),
    });
  }
  const names = shstrndx < shnum ? sectionBytes(bytes, secs[shstrndx]) : new Uint8Array(0);
  for (const s of secs) s.name = readCString(names, s.nameOff);
  return secs;
}

function execSegments(bytes) {
  const v = view(bytes);
  const phoff = readU64(v, 32);
  const phentsize = v.getUint16(54, true);
  const phnum = v.getUint16(56, true);
  const out = [];
  if (!phoff || phentsize < 56) return out;
  for (let i = 0; i < phnum; i++) {
    const o = phoff + i * phentsize;
    if (o + 56 > bytes.length) break;
    const filesz = readU64(v, o + 32);
    if (v.getUint32(o, true) === PT_LOAD && (v.getUint32(o + 4, true) & PF_X) && filesz) {
      out.push({ name: `LOAD[${i}]`, offset: readU64(v, o + 8), size: filesz });
    }
  }
  return out;
}

function countDynsym(bytes, sec, strings) {
  let ifuncCount = 0;
  const pyInit = [];
  const cpuImports = [];
  const v = view(bytes);
  const end = Math.min(sec.offset + sec.size, bytes.length);
  for (let so = sec.offset; so < end - 23; so += sec.entsize) {
    if ((bytes[so + 4] & 0x0f) === STT_GNU_IFUNC) ifuncCount++;
    const stName = v.getUint32(so, true);
    if (v.getUint16(so + 6, true) === 0 && stName) { // undefined: provided by another library
      const name = readCString(strings, stName);
      if (CPU_FEATURE_IMPORTS.includes(name) && !cpuImports.includes(name)) cpuImports.push(name);
    }
    // "PyInit_"
    if (stName + 7 <= strings.length && strings[stName] === 0x50 && strings[stName + 1] === 0x79 &&
        strings[stName + 2] === 0x49 && strings[stName + 3] === 0x6e && strings[stName + 4] === 0x69 &&
        strings[stName + 5] === 0x74 && strings[stName + 6] === 0x5f) {
      pyInit.push(readCString(strings, stName));
    }
  }
  return { ifuncCount, pyInit, cpuImports: cpuImports.sort() };
}

/** Count R_X86_64_IRELATIVE entries: how hidden/static IFUNC resolvers appear in .rela.plt/.rela.dyn. */
function countIrelative(bytes, sec) {
  const v = view(bytes);
  const end = Math.min(sec.offset + sec.size, bytes.length);
  let count = 0;
  for (let o = sec.offset; o < end - 23; o += sec.entsize) {
    if (v.getUint32(o + 8, true) === R_X86_64_IRELATIVE) count++;
  }
  return count;
}

function readVerneed(bytes, sec, strings) {
  const found = new Set();
  const limit = sec.offset + sec.size;
  if (limit > bytes.length) return found;
  const v = view(bytes);
  let pos = sec.offset;
  let budget = MAX_VERNEED_RECORDS; // bounds hostile, overlapping vn_next/vna_next chains
  while (budget > 0 && pos + 16 <= limit) {
    budget--;
    const vnCnt = v.getUint16(pos + 2, true);
    const vnAux = v.getUint32(pos + 8, true);
    const vnNext = v.getUint32(pos + 12, true);
    let aux = pos + vnAux;
    for (let j = 0; j < vnCnt; j++) {
      if (budget <= 0 || aux + 16 > limit) break;
      budget--;
      const vnaName = v.getUint32(aux + 8, true);
      const vnaNext = v.getUint32(aux + 12, true);
      const m = GLIBC_RE.exec(readCString(strings, vnaName));
      if (m) found.add([m[1], m[2], m[3]].filter(Boolean).join('.'));
      if (!vnaNext) break;
      aux += vnaNext;
    }
    if (!vnNext) break;
    pos += vnNext;
  }
  return found;
}

/**
 * Returns code ranges, dispatch evidence and GLIBC versions.
 * codeSource is "sections", "segments" (no usable section table) or null (nothing to scan).
 * truncated is true when any code range extends past the end of the file.
 */
export function parseElf64Sections(bytes) {
  need(bytes, 64);
  const secs = readSectionTable(bytes);
  let ranges = secs.filter(isCodeSection).map((s) => ({ name: s.name || '(unnamed)', offset: s.offset, size: s.size }));
  let source = 'sections';
  if (!ranges.length) {
    ranges = execSegments(bytes);
    source = 'segments';
  }
  ranges.sort((a, b) => (a.offset - b.offset) || (b.size - a.size));

  const code = [];
  let truncated = false;
  let covered = 0;
  for (const r of ranges) {
    let { offset, size } = r;
    if (offset + size > bytes.length) { truncated = true; continue; }
    if (offset < covered) { // overlapping headers are malformed; never scan the same bytes twice
      size -= covered - offset;
      offset = covered;
      if (size <= 0) continue;
    }
    code.push({ name: r.name, bytes: bytes.subarray(offset, offset + size) });
    covered = offset + size;
  }

  let ifuncCount = 0;
  let irelativeCount = 0;
  let pyInitSymbols = [];
  let cpuFeatureImports = [];
  let glibcSet = new Set();
  const dynsym = secs.find((s) => s.type === SHT_DYNSYM && s.link < secs.length);
  if (dynsym && dynsym.entsize >= 24) {
    const r = countDynsym(bytes, dynsym, sectionBytes(bytes, secs[dynsym.link]));
    ifuncCount = r.ifuncCount;
    pyInitSymbols = r.pyInit;
    cpuFeatureImports = r.cpuImports;
  }
  const verneed = secs.find((s) => s.type === SHT_GNU_VERNEED && s.link < secs.length);
  if (verneed) glibcSet = readVerneed(bytes, verneed, sectionBytes(bytes, secs[verneed.link]));
  for (const s of secs) {
    if (s.type === SHT_RELA && s.entsize >= 24) irelativeCount += countIrelative(bytes, s);
  }

  const text = code.find((c) => c.name === '.text');
  return {
    code,
    codeSource: code.length ? source : null,
    truncated,
    ifuncCount,
    irelativeCount,
    cpuFeatureImports,
    pyInitSymbols,
    glibcVersions: [...glibcSet].sort(compareGlibc),
    text: text ? text.bytes : null, // v0.1 compatibility
  };
}

// ------------------------------------------------------------------------- instruction decoder
//
// Table entry bits: 1 = has ModRM, 0x80 = invalid in 64-bit mode, bits 1..3 = immediate kind:
//   1 imm8 · 2 imm16 · 3 imm32 (imm16 with 66) · 4 imm32/imm64(REX.W)/imm16(66) · 5 moffs64 (moffs32 with 67)
//   6 imm16+imm8 · 7 group 3 (TEST imm only for /0 and /1)
// 0x10 = rel32 branch displacement (always 4 bytes in 64-bit mode).
// The same tables are built by the same statements in wheel_isa_check.py.

const M = 1;
const INVALID = 0x80;
const I8 = 1 << 1;
const I16 = 2 << 1;
const IZ = 3 << 1;
const IV = 4 << 1;
const MOFFS = 5 << 1;
const I16_8 = 6 << 1;
const GRP3 = 7 << 1;
const REL32 = 0x10;

function buildOneByteTable() {
  const t = new Uint8Array(256);
  for (let base = 0; base < 0x40; base += 8) {
    for (let k = 0; k < 4; k++) t[base + k] = M;
    t[base + 4] = I8;
    t[base + 5] = IZ;
  }
  for (const op of [0x06, 0x07, 0x0e, 0x16, 0x17, 0x1e, 0x1f, 0x27, 0x2f, 0x37, 0x3f, 0x60, 0x61, 0x62, 0x82,
    0x9a, 0xc4, 0xc5, 0xce, 0xd4, 0xd5, 0xd6, 0xea]) t[op] = INVALID;
  t[0x63] = M;
  t[0x68] = IZ;
  t[0x69] = M | IZ;
  t[0x6a] = I8;
  t[0x6b] = M | I8;
  for (let op = 0x70; op < 0x80; op++) t[op] = I8;
  t[0x80] = M | I8;
  t[0x81] = M | IZ;
  t[0x83] = M | I8;
  for (let op = 0x84; op < 0x90; op++) t[op] = M;
  for (let op = 0xa0; op < 0xa4; op++) t[op] = MOFFS;
  t[0xa8] = I8;
  t[0xa9] = IZ;
  for (let op = 0xb0; op < 0xb8; op++) t[op] = I8;
  for (let op = 0xb8; op < 0xc0; op++) t[op] = IV;
  t[0xc0] = M | I8;
  t[0xc1] = M | I8;
  t[0xc2] = I16;
  t[0xc6] = M | I8;
  t[0xc7] = M | IZ;
  t[0xc8] = I16_8;
  t[0xca] = I16;
  t[0xcd] = I8;
  for (let op = 0xd0; op < 0xd4; op++) t[op] = M;
  for (let op = 0xd8; op < 0xe0; op++) t[op] = M;
  for (let op = 0xe0; op < 0xe8; op++) t[op] = I8;
  t[0xe8] = REL32;
  t[0xe9] = REL32;
  t[0xeb] = I8;
  t[0xf6] = M | GRP3;
  t[0xf7] = M | GRP3;
  t[0xfe] = M;
  t[0xff] = M;
  return t;
}

function buildTwoByteTable() {
  const t = new Uint8Array(256).fill(M);
  for (const op of [0x05, 0x06, 0x07, 0x08, 0x09, 0x0b, 0x0e, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x37, 0x77,
    0xa0, 0xa1, 0xa2, 0xa8, 0xa9, 0xaa]) t[op] = 0;
  for (let op = 0xc8; op < 0xd0; op++) t[op] = 0; // bswap
  for (let op = 0x80; op < 0x90; op++) t[op] = REL32; // jcc rel32
  for (const op of [0x0f, 0x70, 0x71, 0x72, 0x73, 0xa4, 0xac, 0xba, 0xc2, 0xc4, 0xc5, 0xc6]) t[op] = M | I8;
  for (const op of [0x04, 0x0a, 0x0c, 0x24, 0x25, 0x26, 0x27, 0x36, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
    0x7a, 0x7b, 0xa6, 0xa7]) t[op] = INVALID;
  return t;
}

/**
 * Legacy-SSE classification for the 0F map: 1 = XMM operand with any prefix, 2 = XMM operand only with
 * a 66/F2/F3 prefix (the unprefixed form is MMX or not a vector instruction).
 */
function buildSseTable() {
  const t = new Uint8Array(256);
  for (let op = 0x10; op <= 0x17; op++) t[op] = 1;
  for (let op = 0x28; op <= 0x2f; op++) t[op] = 1;
  for (let op = 0x50; op <= 0x5f; op++) t[op] = 1;
  t[0xc2] = 1;
  t[0xc6] = 1;
  for (let op = 0x60; op <= 0x76; op++) t[op] = 2;
  for (let op = 0x7c; op <= 0x7f; op++) t[op] = 2;
  t[0xc4] = 2;
  t[0xc5] = 2;
  for (let op = 0xd0; op <= 0xfe; op++) t[op] = 2;
  return t;
}

/** VEX-encoded instructions that are not AVX vector code: 1 = opmask (AVX-512), 2 = general-purpose/state. */
function buildVexSpecialTables() {
  const map1 = new Uint8Array(256);
  const map2 = new Uint8Array(256);
  const map3 = new Uint8Array(256);
  for (const op of [0x41, 0x42, 0x44, 0x45, 0x46, 0x47, 0x4a, 0x4b, 0x90, 0x91, 0x92, 0x93, 0x98, 0x99]) map1[op] = 1;
  map1[0x77] = 2; // vzeroupper / vzeroall
  map1[0xae] = 2; // vldmxcsr / vstmxcsr
  for (const op of [0xf2, 0xf3, 0xf5, 0xf6, 0xf7]) map2[op] = 2; // BMI1/BMI2
  for (const op of [0x30, 0x31, 0x32, 0x33]) map3[op] = 1; // kshift
  map3[0xf0] = 2; // rorx
  return [null, map1, map2, map3];
}

const ONE_BYTE = buildOneByteTable();
const TWO_BYTE = buildTwoByteTable();
const SSE_CLASS = buildSseTable();
const VEX_SPECIAL = buildVexSpecialTables();
/** Opcodes of the 0F-style maps (legacy map 1, VEX/EVEX map 1 and EVEX map 5) that end with an imm8. */
const MAP1_IMM8 = (() => {
  const t = new Uint8Array(256);
  for (const op of [0x70, 0x71, 0x72, 0x73, 0xc2, 0xc4, 0xc5, 0xc6]) t[op] = 1;
  return t;
})();
const IS_PREFIX = (() => {
  const t = new Uint8Array(256);
  for (const p of [0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67, 0xf0, 0xf2, 0xf3]) t[p] = 1;
  return t;
})();

/**
 * Linear-sweep decode of one executable section. Counts, at instruction boundaries only:
 * legacy SSE instructions with an XMM operand, VEX-encoded vector instructions, EVEX-encoded and
 * opmask instructions (AVX-512; evexTotal includes the maskTotal opmask instructions), CPUID and
 * XGETBV. Regions are 4 KiB windows of the section.
 */
export function scanX86_64Code(code) {
  const n = code.length;
  const regionCount = (n >>> 12) + 1;
  const regionLegacy = new Uint32Array(regionCount);
  const regionModern = new Uint32Array(regionCount);
  let legacyTotal = 0;
  let vexTotal = 0;
  let evexTotal = 0;
  let maskTotal = 0;
  let cpuidCount = 0;
  let xgetbvCount = 0;
  let insnCount = 0;
  let invalidCount = 0;

  let i = 0;
  while (i < n) {
    const start = i;
    let p66 = false;
    let p67 = false;
    let rep = false;
    let b = code[i];
    let guard = 0;
    while (IS_PREFIX[b] && guard < 14) {
      if (b === 0x66) p66 = true;
      else if (b === 0x67) p67 = true;
      else if (b === 0xf2 || b === 0xf3) rep = true;
      guard++;
      i++;
      if (i >= n) break;
      b = code[i];
    }
    if (i >= n) break;
    let rexW = false;
    if ((b & 0xf0) === 0x40) {
      rexW = (b & 0x08) !== 0;
      i++;
      if (i >= n) break;
      b = code[i];
    }

    let info;
    let pos;
    let cls = 0; // 1 legacy SSE, 2 VEX vector, 3 EVEX, 4 VEX-encoded opmask (AVX-512)
    let special = 0; // 1 cpuid, 2 candidate xgetbv
    if (b === 0xc5 || b === 0xc4) {
      if (i + (b === 0xc5 ? 2 : 3) >= n) break;
      let map = 1;
      let op;
      if (b === 0xc5) {
        op = code[i + 2];
        pos = i + 3;
      } else {
        map = code[i + 1] & 0x1f;
        op = code[i + 3];
        pos = i + 4;
      }
      if (map < 1 || map > 3) {
        info = INVALID;
      } else {
        const sp = VEX_SPECIAL[map][op];
        cls = sp === 1 ? 4 : sp === 2 ? 0 : 2;
        if (map === 1) info = op === 0x77 ? 0 : MAP1_IMM8[op] ? M | I8 : M;
        else info = map === 2 ? M : M | I8;
      }
    } else if (b === 0x62) {
      if (i + 4 >= n) break;
      const p0 = code[i + 1];
      const map = p0 & 0x07;
      if ((p0 & 0x08) !== 0 || (code[i + 2] & 0x04) === 0 || map === 0 || map === 4 || map === 7) {
        info = INVALID;
      } else {
        const op = code[i + 4];
        pos = i + 5;
        cls = 3;
        if (map === 1 || map === 5) info = MAP1_IMM8[op] ? M | I8 : M;
        else info = map === 3 ? M | I8 : M;
      }
    } else if (b === 0x8f && i + 1 < n && (code[i + 1] & 0x1f) >= 8) { // AMD XOP
      const map = code[i + 1] & 0x1f;
      if (i + 3 >= n) break;
      if (map > 10) {
        info = INVALID;
      } else {
        pos = i + 4;
        cls = 2;
        info = map === 8 ? M | I8 : map === 9 ? M : M | IZ;
      }
    } else if (b === 0x0f) {
      if (i + 1 >= n) break;
      const b1 = code[i + 1];
      if (b1 === 0x38) {
        if (i + 2 >= n) break;
        const op = code[i + 2];
        pos = i + 3;
        info = M;
        if (p66 ? (op < 0xf0 && (op < 0x80 || op > 0x82)) : (!rep && op >= 0xc8 && op <= 0xcd)) cls = 1;
      } else if (b1 === 0x3a) {
        if (i + 2 >= n) break;
        pos = i + 3;
        info = M | I8;
        if (p66 || code[i + 2] === 0xcc) cls = 1;
      } else {
        pos = i + 2;
        info = TWO_BYTE[b1];
        const sse = SSE_CLASS[b1];
        if (sse === 1 || (sse === 2 && (p66 || rep))) cls = 1;
        else if (b1 === 0xa2) special = 1;
        else if (b1 === 0x01) special = 2;
      }
    } else {
      pos = i + 1;
      info = ONE_BYTE[b];
    }

    if (info & INVALID) {
      invalidCount++;
      i = start + 1;
      continue;
    }

    let reg = 0;
    if (info & M) {
      if (pos >= n) break;
      const modrm = code[pos++];
      const mod = modrm >>> 6;
      const rm = modrm & 0x07;
      reg = (modrm >>> 3) & 0x07;
      if (special === 2 && modrm === 0xd0) special = 3; // 0F 01 D0 = xgetbv
      if (mod !== 3) {
        if (rm === 4) {
          if (pos >= n) break;
          if (mod === 0 && (code[pos] & 0x07) === 5) pos += 4;
          pos++;
        } else if (mod === 0 && rm === 5) {
          pos += 4;
        }
        if (mod === 1) pos += 1;
        else if (mod === 2) pos += 4;
      }
    }
    switch (info & 0x0e) {
      case I8: pos += 1; break;
      case I16: pos += 2; break;
      case IZ: pos += p66 && !rexW ? 2 : 4; break;
      case IV: pos += rexW ? 8 : p66 ? 2 : 4; break;
      case MOFFS: pos += p67 ? 4 : 8; break;
      case I16_8: pos += 3; break;
      case GRP3: if (reg < 2) pos += b === 0xf6 ? 1 : p66 && !rexW ? 2 : 4; break;
      default: break;
    }
    if (info & REL32) pos += 4;
    if (pos > n) break; // instruction runs past the end of the section

    insnCount++;
    if (cls === 1) {
      legacyTotal++;
      regionLegacy[start >>> 12]++;
    } else if (cls === 2) {
      vexTotal++;
      regionModern[start >>> 12]++;
    } else if (cls >= 3) {
      evexTotal++;
      if (cls === 4) maskTotal++;
      regionModern[start >>> 12]++;
    } else if (special === 1) {
      cpuidCount++;
    } else if (special === 3) {
      xgetbvCount++;
    }
    i = pos;
  }

  let activeRegions = 0;
  let dominantRegions = 0;
  for (let r = 0; r < regionCount; r++) {
    const modern = regionModern[r];
    const legacy = regionLegacy[r];
    if (modern + legacy >= 4) {
      activeRegions++;
      if (modern >= 4 * legacy) dominantRegions++;
    }
  }
  return withTotals({
    legacyTotal, vexTotal, evexTotal, maskTotal, activeRegions, dominantRegions, cpuidCount, xgetbvCount,
    insnCount, invalidCount,
  });
}

const COUNT_KEYS = ['legacyTotal', 'vexTotal', 'evexTotal', 'maskTotal', 'activeRegions', 'dominantRegions', 'cpuidCount',
  'xgetbvCount', 'insnCount', 'invalidCount'];

function withTotals(counts) {
  const modernTotal = counts.vexTotal + counts.evexTotal;
  const vectorTotal = modernTotal + counts.legacyTotal;
  return {
    ...counts,
    modernTotal,
    vectorTotal,
    // Rounded half up with integers so that wheel_isa_check.py produces the identical value.
    modernRatio: vectorTotal ? Math.floor((modernTotal * 20000 + vectorTotal) / (2 * vectorTotal)) / 10000 : 0,
  };
}

function mergeStats(list) {
  const sum = {};
  for (const k of COUNT_KEYS) sum[k] = list.reduce((acc, s) => acc + s[k], 0);
  return withTotals(sum);
}

/** v0.1.0 rule, unchanged: >= 80 % VEX/EVEX and two thirds of the active 4 KiB regions dominated by it. */
function isWidespread(s) {
  return s.modernTotal >= WIDESPREAD_MIN_MODERN && s.activeRegions > 0 &&
    s.dominantRegions * 3 >= s.activeRegions * 2 && s.modernTotal * 100 >= s.vectorTotal * WIDESPREAD_RATIO_PCT;
}

/** v0.3.0 rule: at least 75 % VEX/EVEX (only evaluated when the binary has no OS-support guard). */
function isAvxMajority(s) {
  return s.modernTotal >= NO_OS_GUARD_MIN_MODERN && s.modernTotal * 100 >= s.vectorTotal * NO_OS_GUARD_RATIO_PCT;
}

// ------------------------------------------------------------------------- reports

function member(filename, status, reason, rule = null, extra = {}) {
  return {
    filename, status, reason, rule,
    glibcMax: null, ifuncCount: 0, irelativeCount: 0, cpuFeatureImports: [], codeSource: null, sectionsScanned: [], pyInitSymbols: [], stats: null,
    ...extra,
  };
}

/** Analyze one binary. Returns null when it is not an ELF64 x86-64 file. */
export function analyzeElf64(filename, bytes) {
  const { kind, label } = classifyBinary(bytes);
  if (kind === 'elf-truncated') return member(filename, 'unreadable', `${label}; not analyzed.`, 'unreadable-binary');
  if (kind !== 'elf64-x86-64') return null;
  let parsed;
  try {
    parsed = parseElf64Sections(bytes);
  } catch (exc) {
    if (!(exc instanceof ElfError) && !(exc instanceof RangeError)) throw exc;
    return member(filename, 'unreadable', `Malformed ELF structure: ${exc.message}`, 'unreadable-binary');
  }

  const code = parsed.code;
  const info = {
    glibcMax: parsed.glibcVersions.length ? parsed.glibcVersions[parsed.glibcVersions.length - 1] : null,
    ifuncCount: parsed.ifuncCount,
    irelativeCount: parsed.irelativeCount,
    cpuFeatureImports: parsed.cpuFeatureImports,
    codeSource: parsed.codeSource,
    sectionsScanned: code.map((c) => c.name),
    pyInitSymbols: parsed.pyInitSymbols,
  };
  if (!code.length) {
    const reason = parsed.truncated
      ? 'Executable code extends past the end of the file (truncated).'
      : 'No executable code found (section and program headers are missing or unusable).';
    return member(filename, 'unreadable', reason, 'unreadable-binary', info);
  }

  const perSection = code.map((c) => ({ name: c.name, stats: scanX86_64Code(c.bytes) }));
  const stats = info.stats = mergeStats(perSection.map((p) => p.stats));
  const imports = parsed.cpuFeatureImports;
  // A correct AVX check needs XGETBV (OS-enabled YMM/ZMM state). IFUNC/IRELATIVE resolvers and imported
  // CPU-feature symbols get it from another library. CPUID alone cannot establish that AVX is usable.
  const hasOsGuard = stats.xgetbvCount > 0 || parsed.ifuncCount > 0 || parsed.irelativeCount > 0 || imports.length > 0;
  const hasDispatch = hasOsGuard || stats.cpuidCount > 0;
  const avxSections = perSection.filter((p) => isWidespread(p.stats)).map((p) => p.name);
  const signals = `CPUID=${stats.cpuidCount}, XGETBV=${stats.xgetbvCount}, IFUNC=${parsed.ifuncCount}, ` +
    `IRELATIVE=${parsed.irelativeCount}, CPU-feature imports=${imports.length ? imports.join('+') : 0}`;
  const pct = stats.vectorTotal ? Math.floor((stats.modernTotal * 200 + stats.vectorTotal) / (2 * stats.vectorTotal)) : 0;

  let status = 'clean';
  let rule = null;
  let reason = 'Baseline x86-64 vector encoding (no widespread AVX/AVX-512 dominance detected).';
  if (isWidespread(stats)) {
    status = 'flagged';
    rule = 'widespread-avx';
    reason = `Widespread VEX/EVEX vector encoding (${pct}% modern across ${stats.dominantRegions}/${stats.activeRegions} ` +
      `active 4 KiB regions in ${info.sectionsScanned.join(', ')}) — high risk of SIGILL on x86-64-v2 CPUs.`;
  } else if (!hasOsGuard && isAvxMajority(stats)) {
    status = 'warning';
    rule = 'avx-without-os-guard';
    reason = `VEX/EVEX is ${pct}% of the vector code (${stats.modernTotal} instructions) and nothing in this binary can ` +
      `check that AVX is usable (${signals}) — unless the importer checks the CPU first, it crashes with SIGILL on CPUs without AVX.`;
  } else if (avxSections.length && !hasDispatch) {
    status = 'warning';
    rule = 'localized-avx';
    reason = `AVX/AVX-512 dominates section(s) ${avxSections.join(', ')} without detected ` +
      'CPUID/XGETBV/IFUNC/IRELATIVE guards or CPU-feature imports — inspect the callers of this code.';
  } else if (stats.evexTotal >= LOCALIZED_EVEX_MIN && !hasDispatch) {
    status = 'warning';
    rule = 'localized-avx';
    reason = `Localized AVX-512 (EVEX) instructions (${stats.evexTotal}) without detected ` +
      'CPUID/XGETBV/IFUNC/IRELATIVE guards or CPU-feature imports — inspect initialization path.';
  } else if (parsed.truncated) {
    status = 'unreadable';
    rule = 'unreadable-binary';
    reason = 'Some executable code extends past the end of the file (truncated); the rest looks baseline.';
  } else if (stats.modernTotal > 0 && hasDispatch) {
    reason = `AVX/AVX-512 (${stats.modernTotal}) alongside legacy SSE (${stats.legacyTotal}) with runtime dispatch (${signals}).`;
  }
  if (parsed.codeSource === 'segments') {
    reason += ' Section headers are unavailable: executable segments were scanned; GLIBC, IFUNC and IRELATIVE were not checked.';
  }
  return member(filename, status, reason, rule, info);
}

// ------------------------------------------------------------------------- ZIP (.whl) reading

let crcTable = null;
function crc32(bytes) {
  if (!crcTable) {
    crcTable = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      crcTable[n] = c >>> 0;
    }
  }
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) crc = crcTable[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

async function inflateRawBytes(compressed, nodeInflate) {
  if (nodeInflate) return nodeInflate(compressed);
  if (typeof DecompressionStream === 'undefined') {
    throw new Error('This browser does not support DecompressionStream("deflate-raw").');
  }
  const ds = new DecompressionStream('deflate-raw');
  const writer = ds.writable.getWriter();
  writer.write(compressed).catch(() => {});
  writer.close().catch(() => {});
  return new Uint8Array(await new Response(ds.readable).arrayBuffer());
}

function readCentralDirectory(bytes) {
  const v = view(bytes);
  let eocd = -1;
  const minPos = Math.max(0, bytes.length - 65557);
  for (let p = bytes.length - 22; p >= minPos; p--) {
    if (v.getUint32(p, true) === 0x06054b50) { eocd = p; break; }
  }
  if (eocd < 0) return null;
  let total = v.getUint16(eocd + 10, true);
  let cdOffset = v.getUint32(eocd + 16, true);
  if (total === 0xffff || cdOffset === 0xffffffff) { // ZIP64
    const loc = eocd - 20;
    if (loc < 0 || v.getUint32(loc, true) !== 0x07064b50) throw new Error('damaged ZIP archive: ZIP64 locator is missing');
    const z = readU64(v, loc + 8);
    if (z + 56 > bytes.length || v.getUint32(z, true) !== 0x06064b50) throw new Error('damaged ZIP archive: bad ZIP64 directory');
    total = readU64(v, z + 32);
    cdOffset = readU64(v, z + 48);
  }
  const entries = [];
  let pos = cdOffset;
  for (let i = 0; i < total; i++) {
    if (pos + 46 > bytes.length || v.getUint32(pos, true) !== 0x02014b50) throw new Error('damaged ZIP archive: bad central directory');
    const nameLen = v.getUint16(pos + 28, true);
    const extraLen = v.getUint16(pos + 30, true);
    const commentLen = v.getUint16(pos + 32, true);
    const e = {
      flags: v.getUint16(pos + 8, true),
      method: v.getUint16(pos + 10, true),
      crc: v.getUint32(pos + 16, true),
      compSize: v.getUint32(pos + 20, true),
      size: v.getUint32(pos + 24, true),
      localOff: v.getUint32(pos + 42, true),
      name: utf8.decode(bytes.subarray(pos + 46, pos + 46 + nameLen)),
    };
    let x = pos + 46 + nameLen;
    const xEnd = Math.min(x + extraLen, bytes.length);
    while (x + 4 <= xEnd) { // ZIP64 extended information
      const id = v.getUint16(x, true);
      const len = v.getUint16(x + 2, true);
      if (id === 0x0001) {
        let q = x + 4;
        if (e.size === 0xffffffff && q + 8 <= xEnd) { e.size = readU64(v, q); q += 8; }
        if (e.compSize === 0xffffffff && q + 8 <= xEnd) { e.compSize = readU64(v, q); q += 8; }
        if (e.localOff === 0xffffffff && q + 8 <= xEnd) { e.localOff = readU64(v, q); }
      }
      x += 4 + len;
    }
    entries.push(e);
    pos += 46 + nameLen + extraLen + commentLen;
  }
  return entries;
}

async function readZipMember(bytes, e, nodeInflate, verifyCrc) {
  const v = view(bytes);
  const lh = e.localOff;
  if (lh + 30 > bytes.length || v.getUint32(lh, true) !== 0x04034b50) throw new Error('Bad magic number for file header');
  if (e.flags & 0x1) throw new Error('member is encrypted');
  const dataStart = lh + 30 + v.getUint16(lh + 26, true) + v.getUint16(lh + 28, true);
  if (dataStart + e.compSize > bytes.length) throw new Error('member data extends past the end of the archive');
  const raw = bytes.subarray(dataStart, dataStart + e.compSize);
  let data;
  if (e.method === 0) data = raw;
  else if (e.method === 8) data = await inflateRawBytes(raw, nodeInflate);
  else throw new Error(`unsupported compression method ${e.method}`);
  if (data.length !== e.size || (verifyCrc && crc32(data) !== e.crc)) throw new Error(`Bad CRC-32 for file '${e.name}'`);
  return data;
}

/**
 * Analyze a wheel (ZIP) or a single binary held in memory.
 * opts.nodeInflate: raw-inflate function for Node.js; opts.verifyCrc: false skips the CRC-32 check that
 * Python's zipfile always performs (only for hand-built sample archives that carry no CRC).
 * Throws an Error when the bytes are neither a ZIP archive nor a recognized native binary.
 */
export async function analyzeWheelBytes(archiveName, bytes, opts = {}) {
  const members = [];
  const skipped = [];
  let siblings = 0;

  /** Record one candidate binary; false when its format is not recognized. */
  const visit = (filename, data) => {
    const rep = analyzeElf64(filename, data);
    if (rep) { members.push(rep); return true; }
    const { kind, label } = classifyBinary(data);
    if (kind === 'unknown') return false;
    skipped.push({ filename, kind, format: label });
    return true;
  };

  if (visit(archiveName, bytes)) return summarize(archiveName, members, siblings, skipped);
  const entries = readCentralDirectory(bytes);
  if (!entries) {
    if (BINARY_NAME_RE.test(archiveName)) { // e.g. a linker script or placeholder named *.so
      skipped.push({ filename: archiveName, kind: 'unknown', format: 'unrecognized format' });
      return summarize(archiveName, members, siblings, skipped);
    }
    throw new Error('not a valid .whl (ZIP) archive or a recognized native binary');
  }

  const allNames = new Set(entries.map((e) => e.name));
  for (const e of entries) {
    const lower = e.name.toLowerCase();
    const namedBinary = BINARY_NAME_RE.test(e.name);
    if (e.name.endsWith('/') || !(namedBinary || lower.includes('.so') || lower.includes('.libs/'))) continue;
    const sibling = e.name.replace(SIBLING_RE, '');
    if (sibling !== e.name && allNames.has(sibling)) { siblings++; continue; }
    let payload;
    try {
      payload = await readZipMember(bytes, e, opts.nodeInflate, opts.verifyCrc !== false);
    } catch (exc) {
      members.push(member(e.name, 'unreadable', `Cannot read archive member: ${exc.message}`, 'unreadable-binary'));
      continue;
    }
    if (!visit(e.name, payload) && namedBinary) {
      skipped.push({ filename: e.name, kind: 'unknown', format: 'unrecognized format' });
    }
  }
  return summarize(archiveName, members, siblings, skipped);
}

/** Lowest GLIBC promised by the wheel's manylinux tags (compressed tag sets list several). */
export function claimedGlibc(archiveName) {
  const claims = [...archiveName.matchAll(MANYLINUX_RE)].map((m) => `${m[1]}.${m[2]}`);
  const lower = archiveName.toLowerCase();
  for (const [tag, ver] of Object.entries(LEGACY_MANYLINUX)) if (lower.includes(tag)) claims.push(ver);
  return claims.length ? claims.sort(compareGlibc)[0] : null;
}

function summarize(archiveName, members, siblings, skipped) {
  const count = (status) => members.filter((m) => m.status === status).length;
  const glibcs = members.map((m) => m.glibcMax).filter(Boolean).sort(compareGlibc);
  const maxGlibc = glibcs.length ? glibcs[glibcs.length - 1] : null;
  const claimed = claimedGlibc(archiveName);
  let verdict = 'no_elf';
  if (members.length) verdict = ['flagged', 'warning', 'unreadable'].find((s) => count(s)) || 'clean';
  const nonLinux = skipped.filter((s) => s.kind === 'macho' || s.kind === 'pe').length;
  return {
    archiveName,
    verdict,
    elfCount: members.length,
    flaggedCount: count('flagged'),
    warningCount: count('warning'),
    unreadableCount: count('unreadable'),
    skippedSiblings: siblings,
    skippedNonLinuxBinaries: nonLinux,
    skippedOtherBinaries: skipped.length - nonLinux,
    skippedMembers: skipped,
    claimedManlinux: claimed, // spelling kept for the v0.1 lab UI
    maxGlibc,
    glibcMismatch: Boolean(claimed && maxGlibc && compareGlibc(maxGlibc, claimed) > 0),
    members,
  };
}
