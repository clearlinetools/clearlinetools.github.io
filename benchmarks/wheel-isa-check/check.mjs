/**
 * Zero-network Linux x86-64 Python wheel (.whl) & ELF (.so) ISA / GLIBC analyzer.
 * Runs identically in modern browsers (using DecompressionStream) and Node.js 22 (using zlib).
 *
 * Clearline Tools · MIT License · https://clearlinetools.github.io/wheel-native-abi-guard-lab.html
 */

const ELF_MAGIC = [0x7f, 0x45, 0x4c, 0x46];
const EM_X86_64 = 62;
const SHT_DYNSYM = 11;
const SHT_GNU_VERNEED = 0x6ffffffe;
const STT_GNU_IFUNC = 10;

const SIBLING_RE = /[_-](?:avx(?:2|512)?|sse\d+)(?=\.)/i;
const GLIBC_RE = /^GLIBC_(\d+)\.(\d+)(?:\.(\d+))?$/;

function readU16(v, o) { return v.getUint16(o, true); }
function readU32(v, o) { return v.getUint32(o, true); }
function readU64(v, o) {
  const lo = v.getUint32(o, true);
  const hi = v.getUint32(o + 4, true);
  return hi * 0x100000000 + lo;
}

function readCString(bytes, offset) {
  if (offset < 0 || offset >= bytes.length) return '';
  let end = offset;
  while (end < bytes.length && bytes[end] !== 0) end++;
  return new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(offset, end));
}

export function isElf64X86_64(bytes) {
  if (!bytes || bytes.length < 64) return false;
  for (let i = 0; i < 4; i++) if (bytes[i] !== ELF_MAGIC[i]) return false;
  if (bytes[4] !== 2 || bytes[5] !== 1) return false; // 64-bit, little-endian
  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return readU16(v, 18) === EM_X86_64;
}

function compareGlibc(a, b) {
  const pa = a.split('.').map(Number);
  const pb = b.split('.').map(Number);
  for (let i = 0; i < 3; i++) {
    const d = (pa[i] || 0) - (pb[i] || 0);
    if (d !== 0) return d;
  }
  return 0;
}

/**
 * Parse ELF64 section headers to locate .text, .dynsym (IFUNC/PyInit), and .gnu.version_r (GLIBC versions).
 */
export function parseElf64Sections(bytes) {
  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const shoff = readU64(v, 40);
  const shentsize = readU16(v, 58);
  const shnum = readU16(v, 60);
  const shstrndx = readU16(v, 62);
  if (!shoff || !shentsize || !shnum || shoff + shnum * shentsize > bytes.length) {
    return { text: null, textAddr: 0, ifuncCount: 0, pyInitSymbols: [], glibcVersions: [] };
  }

  const readSh = (idx) => {
    const o = shoff + idx * shentsize;
    return {
      nameOff: readU32(v, o),
      type: readU32(v, o + 4),
      addr: readU64(v, o + 16),
      offset: readU64(v, o + 24),
      size: readU64(v, o + 32),
      link: readU32(v, o + 40),
      entsize: readU64(v, o + 56),
    };
  };

  const shstr = shstrndx < shnum ? readSh(shstrndx) : null;
  const shstrBytes = shstr && shstr.offset + shstr.size <= bytes.length
    ? bytes.subarray(shstr.offset, shstr.offset + shstr.size)
    : new Uint8Array(0);

  const sections = [];
  for (let i = 0; i < shnum; i++) {
    const sh = readSh(i);
    sh.name = readCString(shstrBytes, sh.nameOff);
    sections.push(sh);
  }

  let text = null;
  let textAddr = 0;
  let ifuncCount = 0;
  const pyInitSymbols = [];
  const glibcSet = new Set();

  for (const sh of sections) {
    if (sh.name === '.text' && sh.offset + sh.size <= bytes.length) {
      text = bytes.subarray(sh.offset, sh.offset + sh.size);
      textAddr = sh.addr;
    } else if (sh.type === SHT_DYNSYM && sh.entsize >= 24 && sh.link < sections.length) {
      const strSec = sections[sh.link];
      const strBytes = strSec.offset + strSec.size <= bytes.length
        ? bytes.subarray(strSec.offset, strSec.offset + strSec.size)
        : new Uint8Array(0);
      const count = Math.floor(sh.size / sh.entsize);
      for (let i = 0; i < count; i++) {
        const so = sh.offset + i * sh.entsize;
        if (so + 24 > bytes.length) break;
        const stName = readU32(v, so);
        const stInfo = bytes[so + 4];
        const stType = stInfo & 0x0f;
        if (stType === STT_GNU_IFUNC) ifuncCount++;
        const symName = readCString(strBytes, stName);
        if (symName.startsWith('PyInit_')) pyInitSymbols.push(symName);
      }
    } else if (sh.type === SHT_GNU_VERNEED && sh.link < sections.length && sh.offset + sh.size <= bytes.length) {
      const strSec = sections[sh.link];
      const strBytes = strSec.offset + strSec.size <= bytes.length
        ? bytes.subarray(strSec.offset, strSec.offset + strSec.size)
        : new Uint8Array(0);
      let pos = sh.offset;
      const limit = sh.offset + sh.size;
      for (let guard = 0; guard < 1024 && pos + 16 <= limit; guard++) {
        const vnCnt = readU16(v, pos + 2);
        const vnAux = readU32(v, pos + 8);
        const vnNext = readU32(v, pos + 12);
        let auxPos = pos + vnAux;
        for (let j = 0; j < vnCnt && auxPos + 16 <= limit; j++) {
          const vnaName = readU32(v, auxPos + 8);
          const vnaNext = readU32(v, auxPos + 12);
          const name = readCString(strBytes, vnaName);
          const m = GLIBC_RE.exec(name);
          if (m) glibcSet.add(`${m[1]}.${m[2]}${m[3] ? '.' + m[3] : ''}`);
          if (!vnaNext) break;
          auxPos += vnaNext;
        }
        if (!vnNext) break;
        pos += vnNext;
      }
    }
  }

  const glibcVersions = [...glibcSet].sort(compareGlibc);
  return { text, textAddr, ifuncCount, pyInitSymbols, glibcVersions };
}

/**
 * Lightweight x86-64 stream scanner for .text:
 * Classifies legacy SSE vector ops vs VEX (AVX/AVX2/FMA/BMI) vs EVEX (AVX-512)
 * across 4 KiB code regions, and detects CPUID / XGETBV dispatch instructions.
 */
export function scanX86_64Code(code) {
  const len = code.length;
  const regions = new Map(); // regionId -> { legacy: 0, vex: 0, evex: 0 }
  let vexTotal = 0;
  let evexTotal = 0;
  let legacyTotal = 0;
  let cpuidCount = 0;
  let xgetbvCount = 0;

  const bump = (offset, kind) => {
    const rid = offset >>> 12; // 4 KiB region
    let r = regions.get(rid);
    if (!r) { r = { legacy: 0, vex: 0, evex: 0 }; regions.set(rid, r); }
    r[kind]++;
  };

  let i = 0;
  while (i < len) {
    const b0 = code[i];

    // CPUID: 0F A2 ; XGETBV: 0F 01 D0
    if (b0 === 0x0f && i + 1 < len) {
      const b1 = code[i + 1];
      if (b1 === 0xa2) { cpuidCount++; i += 2; continue; }
      if (b1 === 0x01 && i + 2 < len && code[i + 2] === 0xd0) { xgetbvCount++; i += 3; continue; }
      // Legacy SSE vector ops: 0F 10..17, 0F 28..2F, 0F 50..5F, 0F C2, 0F C6
      if ((b1 >= 0x10 && b1 <= 0x17) || (b1 >= 0x28 && b1 <= 0x2f) || (b1 >= 0x50 && b1 <= 0x5f) || b1 === 0xc2 || b1 === 0xc6) {
        legacyTotal++;
        bump(i, 'legacy');
        i += 3;
        continue;
      }
    }

    // Prefixed legacy SSE/SSE2/SSE3/SSSE3/SSE4: (66|F2|F3) [REX] 0F <sse_op>
    if ((b0 === 0x66 || b0 === 0xf2 || b0 === 0xf3) && i + 2 < len) {
      let p = i + 1;
      if ((code[p] & 0xf0) === 0x40 && p + 2 < len) p++;
      if (code[p] === 0x0f && p + 1 < len) {
        const op = code[p + 1];
        if ((op >= 0x10 && op <= 0x17) || (op >= 0x28 && op <= 0x2f) || (op >= 0x50 && op <= 0x7f) ||
            (op >= 0xd0 && op <= 0xff) || op === 0x38 || op === 0x3a) {
          legacyTotal++;
          bump(i, 'legacy');
          i = p + 3;
          continue;
        }
      }
    }

    // 2-byte VEX (C5) in 64-bit mode: byte1 must have bit 7 (R) or valid vvvv/L/pp, followed by opcode
    if (b0 === 0xc5 && i + 3 < len) {
      const b1 = code[i + 1];
      const op = code[i + 2];
      // Valid VEX2 vector opcodes (AVX/AVX2 arithmetic/load/store/shuffle)
      if ((op >= 0x10 && op <= 0x17) || (op >= 0x28 && op <= 0x2f) || (op >= 0x50 && op <= 0x7f) ||
          (op >= 0xc2 && op <= 0xc6) || (op >= 0xd0 && op <= 0xff)) {
        // Filter out unlikely 0xC5 LDS (invalid in 64-bit) noise: check pp/L bits reasonable
        if ((b1 & 0x03) <= 3) {
          vexTotal++;
          bump(i, 'vex');
          i += 4;
          continue;
        }
      }
    }

    // 3-byte VEX (C4) in 64-bit mode: byte1 map_select (bits 4..0) MUST be 1, 2, or 3
    if (b0 === 0xc4 && i + 4 < len) {
      const b1 = code[i + 1];
      const mapSel = b1 & 0x1f;
      if (mapSel >= 1 && mapSel <= 3) {
        vexTotal++;
        bump(i, 'vex');
        i += 5;
        continue;
      }
    }

    // 4-byte EVEX (62) in 64-bit mode: byte1 bits 3..2 == 0, map_select 1..3 (or 5..6), byte2 bit 2 == 1
    if (b0 === 0x62 && i + 5 < len) {
      const b1 = code[i + 1];
      const b2 = code[i + 2];
      const mapSel = b1 & 0x07;
      if ((b1 & 0x0c) === 0 && (b2 & 0x04) === 0x04 && (mapSel === 1 || mapSel === 2 || mapSel === 3 || mapSel === 5 || mapSel === 6)) {
        evexTotal++;
        bump(i, 'evex');
        i += 6;
        continue;
      }
    }

    i++;
  }

  let activeRegions = 0;
  let dominantRegions = 0;
  for (const r of regions.values()) {
    const modern = r.vex + r.evex;
    const total = modern + r.legacy;
    if (total >= 4) {
      activeRegions++;
      if (modern >= 4 * r.legacy) dominantRegions++;
    }
  }

  const modernTotal = vexTotal + evexTotal;
  const vectorTotal = modernTotal + legacyTotal;
  const modernRatio = vectorTotal > 0 ? modernTotal / vectorTotal : 0;

  return {
    legacyTotal,
    vexTotal,
    evexTotal,
    modernTotal,
    vectorTotal,
    modernRatio,
    activeRegions,
    dominantRegions,
    cpuidCount,
    xgetbvCount,
  };
}

export function analyzeElf64(filename, bytes) {
  if (!isElf64X86_64(bytes)) return null;
  const parsed = parseElf64Sections(bytes);
  if (!parsed.text || parsed.text.length === 0) {
    return {
      filename,
      status: 'clean',
      reason: 'No executable .text section',
      glibcMax: parsed.glibcVersions.length ? parsed.glibcVersions[parsed.glibcVersions.length - 1] : null,
      ifuncCount: parsed.ifuncCount,
      stats: null,
    };
  }
  const stats = scanX86_64Code(parsed.text);
  const hasRuntimeDispatch = parsed.ifuncCount > 0 || stats.cpuidCount > 0 || stats.xgetbvCount > 0;
  const widespreadModern =
    stats.modernTotal >= 24 &&
    stats.activeRegions > 0 &&
    stats.dominantRegions * 3 >= stats.activeRegions * 2 &&
    stats.modernRatio >= 0.80;
  const unguardedEvex = stats.evexTotal >= 8 && !hasRuntimeDispatch;

  let status = 'clean';
  let reason = 'Baseline x86-64 vector encoding (no widespread AVX/AVX-512 dominance detected).';

  if (widespreadModern) {
    status = 'flagged';
    reason = `Widespread VEX/EVEX vector encoding (${Math.round(stats.modernRatio * 100)}% modern across ${stats.dominantRegions}/${stats.activeRegions} active 4 KiB regions) — high risk of SIGILL on x86-64-v2 CPUs.`;
  } else if (unguardedEvex) {
    status = 'warning';
    reason = `Localized AVX-512 (EVEX) instructions (${stats.evexTotal}) found without detected CPUID/XGETBV/IFUNC guards — inspect initialization path (informational raw-byte scan; verify with objdump/QEMU because large multi-arch wheels can trigger false notices).`;
  } else if (stats.modernTotal > 0 && hasRuntimeDispatch) {
    status = 'clean';
    reason = `Contains AVX/AVX-512 instructions (${stats.modernTotal}) alongside legacy SSE (${stats.legacyTotal}) and runtime dispatch signals (CPUID=${stats.cpuidCount}, XGETBV=${stats.xgetbvCount}, IFUNC=${parsed.ifuncCount}).`;
  }

  return {
    filename,
    status,
    reason,
    glibcMax: parsed.glibcVersions.length ? parsed.glibcVersions[parsed.glibcVersions.length - 1] : null,
    ifuncCount: parsed.ifuncCount,
    pyInitSymbols: parsed.pyInitSymbols,
    stats,
  };
}

async function inflateRawBytes(compressed, nodeInflate) {
  if (nodeInflate) return nodeInflate(compressed);
  if (typeof DecompressionStream === 'undefined') {
    throw new Error('This browser does not support DecompressionStream("deflate-raw").');
  }
  const ds = new DecompressionStream('deflate-raw');
  const writer = ds.writable.getWriter();
  writer.write(compressed);
  writer.close();
  const out = await new Response(ds.readable).arrayBuffer();
  return new Uint8Array(out);
}

/**
 * Parse a standard ZIP (.whl) archive in-memory and extract ELF64 x86-64 members.
 */
export async function analyzeWheelBytes(archiveName, bytes, opts = {}) {
  if (isElf64X86_64(bytes)) {
    const r = analyzeElf64(archiveName, bytes);
    return summarizeResults(archiveName, [r], 0);
  }

  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  // Find End of Central Directory (0x06054b50) within last 65557 bytes
  let eocd = -1;
  const minPos = Math.max(0, bytes.length - 65557);
  for (let p = bytes.length - 22; p >= minPos; p--) {
    if (readU32(v, p) === 0x06054b50) { eocd = p; break; }
  }
  if (eocd < 0) {
    throw new Error('Not a valid .whl (ZIP) archive or ELF64 x86-64 .so binary.');
  }

  const totalEntries = readU16(v, eocd + 10);
  const cdOffset = readU32(v, eocd + 16);
  const entries = [];
  let pos = cdOffset;
  for (let i = 0; i < totalEntries && pos + 46 <= bytes.length; i++) {
    if (readU32(v, pos) !== 0x02014b50) break;
    const method = readU16(v, pos + 10);
    const compSize = readU32(v, pos + 20);
    const uncompSize = readU32(v, pos + 24);
    const nameLen = readU16(v, pos + 28);
    const extraLen = readU16(v, pos + 30);
    const commentLen = readU16(v, pos + 32);
    const localHeaderOff = readU32(v, pos + 42);
    const name = new TextDecoder('utf-8').decode(bytes.subarray(pos + 46, pos + 46 + nameLen));
    entries.push({ name, method, compSize, uncompSize, localHeaderOff });
    pos += 46 + nameLen + extraLen + commentLen;
  }

  const allNames = new Set(entries.map((e) => e.name));
  const members = [];
  let skippedSiblings = 0;

  for (const e of entries) {
    if (e.name.endsWith('/')) continue;
    // Fast filter: check likely native objects (.so, .so.*, or no extension inside .libs)
    const lower = e.name.toLowerCase();
    if (!lower.includes('.so') && !lower.includes('.libs/')) continue;

    const sibling = e.name.replace(SIBLING_RE, '');
    if (sibling !== e.name && allNames.has(sibling)) {
      skippedSiblings++;
      continue;
    }

    const lh = e.localHeaderOff;
    if (lh + 30 > bytes.length || readU32(v, lh) !== 0x04034b50) continue;
    const lNameLen = readU16(v, lh + 26);
    const lExtraLen = readU16(v, lh + 28);
    const dataStart = lh + 30 + lNameLen + lExtraLen;
    if (dataStart + e.compSize > bytes.length) continue;

    const rawSlice = bytes.subarray(dataStart, dataStart + e.compSize);
    let fileBytes;
    if (e.method === 0) {
      fileBytes = rawSlice;
    } else if (e.method === 8) {
      fileBytes = await inflateRawBytes(rawSlice, opts.nodeInflate);
    } else {
      continue;
    }

    const res = analyzeElf64(e.name, fileBytes);
    if (res) members.push(res);
  }

  return summarizeResults(archiveName, members, skippedSiblings);
}

function summarizeResults(archiveName, members, skippedSiblings) {
  const flagged = members.filter((m) => m.status === 'flagged');
  const warnings = members.filter((m) => m.status === 'warning');
  const glibcList = members.map((m) => m.glibcMax).filter(Boolean).sort(compareGlibc);
  const maxGlibc = glibcList.length ? glibcList[glibcList.length - 1] : null;

  let verdict = 'clean';
  if (members.length === 0) verdict = 'no_elf';
  else if (flagged.length > 0) verdict = 'flagged';
  else if (warnings.length > 0) verdict = 'warning';

  // Extract claimed manylinux tag from filename if present
  const tagMatch = /manylinux_(\d+)_(\d+)_x86_64/i.exec(archiveName);
  const claimedManlinux = tagMatch ? `${tagMatch[1]}.${tagMatch[2]}` : (/manylinux2014_x86_64/i.test(archiveName) ? '2.17' : null);
  const glibcMismatch = Boolean(claimedManlinux && maxGlibc && compareGlibc(maxGlibc, claimedManlinux) > 0);

  return {
    archiveName,
    verdict,
    elfCount: members.length,
    flaggedCount: flagged.length,
    warningCount: warnings.length,
    skippedSiblings,
    claimedManlinux,
    maxGlibc,
    glibcMismatch,
    members,
  };
}
