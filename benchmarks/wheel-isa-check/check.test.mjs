import assert from 'node:assert/strict';
import test from 'node:test';
import zlib from 'node:zlib';
import { analyzeElf64, analyzeWheelBytes, isElf64X86_64 } from './check.mjs';

/** Build a minimal valid ELF64 x86-64 binary with a .text section and optional GNU_IFUNC .dynsym. */
function makeSyntheticElf64(codeBytes, { ifunc = false } = {}) {
  const shstr = Buffer.from('\0.text\0.shstrtab\0.dynsym\0.dynstr\0', 'ascii');
  const dynstr = Buffer.from('\0PyInit_demo\0fast_kernel\0', 'ascii');
  const dynsym = Buffer.alloc(24 * 3);
  // Symbol 1: PyInit_demo (FUNC)
  dynsym.writeUInt32LE(1, 24);
  dynsym[24 + 4] = (1 << 4) | 2;
  // Symbol 2: fast_kernel (GNU_IFUNC if requested, else FUNC)
  dynsym.writeUInt32LE(13, 48);
  dynsym[48 + 4] = (1 << 4) | (ifunc ? 10 : 2);

  const codeOff = 64;
  const shstrOff = codeOff + codeBytes.length;
  const dynsymOff = shstrOff + shstr.length;
  const dynstrOff = dynsymOff + dynsym.length;
  const shOff = dynstrOff + dynstr.length;
  const total = shOff + 5 * 64;

  const buf = Buffer.alloc(total);
  // ELF header
  buf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
  buf.writeUInt16LE(3, 16); // ET_DYN
  buf.writeUInt16LE(62, 18); // EM_X86_64
  buf.writeUInt32LE(1, 20);
  buf.writeBigUInt64LE(BigInt(shOff), 40);
  buf.writeUInt16LE(64, 52);
  buf.writeUInt16LE(64, 58); // shentsize
  buf.writeUInt16LE(5, 60);  // shnum
  buf.writeUInt16LE(2, 62);  // shstrndx

  codeBytes.copy(buf, codeOff);
  shstr.copy(buf, shstrOff);
  dynsym.copy(buf, dynsymOff);
  dynstr.copy(buf, dynstrOff);

  const writeSh = (idx, { nameOff, type, addr = 0, off = 0, size = 0, link = 0, entsize = 0 }) => {
    const o = shOff + idx * 64;
    buf.writeUInt32LE(nameOff, o);
    buf.writeUInt32LE(type, o + 4);
    buf.writeBigUInt64LE(BigInt(addr), o + 16);
    buf.writeBigUInt64LE(BigInt(off), o + 24);
    buf.writeBigUInt64LE(BigInt(size), o + 32);
    buf.writeUInt32LE(link, o + 40);
    buf.writeBigUInt64LE(BigInt(entsize), o + 56);
  };
  writeSh(1, { nameOff: 1, type: 1, addr: 0x1000, off: codeOff, size: codeBytes.length }); // .text
  writeSh(2, { nameOff: 7, type: 3, off: shstrOff, size: shstr.length }); // .shstrtab
  writeSh(3, { nameOff: 17, type: 11, off: dynsymOff, size: dynsym.length, link: 4, entsize: 24 }); // .dynsym
  writeSh(4, { nameOff: 25, type: 3, off: dynstrOff, size: dynstr.length }); // .dynstr
  return new Uint8Array(buf);
}

/** Build a minimal uncompressed/deflated ZIP archive (.whl). */
function makeZip(entries) {
  const localParts = [];
  const cdParts = [];
  let offset = 0;
  for (const { name, data, deflate = true } of entries) {
    const nameBuf = Buffer.from(name, 'utf-8');
    const raw = Buffer.from(data);
    const comp = deflate ? zlib.deflateRawSync(raw) : raw;
    const method = deflate ? 8 : 0;

    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(method, 8);
    lh.writeUInt32LE(comp.length, 18);
    lh.writeUInt32LE(raw.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26);
    localParts.push(lh, nameBuf, comp);

    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(20, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt16LE(method, 10);
    cd.writeUInt32LE(comp.length, 20);
    cd.writeUInt32LE(raw.length, 24);
    cd.writeUInt16LE(nameBuf.length, 28);
    cd.writeUInt32LE(offset, 42);
    cdParts.push(cd, nameBuf);

    offset += lh.length + nameBuf.length + comp.length;
  }
  const cdBuf = Buffer.concat(cdParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return new Uint8Array(Buffer.concat([...localParts, cdBuf, eocd]));
}

test('flags widespread VEX AVX2 wheel as SIGILL risk', async () => {
  // 40 3-byte VEX instructions across 2 4KiB regions
  const vex = Buffer.from([0xc4, 0xe2, 0x7d, 0x58, 0xc0]);
  const pad = Buffer.alloc(4096, 0x90);
  const code = Buffer.concat([...Array(20).fill(vex), pad, ...Array(20).fill(vex)]);
  const elf = makeSyntheticElf64(code);
  assert.equal(isElf64X86_64(elf), true);
  const whl = makeZip([{ name: 'demo/_core.cpython-312-x86_64-linux-gnu.so', data: elf }]);
  const res = await analyzeWheelBytes('demo-1.0.0-cp312-cp312-manylinux_2_28_x86_64.whl', whl, {
    nodeInflate: (b) => new Uint8Array(zlib.inflateRawSync(b)),
  });
  assert.equal(res.verdict, 'flagged');
  assert.equal(res.flaggedCount, 1);
  assert.equal(res.elfCount, 1);
});

test('passes runtime-dispatched fat wheel with CPUID + IFUNC and dominant SSE baseline', async () => {
  const sse = Buffer.from([0x66, 0x0f, 0x58, 0xc1]); // addpd xmm0, xmm1
  const cpuid = Buffer.from([0x0f, 0xa2, 0x0f, 0x01, 0xd0]); // cpuid + xgetbv
  const avx = Buffer.from([0xc4, 0xe2, 0x7d, 0x58, 0xc0]);
  const pad = Buffer.alloc(4096, 0x90);
  // 2 SSE regions + 1 small AVX2 kernel region with CPUID/XGETBV + GNU_IFUNC
  const code = Buffer.concat([
    cpuid,
    ...Array(30).fill(sse), pad,
    ...Array(30).fill(sse), pad,
    ...Array(10).fill(avx),
  ]);
  const elf = makeSyntheticElf64(code, { ifunc: true });
  const whl = makeZip([{ name: 'fastlib/_math.cpython-312-x86_64-linux-gnu.so', data: elf }]);
  const res = await analyzeWheelBytes('fastlib-2.0.0-cp312-cp312-manylinux_2_17_x86_64.whl', whl, {
    nodeInflate: (b) => new Uint8Array(zlib.inflateRawSync(b)),
  });
  assert.equal(res.verdict, 'clean');
  assert.equal(res.flaggedCount, 0);
  assert.equal(res.members[0].ifuncCount, 1);
});

test('warns on localized unguarded AVX-512 EVEX instructions (ipctk 1.6.1 pattern)', () => {
  const sse = Buffer.from([0x66, 0x0f, 0x58, 0xc1]);
  const evex = Buffer.from([0x62, 0xf1, 0x7d, 0x48, 0x58, 0xc0]);
  const pad = Buffer.alloc(4096, 0x90);
  const code = Buffer.concat([...Array(40).fill(sse), pad, ...Array(12).fill(evex)]);
  const elf = makeSyntheticElf64(code);
  const res = analyzeElf64('ipctk/_ipctk.so', elf);
  assert.equal(res.status, 'warning');
  assert.ok(res.stats.evexTotal >= 8);
});

test('skips explicit _avx2 sibling when base .so exists in wheel', async () => {
  const sse = Buffer.from([0x66, 0x0f, 0x58, 0xc1]);
  const vex = Buffer.from([0xc4, 0xe2, 0x7d, 0x58, 0xc0]);
  const baseElf = makeSyntheticElf64(Buffer.concat([...Array(30).fill(sse)]));
  const avx2Elf = makeSyntheticElf64(Buffer.concat([...Array(40).fill(vex)]));
  const whl = makeZip([
    { name: 'pkg/lib.so', data: baseElf },
    { name: 'pkg/lib_avx2.so', data: avx2Elf },
  ]);
  const res = await analyzeWheelBytes('pkg-1.0.0-cp312-cp312-manylinux2014_x86_64.whl', whl, {
    nodeInflate: (b) => new Uint8Array(zlib.inflateRawSync(b)),
  });
  assert.equal(res.verdict, 'clean');
  assert.equal(res.skippedSiblings, 1);
  assert.equal(res.elfCount, 1);
});
