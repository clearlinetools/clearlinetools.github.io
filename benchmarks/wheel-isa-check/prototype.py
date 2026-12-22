"""Offline triage for unintended AVX-family requirements of Linux x86-64 wheels."""
import io
import json
import re
import sys
import zipfile
from collections import Counter, defaultdict
from elftools.elf.elffile import ELFFile
from iced_x86 import Decoder, EncodingKind, FlowControl, Mnemonic, Register

VECTOR = {EncodingKind.VEX, EncodingKind.EVEX}
CHECK = {Mnemonic.CPUID, Mnemonic.XGETBV}
EXIT = {FlowControl.RETURN, FlowControl.INDIRECT_BRANCH,
        FlowControl.EXCEPTION, FlowControl.INTERRUPT}


def entry_signal(code, base, entry):
    """Explore initial direct paths only. Stop at a feature check or unknown jump."""
    todo = [(entry, 0)]
    visited = set()
    while todo and len(visited) < 512:
        pc, depth = todo.pop()
        if pc in visited or not base <= pc < base + len(code):
            continue
        window = code[pc - base:pc - base + 512]
        for ins in Decoder(64, window, ip=pc):
            if ins.ip in visited or ins.is_invalid or ins.mnemonic in CHECK:
                break
            visited.add(ins.ip)
            if ins.encoding in VECTOR:
                return hex(ins.ip)
            flow = ins.flow_control
            if flow in EXIT:
                break
            if flow == FlowControl.CALL and depth < 2:
                todo.append((ins.near_branch_target, depth + 1))
            if flow == FlowControl.UNCONDITIONAL_BRANCH:
                todo.append((ins.near_branch_target, depth))
                break
            if flow == FlowControl.CONDITIONAL_BRANCH:
                break
    return None


def inspect(data):
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name(".text")
    if text is None:
        return None
    base, code = text["sh_addr"], text.data()
    dyn = elf.get_section_by_name(".dynsym")
    if dyn:
        for sym in dyn.iter_symbols():
            if sym.name.startswith("PyInit_") and sym["st_value"]:
                address = entry_signal(code, base, sym["st_value"])
                if address:
                    return {"reason": "initialization path", "root": sym.name, "va": address}

    # Runtime dispatch tends to put specialized code in a few regions. Count
    # mixed and legacy regions too, so one hot SIMD kernel cannot win by volume.
    regions = defaultdict(Counter)
    examples = {}
    for ins in Decoder(64, code, ip=base):
        if ins.is_invalid:
            continue
        if not (Register.XMM0 <= ins.op0_register <= Register.ZMM31 or
                Register.XMM0 <= ins.op1_register <= Register.ZMM31):
            continue
        region = (ins.ip - base) // 4096
        modern = ins.encoding in VECTOR
        regions[region][modern] += 1
        if modern and region not in examples:
            examples[region] = hex(ins.ip)
    active = {k: v for k, v in regions.items() if sum(v.values()) >= 4}
    dominant = [k for k, v in active.items() if v[True] >= 4 * v[False]]
    n = sum(v[True] for v in active.values())
    if n >= 24 and len(dominant) * 3 >= len(active) * 2:
        return {"reason": "widespread vector encoding", "regions": len(active),
                "dominant": len(dominant), "va": examples[dominant[0]]}
    return None


def scan(path):
    hits = []
    objects = 0
    with zipfile.ZipFile(path) as z:
        names = set(z.namelist())
        for f in z.infolist():
            with z.open(f) as stream:
                header = stream.read(20)
                if not header.startswith(b"\x7fELF\x02\x01") or header[18:20] != b">\0":
                    continue
                objects += 1
                sibling = re.sub(r"[_-](?:avx(?:2|512)?|sse\d+)(?=\.)", "",
                                 f.filename, flags=re.I)
                if sibling != f.filename and sibling in names:
                    continue
                reason = inspect(header + stream.read())
                if reason:
                    hits.append([f.filename, reason])
    if not objects:
        raise ValueError("no x86-64 ELF member")
    return {"flag": bool(hits), "objects": objects, "evidence": hits}


if __name__ == "__main__":
    print(json.dumps(scan(sys.argv[1])))
