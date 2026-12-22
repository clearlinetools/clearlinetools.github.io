"""Free comparator. Count vector operands in the compiler's dominant encoding."""
import json, os, pathlib, re, subprocess, sys, tempfile, zipfile

hits, count = [], 0
awk = r'''/%[xyz]mm[0-9]/ {n++; if ($2 ~ /^v/) v++} END {print v+0, n+0}'''
with zipfile.ZipFile(sys.argv[1]) as z, tempfile.TemporaryDirectory() as d:
    tmp = pathlib.Path(d) / "object"
    for f in z.infolist():
        with z.open(f) as fp:
            header = fp.read(20)
            if not header.startswith(b"\x7fELF\x02\x01") or header[18:20] != b">\0":
                continue
            tmp.write_bytes(header + fp.read())
        count += 1
        base = re.sub(r"[_-]avx(?:2|512)?(?=\.)", "", f.filename, flags=re.I)
        if base != f.filename and base in z.namelist():
            continue
        cmd = [os.getenv("OBJDUMP", "objdump"), "-d", "--no-show-raw-insn", tmp]
        with subprocess.Popen(cmd, stdout=subprocess.PIPE) as p:
            v, n = map(int, subprocess.check_output(["awk", awk], stdin=p.stdout).split())
            if p.wait():
                raise RuntimeError(f.filename)
        if v >= 32 and 4 * v >= 3 * n:
            hits.append([f.filename, v, n])
assert count
print(json.dumps({"flag": bool(hits), "objects": count, "evidence": hits}))
