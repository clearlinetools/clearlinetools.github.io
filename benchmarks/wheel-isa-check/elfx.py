"""Pass one raw x86-64 wheel to an unmodified elfx86exts CLI."""
import json, pathlib, re, subprocess, sys, tempfile, zipfile

hits = []
count = 0
with zipfile.ZipFile(sys.argv[1]) as z, tempfile.TemporaryDirectory() as d:
    tmp = pathlib.Path(d) / "object"
    for f in z.infolist():
        with z.open(f) as fp:
            header = fp.read(20)
            if not header.startswith(b"\x7fELF\x02\x01") or header[18:20] != b">\0":
                continue
            tmp.write_bytes(header + fp.read())
        count += 1
        out = subprocess.check_output(["elfx86exts", tmp], text=True)
        features = re.search(r"Instruction set extensions used: (.*)", out)
        if not features:
            raise ValueError(f.filename)
        found = sorted(set(features[1].split(", ")) &
                       {"AVX", "AVX2", "AVX512", "FMA", "F16C", "BMI", "BMI2", "ADX"})
        if found:
            hits.append([f.filename, found])
assert count
print(json.dumps({"flag": bool(hits), "objects": count, "evidence": hits}))
