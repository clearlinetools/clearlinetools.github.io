"""Recount frozen results. Optionally verify a directory containing the 30 raw wheels."""
import csv
import hashlib
import sys
from pathlib import Path

base = Path(__file__).resolve().parent


def read(name):
    with (base / (name + ".tsv")).open(encoding="utf-8") as f:
        return list(csv.DictReader(f, delimiter="\t"))


def table(name):
    items = read(name)
    rows = {s["file"]: s for s in items}
    assert len(rows) == len(items)
    return rows


def score(predictions):
    return tuple(sum(predictions[f] for f in inputs if inputs[f]["nehalem_A"] == tag)
                 for tag in ("SIGILL", "OK"))


inputs, results, sensitivity = map(table, ["inputs", "results", "sensitivity"])
assert inputs.keys() == results.keys() == sensitivity.keys()
assert len(inputs) == len({s["sha256"] for s in inputs.values()}) == 30
assert score(dict.fromkeys(inputs, 1)) == (20, 10)
assert all(s["nehalem_A"] == s["nehalem_B"] for s in inputs.values())
assert len({s["project"] for s in inputs.values() if s["nehalem_A"] == "SIGILL"}) == 8
assert len({s["project"] for s in inputs.values() if s["nehalem_A"] == "OK"}) == 10
assert len({x["url"].split("/issues/")[0] for x in read("issues") if x["step0"] == "current"}) == 6
for script, limit in [("prototype", 150), ("elfx", 30), ("objdump", 30)]:
    assert len((base / (script + ".py")).read_text().splitlines()) <= limit
for name, column, isa in [("cpu-old", "nehalem_A", "AVX"), ("cpu-check", "max", "AVX512")]:
    checked = table(name)
    assert set(checked) == {f for f in inputs if inputs[f][column] == "SIGILL"}
    assert all(s["cpuid"].startswith(isa) and int(s["match_count"]) > 0 for s in checked.values())
flags = {(s["file"], s["method"]) for s in read("evidence")}
for tool in ("prototype", "elfx", "objdump", "auditwheel_isa"):
    print(tool, score({f: int(s[tool]) for f, s in results.items()}))
    if tool != "auditwheel_isa":
        assert {f for f, t in flags if t == tool} == {f for f in inputs if results[f][tool] == "1"}
assert sum(int(s["abi3_members"]) > 0 for s in results.values()) == 7
assert sum(int(s["abi3_members"]) for s in results.values()) == 11
assert all(s["abi3_issues"] == ("0" if int(s["abi3_members"]) else "-") for s in results.values())

levels = (75, 80, 85, 90, 95)
pred = {}
for pct in levels:
    pred[pct] = {}
    for f, s in sensitivity.items():
        v, n = int(s["v"]), int(s["n"])
        pred[pct][f] = int(v >= 32 and 100 * v >= pct * n)
        assert pred[pct][f] == int(s["pct" + str(pct)])
        assert s["pct75"] == results[f]["objdump"] and s["pct90"] == s["rerun90"]
    print(pct, score(pred[pct]))


def excluded(project):
    def rank(pct):
        tp, fp = score({f: flag if inputs[f]["project"] != project else 0
                        for f, flag in pred[pct].items()})
        return fp, -tp, pct
    return min(levels, key=rank)


held = {f: pred[excluded(x["project"])][f] for f, x in inputs.items()}
assert score(pred[75]) == (20, 2) and score(pred[90]) == (17, 0)
assert score({f: int(s["prototype"]) for f, s in results.items()}) == (17, 1)
assert score({f: int(s["elfx"]) for f, s in results.items()}) == (20, 10)
assert score({f: int(s["auditwheel_isa"]) for f, s in results.items()}) == (0, 0)
print("exclude each project", score(held))
assert score(held) == (17, 1)
extra, compare = table("additional"), table("additional-results")
assert extra.keys() == compare.keys() and not (inputs.keys() & extra.keys())
assert len(extra) == 13 and len({s["sha256"] for s in (*inputs.values(), *extra.values())}) == 43
assert all(s["prototype"] == s["rerun90"] for s in compare.values())
for label in ("SIGILL", "OK", "guard"):
    group = [compare[f] for f, s in extra.items() if s["nehalem_A"] == label]
    print(label, len(group), {k: sum(int(r[k]) for r in group) for k in ("objdump", "prototype", "rerun90")})
if len(sys.argv) > 1:
    for f, row in inputs.items():
        assert Path(f).name == f
        assert hashlib.sha256((Path(sys.argv[1]) / f).read_bytes()).hexdigest() == row["sha256"]
    print("30 hashes match")
