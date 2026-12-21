"""Replay the short comparison from verified files and recount the recorded observations."""
import json
import subprocess
import sys
from pathlib import Path

from replay import HERE, rows


def keys(value):
    return set() if value == "-" else set(value.split(","))


def check(folder, cases, historical=False):
    subprocess.run([sys.executable, "-B", HERE / "replay.py", folder] +
                   (["--ancestors"] if historical else []), check=True)
    cmd = [sys.executable, "-B", HERE / "baseline.py", *(folder / r["case"] for r in cases)]
    lines = subprocess.check_output(cmd, text=True).splitlines()
    observations = dict(map(json.loads, lines))
    if len(observations) != 38 or len(lines) != 38:
        raise ValueError("unexpected case count")
    for r in cases:
        case = r["case"]
        expected = {kind + ":" + k for kind in ("unknown", "missing") for k in keys(r[kind])}
        if int(r["affected"]) != int(bool(expected)) or r["short"] != r["affected"]:
            raise ValueError(f"incorrect label or baseline flag in {case}")
        if case.startswith("T"):
            names = keys(r["unknown"]) | keys(r["missing"])
            if r["gemini"] != r["affected"] or names != keys(r["gemini_keys"]) or names != keys(r["short_keys"]):
                raise ValueError(f"recorded key mismatch in {case}")
        elif historical:
            if case == "H02":
                expected = set()
            if int(r["ancestor_check"]) != int(bool(expected)):
                raise ValueError(f"incorrect historical label for {case}")
        if observations[case] != sorted(expected):
            raise ValueError(f"baseline differs for {case}")
    print(f"{folder.name}: all {len(cases)} cases reproduced")


if __name__ == "__main__":
    main, extra = list(rows("results")), list(rows("additional"))
    cases = main + extra
    if len(main) != 30 or len(extra) != 8 or len({r["caller"] for r in cases}) != 38:
        raise ValueError("unexpected sample")
    if sum(int(r["affected"]) for r in main) != 20:
        raise ValueError("expected 20 positive cases")
    if len(sys.argv) not in (2, 3):
        sys.exit("usage: verify.py DIRECTORY [ANCESTOR_DIRECTORY]")
    check(Path(sys.argv[1]), cases)
    if len(sys.argv) == 3:
        check(Path(sys.argv[2]), cases, historical=True)
    for col in ("affected", "short", "gemini", "actionlint", "arbitre", "zizmor", "poutine",
                "cached_ghalint_new", "cached_ghalint_delta"):
        counts = [sum(int(r[col]) for r in main if r["affected"] == flag) for flag in ("1", "0")]
        print(f"{col}: {counts[0]} detected, {counts[1]} false alarms")
