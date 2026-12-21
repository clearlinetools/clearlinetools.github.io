"""Fetch the published YAML, or check a local copy without a network connection."""
import argparse
import csv
import hashlib
import re
import sys
from pathlib import Path
from urllib.request import urlopen

HERE = Path(__file__).resolve().parent

def rows(table):
    with (HERE / f"{table}.tsv").open(encoding="utf-8", newline="") as src:
        yield from csv.DictReader(src, delimiter="\t")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--fetch", action="store_true", help="fetch missing files from GitHub")
    parser.add_argument("--ancestors", action="store_true", help="use the dated alternatives in history.tsv")
    args = parser.parse_args()
    dated = {(r["case"], r["side"]): r for r in rows("history")} if args.ancestors else {}
    if args.ancestors and len(dated) != 10:
        raise ValueError("expected ten dated alternatives")
    root = args.folder.resolve()
    cache, seen, missing = {}, set(), []
    for row in rows("sources"):
        name, path, url = row["case"], row["path"], row["url"]
        side, component, _ = path.split("/", 2)
        alt = dated.pop((name, side), None) if component == "remote" else None
        if alt:
            url = url.replace(url.split("/")[5], alt["commit"], 1)
            row["sha256"] = alt["sha256"]
        if not re.fullmatch(r"[TH][0-9]{2}", name) or not re.fullmatch(
            r"https://raw\.githubusercontent\.com/[\w.-]+/[\w.-]+/[0-9a-f]{40}/[\w./-]+\.ya?ml", url
        ):
            raise ValueError("unexpected case or URL")
        dest = (root / name / path).resolve()
        if not dest.is_relative_to(root / name) or dest in seen or ".." in path.split("/"):
            raise ValueError("unexpected destination")
        seen.add(dest)
        try:
            if dest.exists():
                data = dest.read_bytes()
            elif args.fetch:
                if url not in cache:
                    with urlopen(url, timeout=20) as response:
                        cache[url] = response.read(1_000_001)
                data = cache[url]
            else:
                raise FileNotFoundError(path)
            if len(data) > 1_000_000 or hashlib.sha256(data).hexdigest() != row["sha256"]:
                raise ValueError(f"digest mismatch for {name} {path}")
            if not dest.exists():
                dest.parent.mkdir(parents=True, exist_ok=True)
                with dest.open("xb") as out:
                    out.write(data)
        except OSError as err:
            missing.append((name, path, str(err)))
    for line in missing:
        print(*line, file=sys.stderr)
    print(f"{len(seen) - len(missing)} of {len(seen)} files verified")
    return int(bool(missing or dated) or len(seen) != 152)

if __name__ == "__main__":
    sys.exit(main())
