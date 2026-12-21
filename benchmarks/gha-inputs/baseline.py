"""Check raw caller and target YAML, without a registry or a network."""
import json
import sys
from pathlib import Path

import yaml

def mismatches(root):
    caller, = (root / "caller/.github/workflows").glob("*.y*ml")
    target, = (root / "remote").rglob("*.y*ml")
    definition = yaml.load(target.read_bytes(), Loader=yaml.BaseLoader)
    action = target.name in {"action.yml", "action.yaml"}
    name = (target.parent if action else target).relative_to(root / "remote").as_posix()
    spec = definition if action else definition["on"]["workflow_call"]
    inputs = (spec or {}).get("inputs") or {}
    required = {k for k, v in inputs.items() if v and v.get("required") == "true" and "default" not in v}
    jobs = yaml.load(caller.read_bytes(), Loader=yaml.BaseLoader)["jobs"]
    for job in jobs.values():
        for call in [job] if "uses" in job else job.get("steps", []):
            if call.get("uses", "").split("@")[0].lower() == name.lower():
                keys = set(call.get("with") or {})
                yield from ("unknown:" + k for k in keys - inputs.keys())
                yield from ("missing:" + k for k in required - keys)

for path in map(Path, sys.argv[1:]):
    previous = set(mismatches(path / "old"))
    print(json.dumps([path.name, sorted(set(mismatches(path / "new")) - previous)]))
