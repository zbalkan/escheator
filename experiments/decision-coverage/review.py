"""Review aggregate hook observations; no inference of complete coverage."""
import json
import re
import sys
from pathlib import Path


def review(log):
    lines = log.splitlines()
    required = ("E02_READY", "E02_END", "E02_WORKLOAD cold=1 warm=64", "E02_ENFORCING")
    if any(lines.count(marker) != 1 for marker in required):
        raise ValueError("incomplete or duplicated witness markers")
    if re.search(r"(?im)\b(?:lost|dropped)\s+\d+\s+events|\berror:", log):
        raise ValueError("collector error or loss reported")
    availability, counts = {}, {}
    for line in lines:
        match = re.fullmatch(r"E02_PROBE (inode|avc|noaudit) (selected|unavailable)", line)
        if match:
            hook, state = match.groups()
            if hook in availability:
                raise ValueError("duplicate probe status")
            availability[hook] = state
        match = re.fullmatch(r"@(cold|warm)_(inode|avc|noaudit): (\d+)", line)
        if match:
            phase, hook, count = match.groups()
            if (phase, hook) in counts:
                raise ValueError("duplicate counter")
            counts[phase, hook] = int(count)
    if availability.get("inode") != "selected" or availability.get("avc") != "selected":
        raise ValueError("required probes unavailable")
    if "noaudit" not in availability:
        raise ValueError("optional probe availability not reported")
    if any(availability.get(hook) != "selected" for phase, hook in counts):
        raise ValueError("counter for unselected probe")
    if counts.get(("cold", "inode"), 0) < 1 or counts.get(("warm", "inode"), 0) < 1:
        raise ValueError("no independent inode-hook witness in both phases")
    return {"successful_operations": {"cold": 1, "warm": 64},
            "probe_availability": availability,
            "calls": {phase: {hook: counts.get((phase, hook), 0)
                              if availability[hook] == "selected" else None
                              for hook in availability}
                      for phase in ("cold", "warm")},
            "coverage_qualified": False,
            "scope": "aggregate selected-path witnesses; no grant identities or per-operation correlation"}


if __name__ == "__main__":
    print(json.dumps(review(Path(sys.argv[1]).read_text()), sort_keys=True, indent=2))
