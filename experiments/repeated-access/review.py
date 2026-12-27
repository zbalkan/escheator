"""Review controlled operation witnesses, not inferred permission or cache identities."""
import json
import re
import sys
from pathlib import Path

PHASES = ("open", "reuse")
HOOKS = ("inode", "avc", "file")
MARKERS = ("E03_READY", "E03_END", "E03_ENFORCING",
           "E03_WORKLOAD open_read=64 reuse_read=64")


def review(log):
    lines = log.splitlines()
    if any(lines.count(marker) != 1 for marker in MARKERS):
        raise ValueError("incomplete or duplicated evidence markers")
    if not (lines.index(MARKERS[0]) < lines.index(MARKERS[3]) <
            lines.index(MARKERS[1]) < lines.index(MARKERS[2])):
        raise ValueError("out of order evidence markers")
    if re.search(r"(?im)\b(?:lost|dropped)\s+\d+\s+events|\berror:", log):
        raise ValueError("collector error or loss reported")
    probes, counts = {}, {}
    for line in lines:
        if line.startswith("E03_PROBE"):
            match = re.fullmatch(r"E03_PROBE (inode|avc|file) (selected|unavailable)", line)
            if not match or match[1] in probes:
                raise ValueError("invalid or duplicate probe")
            probes[match[1]] = match[2]
        if line.startswith("@"):
            match = re.fullmatch(r"@(open|reuse)_(inode|avc|file): (\d+)", line)
            if not match or (match[1], match[2]) in counts:
                raise ValueError("invalid or duplicate counter")
            counts[match[1], match[2]] = int(match[3])
    if probes != dict.fromkeys(HOOKS, "selected"):
        raise ValueError("required probes not selected")
    if counts.get(("open", "inode"), 0) < 1:
        raise ValueError("no open-phase inode witness")
    if any(counts.get((phase, "file"), 0) < 64 for phase in PHASES):
        raise ValueError("insufficient file-permission witnesses")
    return {"successful_operations": dict.fromkeys(PHASES, 64),
            "calls": {phase: {hook: counts.get((phase, hook), 0) for hook in HOOKS}
                      for phase in PHASES},
            "probe_availability": probes,
            "coverage_qualified": False,
            "cache_hit_proven": False,
            "scope": "aggregate selected-path witnesses; no permission identities or per-operation correlation"}


if __name__ == "__main__":
    print(json.dumps(review(Path(sys.argv[1]).read_text()), sort_keys=True, indent=2))
