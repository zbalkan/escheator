"""Review evidence from the controlled pre-existing descriptor comparison."""
import json
import re
import sys
from pathlib import Path

PHASES = ("old", "fresh")
HOOKS = ("inode", "avc", "file")
MARKERS = ("E04_PREOPENED", "E04_ALL_WITNESSED", "E04_RELEASED",
           "E04_WORKLOAD old_read=64 fresh_read=64", "E04_END", "E04_ENFORCING")


def review(log):
    lines = log.splitlines()
    if any(lines.count(m) != 1 for m in MARKERS):
        raise ValueError("missing or duplicate marker")
    positions = [lines.index(m) for m in MARKERS]
    if positions != sorted(positions):
        raise ValueError("out of order protocol")
    if any(lines.count("E04_WITNESS " + h) != 1 for h in HOOKS):
        raise ValueError("missing or duplicate attachment witness")
    if re.search(r"(?im)\b(?:lost|dropped)\s+\d+\s+events|\berror:", log):
        raise ValueError("collector error or loss reported")
    counts = {}
    for line in lines:
        if line.startswith("@"):
            match = re.fullmatch(r"@(old|fresh)_(inode|avc|file): (\d+)", line)
            if not match or (match[1], match[2]) in counts:
                raise ValueError("unexpected or duplicate counter")
            counts[match[1], match[2]] = int(match[3])
    if any(counts.get((p, "file"), 0) < 64 for p in PHASES):
        raise ValueError("insufficient read-path witnesses")
    if any(counts.get(("fresh", h), 0) < 1 for h in ("inode", "avc")):
        raise ValueError("fresh-open positive control absent")
    return {"successful_reads": dict.fromkeys(PHASES, 64),
            "calls": {p: {h: counts.get((p, h), 0) for h in HOOKS} for p in PHASES},
            "coverage_qualified": False, "dormancy_proven": False,
            "scope": "aggregate selected-path witnesses for a local fixture; no grant identities"}


if __name__ == "__main__":
    print(json.dumps(review(Path(sys.argv[1]).read_text()), sort_keys=True, indent=2))
