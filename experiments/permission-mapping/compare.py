"""Offline numbering experiment. Never infer live compatibility from this report."""
import argparse
import json
from pathlib import Path


def parse(lines):
    classes, permissions = {}, {}
    class_ids = set()
    for line in lines:
        fields = line.rstrip("\n").split("\t")
        if len(fields) == 3 and fields[0] == "class":
            number, name = int(fields[1]), fields[2]
            if not name or name in classes or number in class_ids or number < 1:
                raise ValueError("invalid or duplicate class")
            classes[name] = number
            class_ids.add(number)
            permissions[name] = {}
        elif len(fields) == 4 and fields[0] == "perm":
            name, number, permission = fields[1], int(fields[2]), fields[3]
            if name not in classes or not permission or not 1 <= number <= 32:
                raise ValueError("invalid permission")
            table = permissions[name]
            if permission in table or number in table.values():
                raise ValueError("duplicate permission")
            table[permission] = number
        else:
            raise ValueError("invalid mapping record")
    if not classes or not any(permissions.values()):
        raise ValueError("empty mapping")
    return classes, permissions


def compare(kernel, policy):
    kc, kp = kernel
    pc, pp = policy
    common = sorted(kc.keys() & pc.keys())
    class_diff = [{"class": c, "kernel_id": kc[c], "policy_id": pc[c]}
                  for c in common if kc[c] != pc[c]]
    perm_diff, unmatched = [], []
    compared = 0
    for c in common:
        for p in sorted(kp[c].keys() & pp[c].keys()):
            compared += 1
            if kp[c][p] != pp[c][p]:
                perm_diff.append({"class": c, "permission": p,
                                  "kernel_bit": kp[c][p] - 1,
                                  "policy_bit": pp[c][p] - 1})
        unmatched.extend((c, p) for p in sorted(kp[c].keys() - pp[c].keys()))
    if not compared:
        raise ValueError("no overlapping permissions; experiment not meaningful")
    return {"shared_classes": len(common), "shared_permissions": compared,
            "class_id_mismatches": len(class_diff),
            "permission_bit_mismatches": len(perm_diff),
            "kernel_classes_absent_from_policy": len(kc.keys() - pc.keys()),
            "kernel_permissions_absent_in_shared_classes": len(unmatched),
            "class_examples": class_diff[:12], "permission_examples": perm_diff[:12],
            "live_mapping_qualified": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kernel", type=Path)
    parser.add_argument("policy", type=Path)
    parser.add_argument("--require-mismatch", action="store_true")
    args = parser.parse_args()
    with args.kernel.open() as k, args.policy.open() as p:
        report = compare(parse(k), parse(p))
    print(json.dumps(report, indent=2, sort_keys=True))
    if args.require_mismatch and not report["permission_bit_mismatches"]:
        raise SystemExit("fixture did not demonstrate differing permission bits")


if __name__ == "__main__":
    main()
