"""E09 driver: preserve the baseline workload and machine-readable measurements."""
import argparse
import json

from benchmark import run
from write_variants import STRATEGIES, factory

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--strategy", choices=STRATEGIES, required=True)
    p.add_argument("--inventory", type=int, required=True)
    p.add_argument("--records", type=int, required=True)
    p.add_argument("--pattern", choices=("hot", "distinct"), required=True)
    p.add_argument("--repeat", type=int, required=True)
    args = p.parse_args()
    result = run(args.inventory, args.records, args.pattern,
                 store_factory=factory(args.strategy))
    result.update(strategy=args.strategy, repeat=args.repeat)
    print(json.dumps(result, sort_keys=True))
