"""Compare exact pinned main and actual candidate in separate Python processes."""
import argparse
import json
from benchmark import run

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--implementation", choices=("baseline","candidate"), required=True)
    p.add_argument("--pattern", choices=("hot","distinct"), required=True)
    p.add_argument("--repeat", type=int, required=True)
    a = p.parse_args()
    result = run(250000, 100000, a.pattern)
    result.update(implementation=a.implementation, repeat=a.repeat)
    print(json.dumps(result, sort_keys=True))
