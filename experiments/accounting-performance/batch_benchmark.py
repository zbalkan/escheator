"""E10: checkpoint byte thresholds are synthetic, not daemon settings."""
import argparse
import json

from benchmark import run
from functools import partial
from write_variants import VariantStore

BATCHES = (1024, 4096, 16384)
CHECKPOINTS = (1 << 18, 1 << 20, 1 << 22)


def staged(batch):
    return partial(VariantStore, separate=False, staged=True, batch_rows=batch)

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--batch-rows", choices=BATCHES, type=int, required=True)
    p.add_argument("--checkpoint-bytes", choices=CHECKPOINTS, type=int, required=True)
    p.add_argument("--pattern", choices=("hot", "distinct"), required=True)
    p.add_argument("--repeat", type=int, required=True)
    a = p.parse_args()
    result = run(250000, 100000, a.pattern, checkpoint_bytes=a.checkpoint_bytes,
                 store_factory=staged(a.batch_rows))
    result.update(strategy="staged-update", batch_rows=a.batch_rows, repeat=a.repeat)
    print(json.dumps(result, sort_keys=True))
