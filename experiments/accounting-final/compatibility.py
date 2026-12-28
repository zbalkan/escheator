"""File-backed compatibility across baseline and candidate processes."""
import argparse
from pathlib import Path
from escheator import Grant, Store

GRANTS = {Grant("bench_t", f"target_{i}_t", "file", "read") for i in range(3)}

def run(path, phase):
    store = Store(path)
    try:
        if phase == "create":
            assert store.initialise("compat", GRANTS, 2, ("boot", 1))
            assert store.commit([0], minutes=2)
            assert not store.commit([1], minutes=1)
            assert store.state()["remaining"] == 1
            assert store.summary()["last_review_count"] == 2
        elif phase == "upgrade":
            assert not store.initialise("compat", GRANTS, 2, ("boot", 1))
            assert store.state()["remaining"] == 1
            assert store.state()["gaps"] == 1
            assert store.summary()["last_review_count"] == 2
            assert set(store.pending().values()) == {0, 2}
            assert store.commit([2], minutes=1)
            assert store.db.execute("SELECT id FROM last_review ORDER BY id").fetchall() == [(0,)]
        elif phase == "reopen":
            assert not store.initialise("compat", GRANTS, 2, ("boot", 1))
            assert store.state()["remaining"] == 2
            assert store.state()["review_cycle"] == 2
            assert store.db.execute("SELECT id FROM last_review ORDER BY id").fetchall() == [(0,)]
            assert set(store.pending().values()) == {0, 1, 2}
        else:
            raise ValueError("invalid phase")
        assert not store.summary()["coverage_qualified"]
        print("Compatibility phase passed:", phase, flush=True)
    finally:
        store.close()

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("path", type=Path)
    p.add_argument("phase", choices=("create", "upgrade", "reopen"))
    a = p.parse_args()
    run(a.path, a.phase)
