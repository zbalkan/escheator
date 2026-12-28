"""E09 experimental stores. Fresh per-strategy databases, not a migration."""
import csv
import os
from functools import partial

from escheator import Grant, Store, MAX_RETENTION_MINUTES, STATE_VERSION, VERSION

STRATEGIES = ("baseline", "staged-update", "observed-table", "staged-observed")


class VariantStore(Store):
    def __init__(self, path, *, separate, staged, batch_rows=4096):
        if type(batch_rows) is not int or not 1 <= batch_rows <= 16384:
            raise ValueError("invalid experimental batch size")
        super().__init__(path)
        self.batch_rows = batch_rows
        self.separate = separate
        self.staged = staged
        if separate:
            self.db.execute("CREATE TABLE IF NOT EXISTS observed_ids(id INTEGER PRIMARY KEY)")
        if staged:
            self.db.execute("CREATE TEMP TABLE staged_ids(id INTEGER)")
        self._pending_predicate = (
            "NOT EXISTS (SELECT 1 FROM observed_ids o WHERE o.id=inventory.id)"
            if separate else "NOT observed")

    def initialise(self, generation, grants, retention, session=(None, None)):
        if type(retention) is not int or not 1 <= retention <= MAX_RETENTION_MINUTES:
            raise ValueError("retention must be whole minutes within the supported range")
        boot, policyload_counter = session
        old = self.state()
        # Same-boot policy reloads invalidate the cycle even if content returned to its prior state.
        # Across boots, content identity and exact inventory equality are required; downtime is a gap.
        same_boot_reload = old and old["boot_digest"] == boot and old["policyload"] != policyload_counter
        if (old and old["version"] == STATE_VERSION and old["generation"] == generation
                and old["retention"] == retention and not same_boot_reload):
            # Do not silently resume an inconsistent inventory.
            rows = self.db.execute("SELECT source_type,target_type,object_class,permission FROM inventory").fetchall()
            if {Grant(*r) for r in rows} != grants or len(rows) != len(grants):
                raise ValueError("persisted inventory does not match generation")
            self.db.execute("UPDATE cycle_state SET gaps=gaps+1, boot_digest=?, policyload=?", [boot, policyload_counter])
            return False
        self.db.execute("BEGIN")
        try:
            self.db.execute("DELETE FROM last_review")
            if self.separate:
                self.db.execute("DELETE FROM observed_ids")
            self.db.execute("DELETE FROM inventory")
            self.db.execute("DELETE FROM cycle_state")
            self.db.execute("INSERT INTO cycle_state VALUES (?,?,?,?,1,0,NULL,NULL,?,?)", [STATE_VERSION, generation, retention, retention, boot, policyload_counter])
            ordered = sorted(grants)
            for i in range(0, len(ordered), 4096):
                # Use a bounded anonymous Linux memory file, not the Python file-like
                # adapter (which requires fsspec). The file is never named on disk.
                # The native reader receives a path and fixed types, not SQL fragments.
                with os.fdopen(os.memfd_create("escheator-inventory", os.MFD_CLOEXEC),
                               "w+", encoding="utf-8", newline="") as batch:
                    csv.writer(batch, lineterminator="\n").writerows(
                        (row_id, *grant, False) for row_id, grant in enumerate(ordered[i:i+4096], i))
                    batch.flush()
                    batch.seek(0)
                    self.db.read_csv(f"/proc/self/fd/{batch.fileno()}", header=False, sep=",",
                                     quotechar='"', escapechar='"',
                                     dtype=["INTEGER", "VARCHAR", "VARCHAR", "VARCHAR", "VARCHAR", "BOOLEAN"],
                                     parallel=False).insert_into("inventory")
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        return True


    def pending(self):
        return {Grant(*r[1:]): r[0] for r in self.db.execute(
            "SELECT id,source_type,target_type,object_class,permission FROM inventory WHERE "
            + self._pending_predicate).fetchall()}

    def _write_ids(self, ids):
        if self.staged:
            self.db.execute("DELETE FROM staged_ids")
            with os.fdopen(os.memfd_create("escheator-stage", os.MFD_CLOEXEC),
                           "w+", encoding="utf-8", newline="") as batch:
                csv.writer(batch, lineterminator="\n").writerows((i,) for i in ids)
                batch.flush()
                batch.seek(0)
                self.db.read_csv(f"/proc/self/fd/{batch.fileno()}", header=False, sep=",",
                                 dtype=["INTEGER"], parallel=False).insert_into("staged_ids")
            source, parameters = "SELECT id FROM staged_ids", []
        else:
            source, parameters = "SELECT unnest(?::INTEGER[]) AS id", [ids]
        if self.separate:
            self.db.execute("INSERT INTO observed_ids SELECT DISTINCT i.id FROM inventory i "
                            "JOIN (" + source + ") s ON s.id=i.id "
                            "WHERE NOT EXISTS (SELECT 1 FROM observed_ids o WHERE o.id=i.id)", parameters)
        else:
            self.db.execute("UPDATE inventory SET observed=true WHERE id IN (" + source + ")", parameters)

    def commit(self, ids, *, minutes=0, gap=False):
        if type(minutes) is not int or minutes < 0:
            raise ValueError("elapsed minutes must be a non-negative integer")
        self.db.execute("BEGIN")
        try:
            for i in range(0, len(ids), self.batch_rows):
                self._write_ids(ids[i:i+self.batch_rows])
            if gap:
                self.db.execute("UPDATE cycle_state SET gaps=gaps+1")
            completed = False
            if minutes and not gap:
                s = self.state()
                if minutes >= s["remaining"]:
                    self.db.execute("DELETE FROM last_review")
                    self.db.execute("INSERT INTO last_review SELECT id FROM inventory WHERE " + self._pending_predicate)
                    self.db.execute("UPDATE cycle_state SET review_cycle=cycle, review_gaps=gaps, cycle=cycle+1, remaining=retention, gaps=0")
                    self.db.execute("DELETE FROM observed_ids" if self.separate else "UPDATE inventory SET observed=false")
                    completed = True
                else:
                    self.db.execute("UPDATE cycle_state SET remaining=remaining-?", [minutes])
            self.db.execute("COMMIT")
            return completed
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def summary(self):
        state = self.state()
        total, used = self.db.execute("SELECT (SELECT count(*) FROM inventory), (SELECT count(*) FROM observed_ids)" if self.separate else "SELECT count(*), count(*) FILTER (WHERE observed) FROM inventory").fetchone()
        reviewed = self.db.execute("SELECT count(*) FROM last_review").fetchone()[0]
        sample = self.db.execute("SELECT source_type,target_type,object_class,permission FROM inventory JOIN last_review USING (id) ORDER BY id LIMIT 100").fetchall()
        return {"version":VERSION, "cycle":state, "inventory_count":total, "observed_count":used,
                "pending_count":total-used, "last_review_count":reviewed,
                "last_review_sample":[Grant(*g)._asdict() for g in sample],
                "last_review_sample_limit":100, "last_review_status":"not_observed" if state["review_cycle"] is not None else "not_run",
                "coverage_qualified":False, "dormant_confirmed":0, "automatic_remediation":False}



def factory(strategy):
    if strategy == "baseline":
        return Store
    if strategy not in STRATEGIES:
        raise ValueError("unknown strategy")
    return partial(VariantStore, separate=strategy != "staged-update",
                   staged=strategy != "observed-table")
