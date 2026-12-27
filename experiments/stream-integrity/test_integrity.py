import json
import unittest

from escheator import Framer, MAX_LINE, positive_grants
from integrity import Integrity

EVENT = dict(result=0, denied=0, requested=1, audited=1,
             requested_unknown=0, denied_unknown=0, audited_unknown=0,
             requested_perms="read", audited_perms="read",
             scontext="u:r:source_t:s0", tcontext="u:object_r:target_t:s0",
             tclass="file")


def payload(seq, event=EVENT):
    return {"kind": "event", "seq": seq, "event": event}


def end(emitted, lost=0):
    return {"kind": "end", "emitted": emitted, "producer_lost": lost}


def encode(*records):
    return b"".join(json.dumps(r).encode() + b"\n" for r in records)


def inspect(*records, raw_suffix=b"", chunk_size=19):
    data = encode(*records) + raw_suffix
    stream = Integrity()
    for pos in range(0, len(data), chunk_size):
        stream.feed(data[pos:pos + chunk_size])
    return stream.finish()


class IntegrityContracts(unittest.TestCase):
    def test_clean_transport_is_not_kernel_coverage(self):
        for size in (1, 19, 65536):
            with self.subTest(size=size):
                r = inspect(payload(1), payload(2), end(2), chunk_size=size)
                self.assertEqual(r["received"], 2)
                self.assertTrue(r["transport_complete"])
                self.assertFalse(r["coverage_qualified"])
                self.assertFalse(r["dormancy_proven"])

    def test_gap_duplicate_reordering_and_missing_tail(self):
        samples = ((payload(1), payload(3), end(3)),
                   (payload(1), payload(1), end(2)),
                   (payload(2), payload(1), end(2)),
                   (payload(1), end(2)),
                   (payload(1),))
        for records in samples:
            with self.subTest(records=records):
                self.assertFalse(inspect(*records)["transport_complete"])

    def test_producer_reported_loss_is_not_clean(self):
        r = inspect(payload(1), end(1, lost=2))
        self.assertEqual(r["producer_lost"], 2)
        self.assertFalse(r["transport_complete"])

    def test_truncated_malformed_or_post_terminal_data(self):
        for raw in (b'{broken}\n', b'{"partial":', b'not-json\n', b' '):
            with self.subTest(raw=raw):
                self.assertFalse(inspect(payload(1), end(1), raw_suffix=raw)["transport_complete"])
        self.assertFalse(inspect(payload(1), end(1), payload(2))["transport_complete"])
        self.assertFalse(inspect(payload(1), end(1), end(1))["transport_complete"])

    def test_oversized_frame_is_reported_and_buffer_bounded(self):
        stream = Integrity()
        stream.feed(b"x" * (MAX_LINE + 1))
        self.assertLessEqual(len(stream.framer.buffer), MAX_LINE)
        stream.feed(b"\n" + encode(payload(1), end(1)))
        r = stream.finish()
        self.assertEqual(r["received"], 1)
        self.assertIn("invalid_framing", r["issues"])
        self.assertFalse(r["transport_complete"])

    def test_strict_schema_and_invalid_event(self):
        for seq in (True, 1.0, "1", 0, -1):
            with self.subTest(seq=seq):
                self.assertFalse(inspect(payload(seq), end(1))["transport_complete"])
        for bad in (end(True), end(1, -1), end(1, "0"), {"kind": "unknown"},
                    payload(1, {"result": True}), dict(payload(1), extra=True)):
            with self.subTest(bad=bad):
                self.assertFalse(inspect(bad)["transport_complete"])

    def test_empty_clean_stream_is_not_evidence_of_dormancy(self):
        r = inspect(end(0))
        self.assertTrue(r["transport_complete"])
        self.assertEqual(r["received"], 0)
        self.assertFalse(r["dormancy_proven"])

    def test_unsequenced_observer_cannot_detect_valid_record_omission(self):
        # The same syntactically valid bytes could represent one emitted event
        # or two events with one absent upstream. The current framing has no
        # sequence or independent count, so both produce the same observations.
        intended = [EVENT, dict(EVENT, tcontext="u:object_r:other_t:s0")]
        full = {g for item in intended for g in positive_grants(item)}
        framer = Framer()
        records = list(framer.feed(encode(*intended[:1])))
        observed = {g for item in records for g in positive_grants(item)}
        self.assertEqual(len(full - observed), 1)
        self.assertEqual(framer.invalid, 0)
        self.assertEqual(len(observed), 1)
        self.assertFalse(inspect(payload(1), end(2))["transport_complete"])
        # If loss occurs before the producer can count it, even a valid
        # terminal count is not evidence that the kernel was fully observed.
        r = inspect(payload(1), end(1))
        self.assertTrue(r["transport_complete"])
        self.assertFalse(r["coverage_qualified"])


if __name__ == "__main__":
    unittest.main()
