"""Experimental, bounded evidence transport contract; not a kernel loss detector."""
from escheator import Framer, positive_grants


def nonnegative(value):
    return type(value) is int and 0 <= value <= (1 << 64) - 1


class Integrity:
    """One finite stream, numbered at the producer, with a terminal count."""
    def __init__(self):
        self.framer = Framer()
        self.received = 0
        self.emitted = None
        self.producer_lost = None
        self.terminal = False
        self.issues = set()
        self.closed = False

    def feed(self, chunk):
        if self.closed:
            raise RuntimeError("stream already closed")
        for record in self.framer.feed(chunk):
            if self.terminal:
                self.issues.add("record_after_terminal")
                continue
            if type(record) is not dict:
                self.issues.add("invalid_record")
                continue
            if record.get("kind") == "event":
                if record.keys() != {"kind", "seq", "event"}:
                    self.issues.add("invalid_record")
                    continue
                self.received += 1
                seq = record["seq"]
                if not nonnegative(seq) or seq != self.received:
                    self.issues.add("sequence_mismatch")
                try:
                    positive_grants(record["event"])
                except (ValueError, UnicodeError, RecursionError):
                    self.issues.add("invalid_event")
            elif record.get("kind") == "end":
                self.terminal = True
                if (record.keys() != {"kind", "emitted", "producer_lost"}
                        or not nonnegative(record["emitted"])
                        or not nonnegative(record["producer_lost"])):
                    self.issues.add("invalid_terminal")
                    continue
                self.emitted = record["emitted"]
                self.producer_lost = record["producer_lost"]
                if self.emitted != self.received:
                    self.issues.add("count_mismatch")
                if self.producer_lost:
                    self.issues.add("reported_producer_loss")
            else:
                self.issues.add("invalid_record")

    def finish(self):
        self.closed = True
        if not self.terminal:
            self.issues.add("missing_terminal")
        if self.framer.invalid:
            self.issues.add("invalid_framing")
        if self.framer.buffer or self.framer.discard:
            self.issues.add("incomplete_frame")
        return {"received": self.received, "emitted": self.emitted,
                "producer_lost": self.producer_lost,
                "issues": sorted(self.issues),
                "transport_complete": not self.issues,
                "coverage_qualified": False, "dormancy_proven": False}
