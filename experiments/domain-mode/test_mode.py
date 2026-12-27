import os
import unittest
from types import SimpleNamespace
from pathlib import Path
from mode import scope_modes, qualified_positive
from escheator import Grant, positive_grants, expand_inventory


STRICT = "experiment_strict_t"
PERMISSIVE = "experiment_permissive_t"
TARGET = "experiment_data_t"


def types(*pairs):
    class Type:
        def __init__(self, name, flag):
            self.name, self.ispermissive = name, flag
        def __str__(self):
            return self.name
    return SimpleNamespace(types=lambda: (Type(n, f) for n, f in pairs))


def event(source, **kw):
    d = dict(result=0, denied=0, requested=1, audited=1,
             requested_unknown=0, denied_unknown=0, audited_unknown=0,
             requested_perms="read", audited_perms="read",
             scontext=f"u:r:{source}:s0", tcontext=f"u:object_r:{TARGET}:s0", tclass="file")
    d.update(kw)
    return d


class ModeContract(unittest.TestCase):
    def setUp(self):
        self.policy = types((STRICT, False), (PERMISSIVE, True))

    def test_domain_modes_distinct_under_global_enforcing(self):
        self.assertEqual(scope_modes(self.policy, [STRICT, PERMISSIVE], True),
                         {STRICT: "enforcing", PERMISSIVE: "permissive"})

    def test_setools_integer_flags(self):
        for strict, permissive in ((0, 1), (False, 1), (0, True)):
            with self.subTest(strict=strict, permissive=permissive):
                p = types((STRICT, strict), (PERMISSIVE, permissive))
                self.assertEqual(scope_modes(p, [STRICT, PERMISSIVE], True),
                                 {STRICT: "enforcing", PERMISSIVE: "permissive"})

    def test_global_permissive_excludes_all(self):
        self.assertEqual(scope_modes(self.policy, [STRICT, PERMISSIVE], False),
                         {STRICT: "permissive", PERMISSIVE: "permissive"})

    def test_unknown_modes_fail_closed(self):
        for scope, global_mode in ((["missing_t"], True), ([STRICT], None), ([], True),
                                   ([STRICT, STRICT], True)):
            with self.subTest(scope=scope, global_mode=global_mode), self.assertRaises(ValueError):
                scope_modes(self.policy, scope, global_mode)
        for flag in (None, -1, 2, "0", "1", 0.0, 1.0, [], object()):
            with self.subTest(flag=flag), self.assertRaises(ValueError):
                scope_modes(types((STRICT, flag)), [STRICT], True)
        with self.assertRaises(ValueError):
            scope_modes(types((STRICT, False), (STRICT, True)), [STRICT], True)

    def test_current_decoder_accepts_success_without_mode_information(self):
        self.assertEqual(positive_grants(event(PERMISSIVE)),
                         (Grant(PERMISSIVE, TARGET, "file", "read"),))
        self.assertEqual(positive_grants(event(PERMISSIVE, denied=1)), ())

    def test_conservative_accounting_gate(self):
        modes = scope_modes(self.policy, [STRICT, PERMISSIVE], True)
        self.assertEqual(qualified_positive(event(STRICT), modes),
                         (Grant(STRICT, TARGET, "file", "read"),))
        self.assertEqual(qualified_positive(event(PERMISSIVE), modes), ())
        self.assertEqual(qualified_positive(event("outside_t"), modes), ())
        self.assertEqual(qualified_positive(event(STRICT, denied=1), modes), ())
        self.assertEqual(qualified_positive(event(STRICT, result=-13), modes), ())

    def test_compiled_policy_scope_and_inventory(self):
        fixture = os.environ.get("ESCHEATOR_E05_POLICY")
        if not fixture:
            self.skipTest("offline compiler fixture not provided")
        import setools
        self.assertTrue(Path(fixture).is_file())
        p = setools.SELinuxPolicy(fixture)
        for typ in p.types():
            if str(typ) in (STRICT, PERMISSIVE):
                print(f"Compiled fixture: {typ} ispermissive={typ.ispermissive!r} "
                      f"({type(typ.ispermissive).__name__})", flush=True)
        modes = scope_modes(p, [STRICT, PERMISSIVE], True)
        self.assertEqual(modes, {STRICT: "enforcing", PERMISSIVE: "permissive"})
        grants = expand_inventory(setools.TERuleQuery(p, ruletype=["allow"]).results(),
                                  {STRICT, PERMISSIVE}, {}, 10)
        self.assertEqual(grants, {Grant(s, TARGET, "file", "read") for s in modes})


if __name__ == "__main__":
    unittest.main()
