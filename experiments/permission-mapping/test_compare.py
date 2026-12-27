import unittest

from compare import compare, parse


class MappingContract(unittest.TestCase):
    def test_equal_cardinality_wrong_bit(self):
        kernel = parse(["class\t1\tfile", "perm\tfile\t1\tread", "perm\tfile\t2\twrite"])
        policy = parse(["class\t2\tfile", "perm\tfile\t2\tread", "perm\tfile\t1\twrite"])
        report = compare(kernel, policy)
        self.assertEqual(report["class_id_mismatches"], 1)
        self.assertEqual(report["permission_bit_mismatches"], 2)
        self.assertFalse(report["live_mapping_qualified"])

    def test_same_numeric_mapping(self):
        mapping = parse(["class\t1\tfile", "perm\tfile\t2\tread"])
        self.assertEqual(compare(mapping, mapping)["permission_bit_mismatches"], 0)

    def test_invalid_or_duplicate_records(self):
        for rows in ([], ["class\t1\tfile"], ["class\t1\tfile", "perm\tfile\t33\tread"],
                     ["class\t1\tfile", "perm\tfile\t1\tread", "perm\tfile\t1\twrite"],
                     ["class\t1\tfile", "class\t1\tdir"]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                parse(rows)

    def test_no_shared_permissions_is_not_success(self):
        with self.assertRaises(ValueError):
            compare(parse(["class\t1\tfile", "perm\tfile\t1\tread"]),
                    parse(["class\t1\tfile", "perm\tfile\t1\twrite"]))


if __name__ == "__main__":
    unittest.main()
