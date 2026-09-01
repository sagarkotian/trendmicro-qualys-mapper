import unittest

from tmq_mapper.cli import build_parser


class CliTests(unittest.TestCase):
    def test_scope_is_required(self) -> None:
        parser = build_parser()
        with self.assertRaises(SystemExit):
            parser.parse_args(["correlate"])

    def test_full_estate_is_explicit(self) -> None:
        args = build_parser().parse_args(["inventory", "--all"])
        self.assertTrue(args.all)


if __name__ == "__main__":
    unittest.main()

