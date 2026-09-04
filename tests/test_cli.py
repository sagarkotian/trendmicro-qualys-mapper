import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from tmq_mapper.cli import _tls_verify, build_parser


class CliTests(unittest.TestCase):
    def test_scope_is_required(self) -> None:
        parser = build_parser()
        with self.assertRaises(SystemExit):
            parser.parse_args(["correlate"])

    def test_full_estate_is_explicit(self) -> None:
        args = build_parser().parse_args(["inventory", "--all"])
        self.assertTrue(args.all)

    def test_combined_insecure_flag_disables_both_checks(self) -> None:
        args = build_parser().parse_args(["doctor", "--insecure"])
        self.assertFalse(_tls_verify(args, "dsm"))
        self.assertFalse(_tls_verify(args, "qualys"))

    def test_custom_ca_bundle_is_resolved(self) -> None:
        with TemporaryDirectory() as directory:
            bundle = Path(directory) / "internal-ca.pem"
            bundle.write_text("test certificate", encoding="utf-8")
            args = build_parser().parse_args(
                ["doctor", "--dsm-ca-bundle", str(bundle)]
            )
            self.assertEqual(_tls_verify(args, "dsm"), str(bundle.resolve()))

    def test_insecure_and_ca_bundle_are_mutually_exclusive(self) -> None:
        with TemporaryDirectory() as directory:
            bundle = Path(directory) / "internal-ca.pem"
            bundle.write_text("test certificate", encoding="utf-8")
            args = build_parser().parse_args(
                ["doctor", "--insecure", "--dsm-ca-bundle", str(bundle)]
            )
            with self.assertRaisesRegex(ValueError, "cannot be combined"):
                _tls_verify(args, "dsm")


if __name__ == "__main__":
    unittest.main()

