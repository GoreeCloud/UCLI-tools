import unittest

from tools.artifact_qualification.native_app_password import parse_created_app_password


class NativeAppPasswordTests(unittest.TestCase):
    def test_cli_preserves_exact_diceware_separators(self):
        sample = b"violet brass river oak glass pencil"
        self.assertEqual(parse_created_app_password(
            b"App token created for qualificationpublisher\n token: " + sample + b"\n",
            "qualificationpublisher"), sample)

    def test_does_not_alter_compact_password(self):
        sample = b"Fixture+Value/123"
        self.assertEqual(parse_created_app_password(
            b"App token created for fixture\n token: " + sample + b"\n", "fixture"), sample)

    def test_refuses_ambiguous_malformed_or_oversized_output_without_echoing_it(self):
        prefix = b"App token created for fixture\n token: "
        for suffix in (b"", b"short\n", b" leading gaps\n", b"trailing gaps \n",
                       b"double  gap\n", b"tab\tgap\n", b"carriage\rreturn\n",
                       b"nonascii\xff\n", b"fixture-value\n token: second-value\n",
                       b"fixture-value", b"x" * 513 + b"\n", b"x" * 4097 + b"\n"):
            with self.subTest(length=len(suffix)):
                with self.assertRaisesRegex(ValueError, "^unexpected app-password CLI response$"):
                    parse_created_app_password(prefix + suffix, "fixture")
        with self.assertRaisesRegex(ValueError, "^unexpected app-password CLI response$"):
            parse_created_app_password(prefix + b"fixture-value\n", "other")
