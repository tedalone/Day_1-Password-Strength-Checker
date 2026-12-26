"""Unit tests. All sample passwords are fictional."""

import unittest
from pathlib import Path

from analyzer import analyze_password, load_wordlist
from main import format_report
from scoring import calculate_score, classify
from validator import ValidationError


class AnalyzerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.wordlist = load_wordlist()

    def check(self, password: str):
        return analyze_password(password, self.wordlist)

    def test_very_short(self):
        result = self.check("aB3!")
        self.assertIn("short", result.findings)
        self.assertLessEqual(calculate_score(result), 30)

    def test_missing_numbers(self):
        self.assertIn("no_digit", self.check("Kv!pRm#qTz").findings)

    def test_missing_special(self):
        self.assertIn("no_special", self.check("Kv7pRm2qTz").findings)

    def test_common_and_variations(self):
        for sample in ("password", "123456", "P@ssw0rd123!"):
            with self.subTest(sample=sample):
                result = self.check(sample)
                self.assertIn("common", result.findings)
                self.assertEqual(classify(calculate_score(result)), "Very Weak")

    def test_dictionary_word(self):
        self.assertIn("dictionary", self.check("xq7-C0ffee-zk").findings)

    def test_repetition(self):
        self.assertIn("repeated_chars", self.check("Qm!!!7vz").findings)
        self.assertIn("repeated_block", self.check("Xq7Xq7Xq7").findings)

    def test_sequences_and_patterns(self):
        for sample, code in (("vT!abc9q", "sequence"), ("vT!987mq", "sequence"),
                             ("zz!Qwer7", "keyboard"), ("Kofi1998!", "year"),
                             ("Kofi1998!", "predictable")):
            with self.subTest(sample=sample, code=code):
                self.assertIn(code, self.check(sample).findings)

    def test_stronger_password(self):
        result = self.check("vR7#qL2!zN9@xK4$wT")
        self.assertEqual(result.findings, ())
        self.assertEqual(classify(calculate_score(result)), "Very Strong")

    def test_invalid_input(self):
        for bad in ("", "    ", "a" * 129, "abc\x00def", None, 12345):
            with self.subTest(kind=type(bad).__name__):
                with self.assertRaises(ValidationError):
                    self.check(bad)

    def test_classification_boundaries(self):
        expected = {0: "Very Weak", 19: "Very Weak", 20: "Weak", 40: "Medium",
                    60: "Strong", 80: "Very Strong", 100: "Very Strong"}
        for score, label in expected.items():
            self.assertEqual(classify(score), label)

    def test_report_never_reveals_password(self):
        sample = "Zebra-Quilt-2024"
        self.assertNotIn(sample, format_report(self.check(sample)))

    def test_missing_wordlist(self):
        with self.assertRaises(OSError):
            load_wordlist(Path("no_such_file.txt"))


if __name__ == "__main__":
    unittest.main()
