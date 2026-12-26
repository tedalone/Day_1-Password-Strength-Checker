"""Command-line interface for the Password Strength Checker."""

import argparse
import getpass
import logging
import sys
import warnings

from analyzer import MESSAGES, Analysis, Wordlist, analyze_password, load_wordlist
from scoring import calculate_score, classify
from validator import ValidationError

logger = logging.getLogger(__name__)

BANNER = """
==============================================
          PASSWORD STRENGTH CHECKER
==============================================
Welcome! Typing is hidden. Nothing is saved or sent.
Tip: test fictional samples, not your real passwords.
"""


def format_report(analysis: Analysis) -> str:
    """Build the report. It never includes the password."""
    score = calculate_score(analysis)
    filled = score // 5
    lines = [
        "",
        f"Score:    {score}/100  [{'#' * filled}{'-' * (20 - filled)}]",
        f"Strength: {classify(score)}",
        "",
        "Security analysis:",
        f"  Length:             {analysis.length} characters",
    ]
    for name, present in (("Uppercase", analysis.has_upper), ("Lowercase", analysis.has_lower),
                          ("Numbers", analysis.has_digit), ("Special characters", analysis.has_special)):
        lines.append(f"  {name + ':':<20}{'Yes' if present else 'No'}")

    if analysis.findings:
        lines.append("\nWeaknesses:")
        lines += [f"  - {MESSAGES[c][0]}" for c in analysis.findings]
        lines.append("\nRecommendations:")
        lines += [f"  - {MESSAGES[c][1]}" for c in analysis.findings]
    else:
        lines.append("\nNo weaknesses found by these checks.")
    lines.append("\nNote: a score is an estimate, not proof of security. Use a unique")
    lines.append("password per account, a password manager, and MFA.")
    return "\n".join(lines)


def read_password() -> str:
    """Read hidden input, refusing to continue if it would be echoed."""
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        return getpass.getpass("\nEnter a password to check: ")


def run(wordlist: Wordlist) -> int:
    """Interactive loop. Returns the process exit code."""
    print(BANNER)
    try:
        while True:
            try:
                analysis = analyze_password(read_password(), wordlist)
            except ValidationError as error:
                logger.info("Input rejected by validation")
                print(f"Invalid input: {error}")
            else:
                logger.info("Analysis completed")
                print(format_report(analysis))
            if input("\nTest another password? [y/N]: ").strip().lower() not in ("y", "yes"):
                break
    except getpass.GetPassWarning:
        print("Hidden input is unavailable here. Run this in a real terminal.", file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print()
    print("Goodbye. Stay safe!")
    return 0


def main() -> int:
    """Parse options, load the wordlist and start the interface."""
    parser = argparse.ArgumentParser(description="Offline password strength checker.")
    parser.add_argument("--verbose", action="store_true", help="show event logs (never passwords)")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(levelname)s: %(message)s")
    try:
        wordlist = load_wordlist()
    except (OSError, ValueError) as error:
        logger.error("Could not load wordlist: %s", error)
        return 1
    return run(wordlist)


if __name__ == "__main__":
    sys.exit(main())
