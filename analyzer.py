"""Password analysis. Results describe the password but never contain it."""

import re
from dataclasses import dataclass
from pathlib import Path
from typing import FrozenSet, Tuple

from validator import validate_password

WORDLIST_PATH = Path(__file__).with_name("wordlist.txt")
LEET_MAP = str.maketrans("@4310$5!7", "aaeiossit")
SEQUENCES = ("abcdefghijklmnopqrstuvwxyz", "0123456789")
KEYBOARD_ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm", "1qaz2wsx3edc")

# code -> (weakness, suggestion)
MESSAGES = {
    "short": ("Shorter than 12 characters.", "Use at least 15 characters; a long passphrase works well."),
    "no_upper": ("No uppercase letters.", "Consider adding uppercase letters in unexpected places."),
    "no_lower": ("No lowercase letters.", "Consider adding lowercase letters."),
    "no_digit": ("No numbers.", "Consider adding numbers, but not just at the end."),
    "no_special": ("No special characters.", "Consider adding symbols or spaces."),
    "common": ("Matches a common password or a simple variation of one.", "Replace it completely; small edits are easy to guess."),
    "dictionary": ("Contains a dictionary word.", "Use several unrelated, randomly chosen words, or a random string."),
    "repeated_chars": ("A character repeats three or more times in a row.", "Avoid runs of the same character."),
    "repeated_block": ("A group of characters is repeated back to back.", "Do not build length by repeating a chunk."),
    "sequence": ("Contains a sequence such as letters or numbers in order.", "Remove ascending or descending runs."),
    "keyboard": ("Contains a keyboard pattern.", "Avoid neighbouring-key patterns."),
    "year": ("Contains what looks like a year.", "Avoid dates and years linked to you."),
    "predictable": ("Follows the 'word + numbers/symbols' pattern.", "Avoid the capitalised-word-then-digits formula."),
}


@dataclass(frozen=True)
class Wordlist:
    """Lower-case common passwords and dictionary words."""

    common: FrozenSet[str]
    words: FrozenSet[str]


@dataclass(frozen=True)
class Analysis:
    """Non-sensitive facts about a password."""

    length: int
    unique_chars: int
    has_upper: bool
    has_lower: bool
    has_digit: bool
    has_special: bool
    findings: Tuple[str, ...]


def load_wordlist(path: Path = WORDLIST_PATH) -> Wordlist:
    """Read a wordlist containing [common] and [words] sections.

    Raises:
        OSError: if the file cannot be read.
        ValueError: if either section is empty.
    """
    sections = {"[common]": set(), "[words]": set()}
    current = None
    for line in path.read_text(encoding="utf-8").splitlines():
        entry = line.strip().lower()
        if entry in sections:
            current = sections[entry]
        elif entry and not entry.startswith("#") and current is not None:
            current.add(entry)
    common, words = sections["[common]"], sections["[words]"]
    if not common or not words:
        raise ValueError("Wordlist needs non-empty [common] and [words] sections.")
    return Wordlist(frozenset(common), frozenset(words))


def is_common(password: str, common: FrozenSet[str]) -> bool:
    """Match exactly, or after undoing suffixes and letter substitutions."""
    lowered = password.lower()
    stripped = re.sub(r"[\W\d_]+$", "", lowered)
    candidates = {lowered, stripped, lowered.translate(LEET_MAP), stripped.translate(LEET_MAP)}
    return bool(candidates & common)


def has_dictionary_word(password: str, words: FrozenSet[str]) -> bool:
    """Look for a word of 4+ letters, including 'leet' spellings."""
    lowered = password.lower()
    variants = (lowered, lowered.translate(LEET_MAP))
    return any(len(w) >= 4 and w in v for w in words for v in variants)


def has_run(password: str, sources: Tuple[str, ...], size: int) -> bool:
    """True if `size` neighbouring items of any source appear, in either direction."""
    lowered = password.lower()
    for source in sources:
        for ordered in (source, source[::-1]):
            for i in range(len(ordered) - size + 1):
                if ordered[i:i + size] in lowered:
                    return True
    return False


def analyze_password(password: str, wordlist: Wordlist) -> Analysis:
    """Validate and analyse a password.

    Raises:
        ValidationError: if the input is invalid.
    """
    password = validate_password(password)
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_special = any(not c.isalnum() for c in password)

    checks = {
        "short": len(password) < 12,
        "no_upper": not has_upper,
        "no_lower": not has_lower,
        "no_digit": not has_digit,
        "no_special": not has_special,
        "common": is_common(password, wordlist.common),
        "dictionary": has_dictionary_word(password, wordlist.words),
        "repeated_chars": bool(re.search(r"(.)\1\1", password)),
        "repeated_block": bool(re.search(r"(.{2,})\1", password)),
        "sequence": has_run(password, SEQUENCES, 3),
        "keyboard": has_run(password, KEYBOARD_ROWS, 4),
        "year": bool(re.search(r"(?<!\d)(19|20)\d\d(?!\d)", password)),
        "predictable": bool(re.fullmatch(r"[A-Za-z@$]{3,}[\W_]*\d{1,6}[\W_]*", password)),
    }
    return Analysis(
        length=len(password),
        unique_chars=len(set(password)),
        has_upper=has_upper,
        has_lower=has_lower,
        has_digit=has_digit,
        has_special=has_special,
        findings=tuple(code for code, failed in checks.items() if failed),
    )
