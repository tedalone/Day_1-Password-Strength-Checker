# Password Strength Checker

**30 Days of GitHub Projects: Day 01.** An offline Python command-line tool that scores password quality and explains how to improve it.

## Problem statement
Simple "one capital, one number, one symbol" rules accept predictable passwords such as `Summer2024!`. Users need feedback that also considers length, common passwords and patterns.

## Objectives
- Score passwords from 0 to 100 and explain the result.
- Detect predictable choices.
- Protect privacy: no storage, logging, transmission or display of passwords.
- Practise modular design and unit testing.

## Features
- Length and character-type checks
- Common password and dictionary word detection (including simple substitutions like `@` for `a`)
- Repetition, sequence, keyboard pattern and year detection
- Five strength levels with weaknesses and recommendations
- Hidden input, input validation and an optional `--verbose` event log

## Technologies
Python 3.9+ standard library only: `getpass`, `re`, `dataclasses`, `logging`, `argparse`, `unittest`.

## Architecture
```
Password-Strength-Checker/
├── main.py          # CLI and report
├── analyzer.py      # Checks, messages, wordlist loading
├── scoring.py       # Score and classification
├── validator.py     # Input validation
├── wordlist.txt     # [common] and [words] sections
├── tests/
│   ├── __init__.py
│   └── test_analyzer.py
├── README.md
├── requirements.txt
└── .gitignore
```
Flow: `main` → `validator` (via `analyzer`) → `analyzer` → `scoring` → report.

## Scoring
| Part | Points |
|---|---|
| Length (2 per character, up to 20 characters) | 40 |
| Uppercase, lowercase, number, special (10 each) | 40 |
| Unique characters (2 each, up to 10) | 20 |

Penalties are subtracted for predictable patterns. Under 8 characters caps the score at 30, under 12 at 59, and a common password at 10.

| Score | Strength |
|---|---|
| 0–19 | Very Weak |
| 20–39 | Weak |
| 40–59 | Medium |
| 60–79 | Strong |
| 80–100 | Very Strong |

## Security decisions
- `getpass` hides typing; the program exits if input would be echoed.
- The `Analysis` result holds facts about the password, not the password.
- Feedback never quotes matched fragments.
- Logs record events only.
- Input is limited to 128 characters.
- No network code.

## Installation
```bash
git clone https://github.com/<your-username>/Password-Strength-Checker.git
cd Password-Strength-Checker
```
No packages to install.

## How to run
```bash
python main.py            # use python3 on Linux/macOS
python main.py --verbose
```
Use a real terminal. Some IDE consoles and Git Bash on Windows do not handle hidden input properly; use PowerShell or Command Prompt there.

## Tests
Run from the project root:
```bash
python -m unittest discover -v
```

## Example output
Fictional sample `Summer2024!` (typed hidden), shortened:
```
Score:    50/100  [##########----------]
Strength: Medium

Weaknesses:
  - Shorter than 12 characters.
  - Contains a dictionary word.
  - Contains what looks like a year.
  - Follows the 'word + numbers/symbols' pattern.
```

## Limitations
- **A high score does not prove a password is secure.** The score is a heuristic, not an entropy or crack-time measurement.
- The wordlists are tiny demonstration lists.
- It cannot know whether a password was breached or reused.
- It does not detect names, personal details, most non-English words or many clever patterns.
- Good random passphrases may lose points for containing dictionary words.
- Python cannot reliably wipe strings from memory, and it cannot protect against keyloggers or a compromised computer.
- The 12-character threshold and point values are design choices, not a standard.

## Future improvements
- Larger, properly licensed wordlists
- Random password and passphrase generator
- Entropy or `zxcvbn`-style guess estimation
- Optional offline breached-password list
- GitHub Actions to run tests automatically
