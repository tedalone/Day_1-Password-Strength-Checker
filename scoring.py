"""Turn an Analysis into a 0-100 heuristic score and a label."""

from analyzer import Analysis

# Points removed for each predictable trait.
PENALTIES = {
    "dictionary": 10,
    "repeated_chars": 10,
    "repeated_block": 15,
    "sequence": 10,
    "keyboard": 10,
    "year": 5,
    "predictable": 15,
}


def calculate_score(analysis: Analysis) -> int:
    """Score = length (40) + variety (40) + unique characters (20) - penalties.

    Caps stop variety from hiding serious problems.
    """
    score = min(analysis.length, 20) * 2
    score += 10 * sum((analysis.has_upper, analysis.has_lower,
                       analysis.has_digit, analysis.has_special))
    score += min(analysis.unique_chars, 10) * 2
    score -= sum(PENALTIES.get(code, 0) for code in analysis.findings)

    if analysis.length < 8:
        score = min(score, 30)
    elif analysis.length < 12:
        score = min(score, 59)
    if "common" in analysis.findings:
        score = min(score, 10)
    return max(0, min(score, 100))


def classify(score: int) -> str:
    """Map a score to one of five labels."""
    for limit, label in ((20, "Very Weak"), (40, "Weak"), (60, "Medium"), (80, "Strong")):
        if score < limit:
            return label
    return "Very Strong"
