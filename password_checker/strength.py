"""
strength.py
~~~~~~~~~~~

Rule-based password strength checks.

Instead of a single opaque "score", this module returns a list of
Finding objects -- one per rule -- so the CLI (or any future UI) can
tell the user *exactly* what's wrong and why, which is how real
password policy tools (e.g. zxcvbn, corporate AD policies) behave.
"""

from dataclasses import dataclass
from enum import Enum
import re


class Severity(Enum):
    OK = "ok"
    WARNING = "warning"
    CRITICAL = "critical"


@dataclass
class Finding:
    rule: str
    severity: Severity
    message: str


# A short list of keyboard-walk patterns. Not exhaustive -- exhaustive
# lists live in tools like zxcvbn -- but enough to catch the common ones
# people actually use.
KEYBOARD_WALKS = [
    "qwerty", "asdf", "zxcv", "1234", "12345", "123456",
    "qazwsx", "1qaz2wsx", "poiuyt",
]

COMMON_PASSWORDS = {
    "password", "password1", "123456", "12345678", "qwerty",
    "letmein", "admin", "welcome", "monkey", "dragon", "iloveyou",
    "abc123", "111111", "sunshine", "princess", "football",
}


def _has_sequential_chars(password: str, run_length: int = 4) -> bool:
    """Detect ascending/descending runs like 'abcd' or '4321'."""
    lowered = password.lower()
    for i in range(len(lowered) - run_length + 1):
        window = lowered[i:i + run_length]
        codes = [ord(c) for c in window]
        ascending = all(codes[j] + 1 == codes[j + 1] for j in range(len(codes) - 1))
        descending = all(codes[j] - 1 == codes[j + 1] for j in range(len(codes) - 1))
        if ascending or descending:
            return True
    return False


def _has_repeated_chars(password: str, run_length: int = 4) -> bool:
    """Detect 'aaaa' style repeats."""
    return bool(re.search(r"(.)\1{" + str(run_length - 1) + ",}", password))


def _looks_like_date(password: str) -> bool:
    """Catch obvious years / DDMMYYYY style patterns people love to use."""
    return bool(re.search(r"(19|20)\d{2}", password)) or bool(
        re.search(r"\b\d{2}[/\-.]?\d{2}[/\-.]?\d{2,4}\b", password)
    )


def check_password(password: str) -> list[Finding]:
    """Run every rule against `password` and return the findings."""
    findings: list[Finding] = []

    # --- Length ---
    if len(password) < 8:
        findings.append(Finding(
            "length", Severity.CRITICAL,
            f"Only {len(password)} characters -- use at least 12."
        ))
    elif len(password) < 12:
        findings.append(Finding(
            "length", Severity.WARNING,
            f"{len(password)} characters is workable but 12+ is the modern baseline."
        ))
    else:
        findings.append(Finding("length", Severity.OK, "Good length (12+)."))

    # --- Character diversity ---
    has_lower = bool(re.search(r"[a-z]", password))
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_symbol = bool(re.search(r"[^\w\s]", password))
    classes_present = sum([has_lower, has_upper, has_digit, has_symbol])

    if classes_present <= 1:
        findings.append(Finding(
            "character_diversity", Severity.CRITICAL,
            "Uses only one character type. Mix uppercase, lowercase, digits, symbols."
        ))
    elif classes_present == 2:
        findings.append(Finding(
            "character_diversity", Severity.WARNING,
            "Only 2 character types used. Add symbols or digits for more strength."
        ))
    else:
        findings.append(Finding(
            "character_diversity", Severity.OK,
            f"Good mix ({classes_present}/4 character types)."
        ))

    # --- Common password ---
    if password.lower() in COMMON_PASSWORDS:
        findings.append(Finding(
            "common_password", Severity.CRITICAL,
            "This is one of the most commonly breached passwords in the world."
        ))

    # --- Keyboard walks ---
    if any(walk in password.lower() for walk in KEYBOARD_WALKS):
        findings.append(Finding(
            "keyboard_walk", Severity.CRITICAL,
            "Contains a keyboard-walk pattern (e.g. qwerty, 1234)."
        ))

    # --- Sequential characters ---
    if _has_sequential_chars(password):
        findings.append(Finding(
            "sequential_chars", Severity.WARNING,
            "Contains a sequential run (e.g. abcd, 4321)."
        ))

    # --- Repeated characters ---
    if _has_repeated_chars(password):
        findings.append(Finding(
            "repeated_chars", Severity.WARNING,
            "Contains a long run of the same character (e.g. aaaa)."
        ))

    # --- Dates ---
    if _looks_like_date(password):
        findings.append(Finding(
            "date_pattern", Severity.WARNING,
            "Looks like it contains a year or date -- these are easy to guess."
        ))

    return findings


def overall_severity(findings: list[Finding]) -> Severity:
    """Reduce a list of findings to a single worst-case severity."""
    if any(f.severity == Severity.CRITICAL for f in findings):
        return Severity.CRITICAL
    if any(f.severity == Severity.WARNING for f in findings):
        return Severity.WARNING
    return Severity.OK
