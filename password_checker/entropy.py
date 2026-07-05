"""
entropy.py
~~~~~~~~~~

Estimates password entropy and translates it into a human-readable
"time to crack" figure.

This is the classic (and slightly naive) entropy model:

    entropy_bits = length * log2(pool_size)

where pool_size is the size of the character set the password *could*
have drawn from (lowercase=26, +uppercase=26, +digits=10, +symbols=32).

This is a simplification -- it assumes truly random passwords. A human
password like "Password123!" scores deceptively high on this formula
even though it's trivially guessable, which is exactly why this tool
pairs entropy with the pattern-based rules in strength.py AND a real
breach check in breach_check.py. Any one signal alone is misleading;
together they give a realistic picture. This nuance is worth
mentioning if you talk about this project in an interview.
"""

import math
from dataclasses import dataclass

# Guesses per second for an offline attack against a fast hash (e.g. an
# unsalted MD5 dump) using a single modern consumer GPU. Real attacker
# hardware (GPU rigs, ASICs) goes much higher; slow hashes like bcrypt
# go much lower. This is a rough, widely-cited reference point, not a
# guarantee.
GUESSES_PER_SECOND = 10_000_000_000  # 10 billion/sec


@dataclass
class EntropyResult:
    bits: float
    pool_size: int
    seconds_to_crack: float
    human_time: str


def _character_pool_size(password: str) -> int:
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(not c.isalnum() for c in password):
        pool += 32  # rough count of common symbols on a US keyboard
    return pool or 1  # avoid log(0) for an empty password


def _humanize_seconds(seconds: float) -> str:
    if seconds < 1:
        return "instantly"

    units = [
        ("centuries", 60 * 60 * 24 * 365 * 100),
        ("years", 60 * 60 * 24 * 365),
        ("days", 60 * 60 * 24),
        ("hours", 60 * 60),
        ("minutes", 60),
        ("seconds", 1),
    ]
    for name, unit_seconds in units:
        if seconds >= unit_seconds:
            value = seconds / unit_seconds
            if name == "centuries" and value > 1e6:
                return "longer than the age of the universe"
            return f"~{value:,.1f} {name}"
    return "instantly"


def calculate_entropy(password: str) -> EntropyResult:
    """Estimate entropy bits and a rough crack-time for `password`."""
    pool_size = _character_pool_size(password)
    bits = len(password) * math.log2(pool_size) if password else 0.0

    total_guesses = 2 ** bits
    # On average an attacker finds it halfway through the keyspace.
    seconds_to_crack = (total_guesses / 2) / GUESSES_PER_SECOND

    return EntropyResult(
        bits=round(bits, 1),
        pool_size=pool_size,
        seconds_to_crack=seconds_to_crack,
        human_time=_humanize_seconds(seconds_to_crack),
    )
