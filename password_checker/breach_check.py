"""
breach_check.py
~~~~~~~~~~~~~~~

Checks a password against the HaveIBeenPwned (HIBP) Pwned Passwords
database using the k-anonymity model, so the real password (or its
full hash) is NEVER sent over the network.

How k-anonymity works here:
    1. SHA-1 hash the password locally.
    2. Send only the first 5 hex characters of that hash to the API.
    3. The API returns every hash SUFFIX in its database that shares
       that 5-char prefix (usually several hundred).
    4. We check locally whether our full hash is in that returned list.

This means HIBP's servers only ever see a 5-character prefix shared by
hundreds of unrelated passwords -- they can't reconstruct which exact
password you checked. This is the same technique Chrome, Firefox, and
1Password use for their breach-check features, and it's a great talking
point in an interview: it shows you understand privacy-preserving
lookups, not just "call an API."
"""

import hashlib
from dataclasses import dataclass

import requests

HIBP_API_URL = "https://api.pwnedpasswords.com/range/{prefix}"
REQUEST_TIMEOUT_SECONDS = 6


@dataclass
class BreachResult:
    checked: bool          # False if the check couldn't be performed (e.g. no network)
    is_pwned: bool
    times_seen: int
    error: str | None = None


def check_password_breach(password: str) -> BreachResult:
    """Query HIBP's Pwned Passwords API using k-anonymity."""
    sha1_hash = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1_hash[:5], sha1_hash[5:]

    try:
        response = requests.get(
            HIBP_API_URL.format(prefix=prefix),
            timeout=REQUEST_TIMEOUT_SECONDS,
            headers={"Add-Padding": "true"},  # asks HIBP to pad the response size
        )
        response.raise_for_status()
    except requests.RequestException as exc:
        return BreachResult(checked=False, is_pwned=False, times_seen=0, error=str(exc))

    for line in response.text.splitlines():
        returned_suffix, _, count = line.partition(":")
        if returned_suffix == suffix:
            return BreachResult(checked=True, is_pwned=True, times_seen=int(count))

    return BreachResult(checked=True, is_pwned=False, times_seen=0)
