"""
password_checker
~~~~~~~~~~~~~~~~~

A password strength & breach-exposure checker.

Modules:
    strength      -- rule-based strength scoring (length, char classes, patterns)
    entropy       -- Shannon-style entropy / brute-force time estimate
    breach_check  -- HaveIBeenPwned k-anonymity breach lookup
    cli           -- command-line interface tying it all together
"""

__version__ = "1.0.0"
