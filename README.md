# Password Checker

A command-line tool that evaluates password strength using three independent signals — rule-based pattern analysis, entropy estimation, and real-world breach exposure — instead of relying on a single naive check like "length > 8".

```
Strength Analysis
-----------------
  [OK] Good length (12+).
  [OK] Good mix (4/4 character types).

Entropy Estimate
----------------
  Estimated entropy : 118.0 bits
  Character pool    : 94 possible characters
  Est. crack time   : longer than the age of the universe (offline attack, fast hash)

Breach Check (HaveIBeenPwned)
------------------------------
  [OK] Not found in any known breach.

Verdict
-------
  STRONG.
```

## Why three checks instead of one?

Most beginner password checkers only measure entropy or only check length. Both are misleading on their own:

- **Entropy alone** is fooled by predictable-but-diverse passwords. `Password123!` scores decently on raw entropy math, but it's one of the first guesses any real attacker's dictionary would try.
- **Pattern rules alone** miss passwords that are technically "diverse" but still weak, or reject strong passwords that happen to contain a rejected substring.
- **Breach checks alone** only catch passwords that have already leaked — a brand-new weak password won't be in any database yet.

This tool runs all three and only calls a password **STRONG** if it clears every bar.

## Features

- **Rule-based strength analysis** — length, character diversity, common passwords, keyboard walks (`qwerty`, `1234`), sequential runs (`abcd`), repeated characters, and date-like patterns.
- **Entropy estimation** — calculates bits of entropy from the character pool and password length, then converts that into an estimated offline crack time.
- **Breach checking via HaveIBeenPwned** — checks the password against ~800M+ breached passwords using the **k-anonymity model**: only the first 5 characters of the password's SHA-1 hash are ever sent over the network. The full password, and even the full hash, never leave your machine. ([How k-anonymity works →](https://haveibeenpwned.com/API/v3#PwnedPasswords))
- **Secure input** — uses `getpass` so the password isn't echoed to the terminal or left in shell history (when entered interactively).
- **Fully offline mode** — `--no-breach-check` skips the network call entirely, useful for air-gapped environments or CI.
- **Tested** — 15 unit tests covering the strength rules, entropy math, and breach-check logic (including a mocked test that verifies the k-anonymity contract is actually honored).

## Installation

```bash
git clone https://github.com/<your-username>/password-checker.git
cd password-checker
pip install -r requirements.txt
```

## Usage

Interactive mode (recommended — input is hidden):

```bash
python -m password_checker.cli
```

Skip the breach check (fully offline):

```bash
python -m password_checker.cli --no-breach-check
```

Pass the password as a flag (not recommended — it's saved to shell history):

```bash
python -m password_checker.cli --password "your-password-here"
```

## Running the tests

```bash
pytest tests/ -v
```

## Project structure

```
password-checker/
├── password_checker/
│   ├── __init__.py
│   ├── strength.py      # rule-based pattern checks
│   ├── entropy.py       # entropy math & crack-time estimate
│   ├── breach_check.py  # HaveIBeenPwned k-anonymity lookup
│   └── cli.py           # argparse CLI, ties everything together
├── tests/
│   ├── test_strength.py
│   ├── test_entropy.py
│   └── test_breach_check.py
├── requirements.txt
└── README.md
```

## Design notes / what this project demonstrates

- **Privacy-preserving API design**: understanding *why* HIBP's k-anonymity model exists and implementing it correctly (verified by a dedicated test) rather than just calling an endpoint.
- **Layered defense thinking**: no single metric is trusted; the tool models how real password policies (e.g. NIST SP 800-63B, corporate AD policies) combine multiple signals.
- **Testability**: the breach-check network call is mocked in tests, so the test suite runs deterministically without hitting a live API.
- **Honest limitations**: the entropy model assumes a fully random password and is documented as a simplification — real security tools (like `zxcvbn`) use dictionary-aware scoring, which this project intentionally keeps separate as a possible future improvement.

## Possible future improvements

- Swap the hand-rolled pattern rules for `zxcvbn` for more sophisticated dictionary-based guessing resistance.
- Add a `--batch` mode to audit a list of passwords from a file (e.g. for auditing a leaked credential dump in a CTF/lab context).
- Add a simple Flask web UI as an alternative front-end to the same core library.

## License

MIT — see [LICENSE](LICENSE).
