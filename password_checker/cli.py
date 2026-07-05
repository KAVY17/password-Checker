"""
cli.py
~~~~~~

Command-line interface. Ties together strength.py, entropy.py, and
breach_check.py into one readable report.

Usage:
    python -m password_checker.cli
    python -m password_checker.cli --no-breach-check
    python -m password_checker.cli --password "hunter2"   (not recommended --
                                                             prefer the hidden prompt)
"""

import argparse
import getpass
import sys

from password_checker.strength import check_password, overall_severity, Severity
from password_checker.entropy import calculate_entropy
from password_checker.breach_check import check_password_breach

# ANSI colors -- kept minimal and dependency-free so the tool runs
# anywhere Python runs, no pip install required for the core experience.
RED = "\033[91m"
YELLOW = "\033[93m"
GREEN = "\033[92m"
BOLD = "\033[1m"
RESET = "\033[0m"

SEVERITY_COLOR = {
    Severity.OK: GREEN,
    Severity.WARNING: YELLOW,
    Severity.CRITICAL: RED,
}

SEVERITY_LABEL = {
    Severity.OK: "OK",
    Severity.WARNING: "WARN",
    Severity.CRITICAL: "FAIL",
}


def _print_header(text: str) -> None:
    print(f"\n{BOLD}{text}{RESET}")
    print("-" * len(text))


def _print_findings(findings) -> None:
    for f in findings:
        color = SEVERITY_COLOR[f.severity]
        label = SEVERITY_LABEL[f.severity]
        print(f"  [{color}{label}{RESET}] {f.message}")


def run_report(password: str, do_breach_check: bool = True) -> int:
    """
    Run the full report for `password` and print it.
    Returns an exit code: 0 = strong / clean, 1 = weak or breached.
    """
    findings = check_password(password)
    strength_severity = overall_severity(findings)
    entropy_result = calculate_entropy(password)

    _print_header("Strength Analysis")
    _print_findings(findings)

    _print_header("Entropy Estimate")
    print(f"  Estimated entropy : {entropy_result.bits} bits")
    print(f"  Character pool    : {entropy_result.pool_size} possible characters")
    print(f"  Est. crack time   : {entropy_result.human_time} (offline attack, fast hash)")

    breach_result = None
    if do_breach_check:
        _print_header("Breach Check (HaveIBeenPwned)")
        breach_result = check_password_breach(password)
        if not breach_result.checked:
            print(f"  [{YELLOW}WARN{RESET}] Could not reach HIBP API ({breach_result.error}).")
        elif breach_result.is_pwned:
            print(
                f"  [{RED}FAIL{RESET}] Found in {breach_result.times_seen:,} previous breaches. "
                f"Do not use this password anywhere."
            )
        else:
            print(f"  [{GREEN}OK{RESET}] Not found in any known breach.")

    _print_header("Verdict")
    is_breached = breach_result is not None and breach_result.checked and breach_result.is_pwned
    if strength_severity == Severity.CRITICAL or is_breached:
        print(f"  {RED}{BOLD}WEAK -- do not use this password.{RESET}\n")
        return 1
    elif strength_severity == Severity.WARNING:
        print(f"  {YELLOW}{BOLD}ACCEPTABLE -- could be stronger.{RESET}\n")
        return 0
    else:
        print(f"  {GREEN}{BOLD}STRONG.{RESET}\n")
        return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="password-checker",
        description="Check a password's strength, entropy, and breach exposure.",
    )
    parser.add_argument(
        "--password",
        help="Password to check (NOT recommended: visible in shell history). "
             "Omit this flag to be prompted securely instead.",
    )
    parser.add_argument(
        "--no-breach-check",
        action="store_true",
        help="Skip the HaveIBeenPwned network lookup (fully offline mode).",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    password = args.password or getpass.getpass("Enter password to check (input hidden): ")
    if not password:
        print("No password entered.", file=sys.stderr)
        return 2

    return run_report(password, do_breach_check=not args.no_breach_check)


if __name__ == "__main__":
    sys.exit(main())
