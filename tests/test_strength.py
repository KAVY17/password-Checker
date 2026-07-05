from password_checker.strength import check_password, overall_severity, Severity


def test_short_password_is_critical():
    findings = check_password("abc")
    assert overall_severity(findings) == Severity.CRITICAL


def test_common_password_flagged():
    findings = check_password("password1")
    rules_triggered = {f.rule for f in findings}
    assert "common_password" in rules_triggered


def test_keyboard_walk_flagged():
    findings = check_password("Qwerty123456")
    rules_triggered = {f.rule for f in findings}
    assert "keyboard_walk" in rules_triggered


def test_sequential_chars_flagged():
    findings = check_password("myAbcd9!xyz")
    rules_triggered = {f.rule for f in findings}
    assert "sequential_chars" in rules_triggered


def test_repeated_chars_flagged():
    findings = check_password("Passsssword1!")
    rules_triggered = {f.rule for f in findings}
    assert "repeated_chars" in rules_triggered


def test_strong_random_password_is_ok():
    # A password with no dictionary words, no patterns, good length/mix.
    findings = check_password("xT9!kLp2#vQz")
    assert overall_severity(findings) == Severity.OK


def test_single_character_class_is_critical():
    findings = check_password("aaaaaaaaaaaa")
    rules_triggered = {f.rule for f in findings}
    assert "character_diversity" in rules_triggered
    assert "repeated_chars" in rules_triggered
