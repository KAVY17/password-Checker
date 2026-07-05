from password_checker.entropy import calculate_entropy


def test_empty_password_has_zero_entropy():
    result = calculate_entropy("")
    assert result.bits == 0.0


def test_longer_password_has_more_entropy():
    short_result = calculate_entropy("abc123")
    long_result = calculate_entropy("abc123defghi")
    assert long_result.bits > short_result.bits


def test_more_character_classes_increase_pool_size():
    lower_only = calculate_entropy("abcdefgh")
    mixed = calculate_entropy("aB3!defg")
    assert mixed.pool_size > lower_only.pool_size


def test_crack_time_is_nonnegative():
    result = calculate_entropy("Tr0ub4dor&3")
    assert result.seconds_to_crack >= 0
