import hashlib
from unittest.mock import patch, MagicMock

from password_checker.breach_check import check_password_breach


def _fake_response_for(password: str, count: int = 42) -> str:
    """Build a fake HIBP-style response body that contains this password's suffix."""
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    suffix = sha1[5:]
    return f"{suffix}:{count}\nAAAA1111111111111111111111111111111:1\n"


@patch("password_checker.breach_check.requests.get")
def test_pwned_password_is_detected(mock_get):
    password = "password123"
    mock_get.return_value = MagicMock(
        status_code=200,
        text=_fake_response_for(password, count=99),
    )
    mock_get.return_value.raise_for_status = MagicMock()

    result = check_password_breach(password)

    assert result.checked is True
    assert result.is_pwned is True
    assert result.times_seen == 99


@patch("password_checker.breach_check.requests.get")
def test_clean_password_is_not_flagged(mock_get):
    mock_get.return_value = MagicMock(
        status_code=200,
        text="AAAA1111111111111111111111111111111:1\nBBBB2222222222222222222222222222222:2\n",
    )
    mock_get.return_value.raise_for_status = MagicMock()

    result = check_password_breach("xT9!kLp2#vQzUniqueEnough")

    assert result.checked is True
    assert result.is_pwned is False


@patch("password_checker.breach_check.requests.get")
def test_network_failure_is_handled_gracefully(mock_get):
    import requests
    mock_get.side_effect = requests.ConnectionError("no network")

    result = check_password_breach("anything")

    assert result.checked is False
    assert result.error is not None


def test_full_password_never_sent_only_prefix(mock_get=None):
    """
    Sanity check on the k-anonymity contract: only a 5-char SHA-1 prefix
    should ever be sent as part of the request, never the full hash.
    """
    with patch("password_checker.breach_check.requests.get") as mock_get:
        mock_get.return_value = MagicMock(status_code=200, text="")
        mock_get.return_value.raise_for_status = MagicMock()

        check_password_breach("some-secret-password")

        called_url = mock_get.call_args[0][0]
        sha1 = hashlib.sha1(b"some-secret-password").hexdigest().upper()
        assert sha1[:5] in called_url
        assert sha1[5:] not in called_url
