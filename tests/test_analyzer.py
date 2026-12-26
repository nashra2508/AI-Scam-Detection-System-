from analyzer import (
    detect_keyword_flags,
    detect_link_flags,
    calculate_rule_score
)


def test_otp_detection():
    flags = detect_keyword_flags(
        "Please share your OTP immediately."
    )

    assert len(flags) > 0


def test_password_detection():
    flags = detect_keyword_flags(
        "Please share your password."
    )

    assert len(flags) > 0


def test_urgent_message_detection():
    flags = detect_keyword_flags(
        "Your account will be blocked."
    )

    assert len(flags) > 0


def test_suspicious_link_detection():
    flags = detect_link_flags(
        "Click here: http://example.com"
    )

    assert len(flags) > 0


def test_rule_score():
    flags = [
        {"risk": 35},
        {"risk": 20}
    ]

    assert calculate_rule_score(flags) == 55


def test_no_flags():
    assert calculate_rule_score([]) == 0