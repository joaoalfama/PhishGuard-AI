
from backend.app.content_analyzer import analyze_content


def test_normal_email():
    result = analyze_content(
        "Hello, I hope you are having a good day."
    )

    assert result["suspicious"] is False
    assert result["detected_patterns"] == []


def test_urgency_detection():
    result = analyze_content(
        "You must act now to protect your account."
    )

    assert result["suspicious"] is True
    assert any(
        item["category"] == "Urgency"
        for item in result["detected_patterns"]
    )


def test_credential_request_detection():
    result = analyze_content(
        "Please confirm your password immediately."
    )

    assert any(
        item["category"] == "Credential requests"
        for item in result["detected_patterns"]
    )


def test_account_threat_detection():
    result = analyze_content(
        "Your account will be suspended."
    )

    assert any(
        item["category"] == "Account threats"
        for item in result["detected_patterns"]
    )


def test_suspicious_offer_detection():
    result = analyze_content(
        "Claim your free gift today!"
    )

    assert any(
        item["category"] == "Suspicious Offers"
        for item in result["detected_patterns"]
    )


def test_prize_scam_detection():
    result = analyze_content(
        "Congratulations, you have won a prize!"
    )

    assert any(
        item["category"] == "Prize Scams"
        for item in result["detected_patterns"]
    )


def test_financial_scam_detection():
    result = analyze_content(
        "Pay a small release fee to claim your prize."
    )

    assert any(
        item["category"] == "Financial Scams"
        for item in result["detected_patterns"]
    )


def test_reward_scam_detection():
    result = analyze_content(
        "Your gift card is waiting!"
    )

    assert any(
        item["category"] == "Reward Scams"
        for item in result["detected_patterns"]
    )


def test_multiple_suspicious_categories():
    result = analyze_content(
        "Congratulations! You have won a prize. "
        "Pay a small release fee to claim your prize."
    )

    detected_categories = {
        item["category"]
        for item in result["detected_patterns"]
    }

    assert "Prize Scams" in detected_categories
    assert "Financial Scams" in detected_categories


def test_normal_promotional_email():
    result = analyze_content(
        "Our store is offering a seasonal discount "
        "on selected products this weekend."
    )

    assert result["suspicious"] is False


if __name__ == "__main__":
    print("Run these tests using pytest.")
