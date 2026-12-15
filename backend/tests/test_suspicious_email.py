
from backend.app.phishing_analyzer import analyze_phishing_email


def test_suspicious_email():

    result = analyze_phishing_email(
        "backend/tests/suspicious_email.eml"
    )

    risk = result["risk_assessment"]

    assert risk["risk_score"] == 100
    assert risk["risk_level"] == "HIGH"

    print("Suspicious email test passed!")
    print("Risk assessment:", risk)


if __name__ == "__main__":
    test_suspicious_email()
