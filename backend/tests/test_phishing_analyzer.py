
from backend.app.phishing_analyzer import analyze_phishing_email


def test_phishing_analyzer():

    result = analyze_phishing_email(
        "backend/tests/sample_email.eml"
    )

    assert "email" in result
    assert "url_analysis" in result
    assert "content_analysis" in result
    assert "suspicious_urls" in result
    assert "risk_assessment" in result

    assert result["content_analysis"]["suspicious"] is False

    assert result["risk_assessment"]["risk_score"] == 0
    assert result["risk_assessment"]["risk_level"] == "LOW"

    print("Legitimate email analysis test passed!")
    print("Risk assessment:", result["risk_assessment"])


if __name__ == "__main__":
    test_phishing_analyzer()
