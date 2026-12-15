
from backend.app.email_analyzer import analyze_email


def test_analyze_email():
    email_data = analyze_email("backend/tests/sample_email.eml")

    assert email_data["sender"] == "contact@example.com"
    assert email_data["recipient"] == "user@example.com"
    assert email_data["subject"] == "Meeting Confirmation"
    assert email_data["date"] == "Wed, 25 Nov 2026 10:00:00 +0000"
    assert "confirms our meeting" in email_data["body"]
    assert email_data["urls"] == []

    print("Email body extracted successfully!")
    print("Email analysis test passed!")
    print("URL extraction test passed!")


if __name__ == "__main__":
    test_analyze_email()
