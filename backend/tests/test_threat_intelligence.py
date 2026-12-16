import json
import pytest

from backend.app import database


@pytest.fixture
def isolated_database(tmp_path, monkeypatch):
    """Create an isolated temporary database for each test."""
    test_db = tmp_path / "test_phishguard.db"

    monkeypatch.setattr(database, "DATABASE_PATH", test_db)
    database.initialize_database()

    return test_db


def insert_analysis(
    sender,
    risk_score,
    risk_level,
    analysis_details=None,
    analyzed_at=None
):
    """Insert a test analysis into the temporary database."""
    connection = database.get_connection()

    try:
        connection.execute(
            """
            INSERT INTO analyses (
                sender,
                subject,
                analyzed_at,
                risk_score,
                risk_level,
                detected_indicators,
                analysis_details
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                sender,
                "Test email",
                analyzed_at,
                risk_score,
                risk_level,
                json.dumps([]),
                json.dumps(analysis_details or {})
            )
        )
        connection.commit()
    finally:
        connection.close()


def test_threat_intelligence_overview_counts_risk_levels(
    isolated_database
):
    """Count HIGH, MEDIUM and LOW analyses correctly."""
    insert_analysis("high@example.com", 80, "HIGH")
    insert_analysis("medium@example.com", 30, "MEDIUM")
    insert_analysis("low@example.com", 5, "LOW")

    result = database.get_threat_intelligence_data()

    overview = result["overview"]

    assert overview["total_analyses"] == 3
    assert overview["high_risk_analyses"] == 1
    assert overview["medium_risk_analyses"] == 1
    assert overview["low_risk_analyses"] == 1


def test_suspicious_urls_are_aggregated(isolated_database):
    """Aggregate repeated suspicious URLs correctly."""
    url = "http://192.0.2.10/login"

    insert_analysis(
        "first@example.com",
        80,
        "HIGH",
        {
            "url_analysis": [
                {
                    "url": url,
                    "suspicious": True,
                    "indicators": ["IP address used instead of domain"]
                }
            ]
        }
    )

    insert_analysis(
        "second@example.com",
        70,
        "HIGH",
        {
            "url_analysis": [
                {
                    "url": url,
                    "suspicious": True,
                    "indicators": ["Insecure HTTP connection"]
                }
            ]
        }
    )

    result = database.get_threat_intelligence_data()

    suspicious_urls = result["suspicious_urls"]

    assert len(suspicious_urls) == 1
    assert suspicious_urls[0]["url"] == "Suspicious URL #1"
    assert suspicious_urls[0]["occurrences"] == 2
    assert len(suspicious_urls[0]["indicators"]) == 2


def test_sender_intelligence_aggregates_history(isolated_database):
    """Aggregate sender activity and risk history."""
    insert_analysis(
        "recurring@example.com",
        80,
        "HIGH",
        analyzed_at="2026-12-08 10:00:00"
    )

    insert_analysis(
        "recurring@example.com",
        10,
        "LOW",
        analyzed_at="2026-12-09 10:00:00"
    )

    result = database.get_threat_intelligence_data()

    senders = result["sender_intelligence"]

    assert len(senders) == 1
    assert senders[0]["sender"] == "Sender #1"
    assert "recurring@example.com" not in json.dumps(result)
    assert senders[0]["total_analyses"] == 2
    assert senders[0]["high_risk_analyses"] == 1
    assert senders[0]["latest_risk_level"] == "LOW"


def test_threat_activity_contains_last_14_days(isolated_database):
    """Return 14 consecutive days, including days without activity."""
    result = database.get_threat_intelligence_data()

    activity = result["threat_activity"]

    assert len(activity) == 14

    for day in activity:
        assert "date" in day
        assert "total_analyses" in day
        assert "low_risk" in day
        assert "medium_risk" in day
        assert "high_risk" in day


def test_empty_database_returns_zero_metrics(isolated_database):
    """Return empty results and zero metrics for an empty database."""
    result = database.get_threat_intelligence_data()

    overview = result["overview"]

    assert overview["total_analyses"] == 0
    assert overview["high_risk_analyses"] == 0
    assert overview["medium_risk_analyses"] == 0
    assert overview["low_risk_analyses"] == 0

    assert result["suspicious_urls"] == []
    assert result["sender_intelligence"] == []
    assert len(result["threat_activity"]) == 14


def test_analysis_history_anonymizes_sensitive_data(isolated_database):
    """Ensure history responses do not expose original email data."""
    connection = database.get_connection()

    try:
        connection.execute(
            """
            INSERT INTO analyses (
                sender,
                subject,
                analyzed_at,
                risk_score,
                risk_level,
                detected_indicators,
                analysis_details
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "private-sender@example.test",
                "Confidential payment update",
                "2026-12-16 12:00:00",
                65,
                "HIGH",
                json.dumps([
                    {
                        "indicator": "Insecure HTTP connection",
                        "points": 15,
                        "url": "http://192.0.2.10/login"
                    }
                ]),
                json.dumps({})
            )
        )
        connection.commit()

    finally:
        connection.close()

    # Search must still work with the original sender and subject.
    sender_results = database.get_analysis_history(
        search="private-sender@example.test"
    )

    subject_results = database.get_analysis_history(
        search="Confidential payment update"
    )

    assert len(sender_results) == 1
    assert len(subject_results) == 1

    record = sender_results[0]

    assert record["sender"] == "Anonymous sender"
    assert record["subject"] == f"Analysis #{record['id']}"

    assert record["detected_indicators"] == [
        {
            "indicator": "Insecure HTTP connection",
            "points": 15
        }
    ]

    public_response = json.dumps(record)

    assert "private-sender@example.test" not in public_response
    assert "Confidential payment update" not in public_response
    assert "http://192.0.2.10/login" not in public_response
