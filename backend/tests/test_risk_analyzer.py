
from backend.app.risk_analyzer import calculate_risk


def test_risk_analyzer():

    # Test 1: No suspicious indicators
    result = calculate_risk([])

    assert result["risk_score"] == 0
    assert result["base_score"] == 0
    assert result["reputation_points"] == 0
    assert result["risk_level"] == "LOW"

    # Test 2: URL with HTTP
    url_results = [
        {
            "url": "http://example.com",
            "indicators": ["Insecure HTTP connection"]
        }
    ]

    result = calculate_risk(url_results)

    assert result["risk_score"] == 15
    assert result["base_score"] == 15
    assert result["reputation_points"] == 0
    assert result["risk_level"] == "LOW"

    # Test 3: Content urgency
    content_results = {
        "detected_patterns": [
            {"category": "Urgency"}
        ]
    }

    result = calculate_risk([], content_results)

    assert result["risk_score"] == 10
    assert result["base_score"] == 10
    assert result["risk_level"] == "LOW"

    # Test 4: Combined URL and content indicators
    url_results = [
        {
            "url": "http://192.168.1.1/login",
            "indicators": [
                "IP address used instead of domain",
                "Insecure HTTP connection"
            ]
        }
    ]

    content_results = {
        "detected_patterns": [
            {"category": "Account threats"},
            {"category": "Credential requests"}
        ]
    }

    result = calculate_risk(url_results, content_results)

    assert result["base_score"] == 90
    assert result["reputation_points"] == 0
    assert result["risk_score"] == 90
    assert result["risk_level"] == "HIGH"

    # Test 5: Score cannot exceed 100
    result = calculate_risk(
        [
            {
                "url": "http://192.168.1.1",
                "indicators": [
                    "IP address used instead of domain",
                    "Insecure HTTP connection"
                ]
            },
            {
                "url": "http://192.168.1.2",
                "indicators": [
                    "IP address used instead of domain",
                    "Insecure HTTP connection"
                ]
            }
        ],
        {
            "detected_patterns": [
                {"category": "Account threats"},
                {"category": "Credential requests"}
            ]
        }
    )

    assert result["risk_score"] == 100
    assert result["risk_level"] == "HIGH"


def test_sender_reputation_adds_10_points():

    history = [
        {
            "risk_level": "HIGH",
            "detected_indicators": [
                {"indicator": "Credential requests", "points": 25},
                {"indicator": "Prize Scams", "points": 15},
                {"indicator": "Urgency", "points": 10}
            ]
        }
    ]

    result = calculate_risk([], sender_history=history)

    assert result["base_score"] == 0
    assert result["reputation_points"] == 10
    assert result["risk_score"] == 10
    assert result["risk_level"] == "LOW"


def test_sender_reputation_adds_20_points():

    history = [
        {
            "risk_level": "HIGH",
            "detected_indicators": [
                {"indicator": "Credential requests", "points": 25},
                {"indicator": "Prize Scams", "points": 15},
                {"indicator": "Urgency", "points": 10}
            ]
        },
        {
            "risk_level": "HIGH",
            "detected_indicators": [
                {"indicator": "Credential requests", "points": 25},
                {"indicator": "Prize Scams", "points": 15},
                {"indicator": "Urgency", "points": 10}
            ]
        }
    ]

    result = calculate_risk([], sender_history=history)

    assert result["base_score"] == 0
    assert result["reputation_points"] == 20
    assert result["risk_score"] == 20
    assert result["risk_level"] == "MEDIUM"


def test_sender_history_does_not_create_artificial_high_risk():

    history = [
        {
            "risk_level": "HIGH",
            "detected_indicators": [
                {"indicator": "Credential requests", "points": 25},
                {"indicator": "Sender history: previous HIGH-risk analyses", "points": 20}
            ]
        }
    ]

    result = calculate_risk([], sender_history=history)

    assert result["base_score"] == 0
    assert result["reputation_points"] == 0
    assert result["risk_score"] == 0
    assert result["risk_level"] == "LOW"


def test_reputation_score_cannot_exceed_100():

    url_results = [
        {
            "url": "http://192.168.1.1",
            "indicators": [
                "IP address used instead of domain",
                "Insecure HTTP connection"
            ]
        },
        {
            "url": "http://192.168.1.2",
            "indicators": [
                "IP address used instead of domain",
                "Insecure HTTP connection"
            ]
        }
    ]

    
    history = [
        {
            "risk_level": "HIGH",
            "detected_indicators": [
                {"indicator": "Credential requests", "points": 25},
                {"indicator": "Prize Scams", "points": 15},
                {"indicator": "Urgency", "points": 10}
            ]
        },
        {
            "risk_level": "HIGH",
            "detected_indicators": [
                {"indicator": "Credential requests", "points": 25},
                {"indicator": "Prize Scams", "points": 15},
                {"indicator": "Urgency", "points": 10}
            ]
        }
    ]

    result = calculate_risk(url_results, sender_history=history)

    assert result["base_score"] == 90
    assert result["reputation_points"] == 20
    assert result["risk_score"] == 100
    assert result["risk_level"] == "HIGH"


if __name__ == "__main__":
    test_risk_analyzer()
    print("All risk analyzer tests passed!")
