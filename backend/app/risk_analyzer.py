
INDICATOR_SCORES = {
    "IP address used instead of domain": 30,
    "Insecure HTTP connection": 15,
    "URL shortener detected": 10,
    "Punycode domain detected": 25,

    "Urgency": 10,
    "Account threats": 20,
    "Credential requests": 25,

    "Suspicious Offers": 10,
    "Prize Scams": 15,
    "Financial Scams": 25,
    "Reward Scams": 15,
}

HISTORY_INDICATOR = "Sender history: previous HIGH-risk analyses"


def calculate_base_score(detected_indicators):
    """
    Calculates intrinsic email risk, excluding sender reputation.
    """

    return sum(
        int(item.get("points", 0))
        for item in detected_indicators
        if item.get("indicator") != HISTORY_INDICATOR
    )


def calculate_risk(url_results, content_results=None, sender_history=None):
    """
    Calculates email risk using:
    - Intrinsic URL and content indicators
    - Previous sender history
    """

    base_score = 0
    detected_indicators = []

    # Analyze URL indicators
    for result in url_results:
        for indicator in result["indicators"]:

            points = INDICATOR_SCORES.get(indicator, 0)

            if points > 0:
                base_score += points

                detected_indicators.append({
                    "indicator": indicator,
                    "points": points,
                    "url": result["url"]
                })

    # Analyze email content indicators
    detected_categories = set()

    if content_results:
        for item in content_results["detected_patterns"]:

            category = item["category"]

            if category in detected_categories:
                continue

            detected_categories.add(category)

            points = INDICATOR_SCORES.get(category, 0)

            if points > 0:
                base_score += points

                detected_indicators.append({
                    "indicator": category,
                    "points": points
                })

    # Analyze sender history using intrinsic risk only
    previous_high_analyses = 0

    if sender_history:
        for analysis in sender_history:

            previous_indicators = analysis.get(
                "detected_indicators", []
            )

            previous_base_score = calculate_base_score(
                previous_indicators
            )

            if previous_base_score >= 50:
                previous_high_analyses += 1

    # Calculate reputation contribution
    if previous_high_analyses >= 2:
        reputation_points = 20
    elif previous_high_analyses == 1:
        reputation_points = 10
    else:
        reputation_points = 0

    if reputation_points > 0:
        detected_indicators.append({
            "indicator": HISTORY_INDICATOR,
            "points": reputation_points,
            "previous_high_analyses": previous_high_analyses
        })

    # Calculate final score
    final_score = min(
        base_score + reputation_points,
        100
    )

    # Determine final risk level
    if final_score >= 50:
        risk_level = "HIGH"
    elif final_score >= 20:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return {
        "base_score": min(base_score, 100),
        "reputation_points": reputation_points,
        "risk_score": final_score,
        "risk_level": risk_level,
        "detected_indicators": detected_indicators
    }
