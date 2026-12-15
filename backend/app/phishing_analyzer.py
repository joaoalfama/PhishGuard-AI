
from backend.app.email_analyzer import analyze_email
from backend.app.url_analyzer import analyze_url
from backend.app.risk_analyzer import calculate_risk
from backend.app.content_analyzer import analyze_content


def analyze_phishing_email(file_path):
    """
    Performs a complete email, URL and content analysis.
    """

    # Step 1: Extract email information
    email_data = analyze_email(file_path)

    # Step 2: Analyze URLs
    url_results = []

    for url in email_data["urls"]:
        result = analyze_url(url)
        url_results.append(result)

    # Step 3: Analyze email content
    content_results = analyze_content(email_data["body"])

    # Step 4: Calculate combined risk
    risk_assessment = calculate_risk(
        url_results,
        content_results
    )

    # Step 5: Combine all results
    analysis_result = {
        "email": email_data,
        "url_analysis": url_results,
        "content_analysis": content_results,
        "suspicious_urls": [
            result for result in url_results
            if result["suspicious"]
        ],
        "risk_assessment": risk_assessment
    }

    return analysis_result
