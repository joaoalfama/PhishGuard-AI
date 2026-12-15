
import re


SUSPICIOUS_PATTERNS = {
    "Urgency": [
        r"\burgent\b",
        r"\bimmediately\b",
        r"\bwithin\s+\d+\s+hours?\b",
        r"\bact\s+now\b",
    ],

    "Account threats": [
        r"\baccount\s+(?:will\s+be\s+)?suspended\b",
        r"\baccount\s+will\s+be\s+closed\b",
        r"\baccount\s+restricted\b",
        r"\baccount\s+(?:may|might|could)\s+be\s+(?:suspended|closed|restricted)\b",
        r"\bavoid\s+(?:your\s+)?(?:account\s+)?suspension\b",
        r"\bavoid\s+having\s+your\s+account\s+suspended\b",
        r"\baccount\s+(?:will\s+be\s+)?(?:terminated|disabled)\b",
    ],

    "Credential requests": [
        r"\bverify\s+your\s+account\b",
        r"\bconfirm\s+your\s+password\b",
        r"\benter\s+your\s+credentials\b",
        r"\breset\s+your\s+password\b",
    ],

    "Suspicious Offers": [
        r"\bclaim\s+your\s+free\s+(?:gift|prize|reward|iphone|phone)\b",
        r"\bfree\s+(?:iphone|smartphone|gift\s+card)\s+(?:waiting|available|for\s+you)\b",
        r"\bexclusive\s+offer\s+just\s+for\s+you\b",
        r"\btoo\s+good\s+to\s+be\s+true\b",
        r"\bclaim\s+your\s+special\s+offer\b",
    ],

    "Prize Scams": [
        r"\byou\s+have\s+won\s+(?:a|an|the)\s+(?:prize|lottery|competition|sweepstakes)\b",
        r"\bcongratulations[,!]?\s+you(?:'ve|\s+have)\s+been\s+selected\b",
        r"\byou\s+are\s+the\s+(?:lucky\s+)?winner\b",
        r"\bclaim\s+your\s+unclaimed\s+prize\b",
        r"\bclaim\s+your\s+lottery\s+winnings\b",
    ],

    "Financial Scams": [
        r"\bpay\s+(?:a\s+)?(?:small\s+)?(?:release|processing|delivery)\s+fee\b",
        r"\bpayment\s+required\s+to\s+(?:claim|release)\s+your\s+(?:prize|reward|gift)\b",
        r"\bpay\s+to\s+receive\s+your\s+(?:prize|reward|winnings)\b",
        r"\bclaim\s+your\s+refund\s+by\s+(?:paying|making\s+a\s+payment)\b",
        r"\bwire\s+transfer\s+required\b",
    ],

    "Reward Scams": [
        r"\bclaim\s+your\s+(?:bonus|gift\s+card|reward)\b",
        r"\byour\s+(?:bonus|reward|gift\s+card)\s+is\s+waiting\b",
        r"\bunclaimed\s+(?:bonus|reward|gift\s+card)\b",
        r"\byou(?:'ve|\s+have)\s+received\s+a\s+(?:bonus|gift\s+card|reward)\b",
        r"\bredeem\s+your\s+free\s+gift\b",
    ],
}


def analyze_content(body):
    """
    Identifies potentially suspicious language in email content.
    """

    detected_patterns = []

    text = body.lower()

    for category, patterns in SUSPICIOUS_PATTERNS.items():
        for pattern in patterns:

            if re.search(pattern, text):
                detected_patterns.append({
                    "category": category,
                    "pattern": pattern
                })

    return {
        "detected_patterns": detected_patterns,
        "suspicious": len(detected_patterns) > 0
    }
