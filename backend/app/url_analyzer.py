
import ipaddress
from urllib.parse import urlsplit


SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "rebrand.ly",
}


def analyze_url(url):
    """
    Analyzes a URL and identifies potentially suspicious indicators.
    """

    parsed_url = urlsplit(url)
    hostname = parsed_url.hostname

    indicators = []

    if not hostname:
        return {
            "url": url,
            "valid": False,
            "indicators": indicators,
            "suspicious": False
        }

    hostname = hostname.lower()

    # Check if the hostname is an IP address
    try:
        ipaddress.ip_address(hostname)
        indicators.append("IP address used instead of domain")
    except ValueError:
        pass

    # Check for HTTP instead of HTTPS
    if parsed_url.scheme.lower() == "http":
        indicators.append("Insecure HTTP connection")

    # Check for URL shorteners
    if hostname in SHORTENER_DOMAINS:
        indicators.append("URL shortener detected")

    # Check for punycode domains
    if any(label.startswith("xn--") for label in hostname.split(".")):
        indicators.append("Punycode domain detected")

    return {
        "url": url,
        "valid": parsed_url.scheme.lower() in ("http", "https"),
        "hostname": hostname,
        "indicators": indicators,
        "suspicious": len(indicators) > 0
    }
