
from backend.app.url_analyzer import analyze_url


def test_url_analyzer():

    # Test 1: Normal HTTPS URL
    result = analyze_url("https://example.com")

    assert result["valid"] is True
    assert result["suspicious"] is False

    # Test 2: IP address
    result = analyze_url("http://192.168.1.1/login")

    assert result["suspicious"] is True
    assert "IP address used instead of domain" in result["indicators"]

    # Test 3: URL shortener
    result = analyze_url("https://bit.ly/example")

    assert "URL shortener detected" in result["indicators"]

    # Test 4: HTTP connection
    result = analyze_url("http://example.com")

    assert "Insecure HTTP connection" in result["indicators"]

    # Test 5: Punycode domain
    result = analyze_url("https://xn--e1afmkfd.xn--p1ai")

    assert "Punycode domain detected" in result["indicators"]

    print("All URL analyzer tests passed!")


if __name__ == "__main__":
    test_url_analyzer()
