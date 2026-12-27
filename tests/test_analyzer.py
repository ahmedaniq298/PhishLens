import pytest
from phishlens.url_analyzer import analyze_url


def test_https_url():
    result = analyze_url("https://example.com")
    assert result["status"] == "LOW RISK"


def test_http_detection():
    result = analyze_url("http://example.com")
    assert "Connection does not use HTTPS" in result["findings"]


def test_ip_address():
    result = analyze_url("http://192.168.1.1")
    assert "URL uses a direct IP address" in result["findings"]


def test_suspicious_keyword():
    result = analyze_url("https://example.com/login")
    assert "Suspicious security or account-related keywords" in result["findings"]


def test_url_shortener():
    result = analyze_url("https://bit.ly")
    assert "Known URL shortener" in result["findings"]


def test_empty_url():
    result = analyze_url("")
    assert result["status"] == "INVALID"


def test_malformed_url():
    result = analyze_url("http://")
    assert result["status"] == "INVALID"


def test_non_standard_port():
    result = analyze_url("https://example.com:8443")
    assert "URL uses a non-standard port" in result["findings"]


def test_default_https_port_is_not_flagged():
    result = analyze_url("https://example.com:443")
    assert "URL uses a non-standard port" not in result["findings"]


def test_punycode_domain():
    result = analyze_url("https://xn--e1afmkfd.example")
    assert "Punycode domain detected" in result["findings"]


def test_unicode_domain():
    result = analyze_url("https://пример.example")
    assert "Unicode characters in domain" in result["findings"]


def test_shortener_subdomain():
    result = analyze_url("https://subdomain.bit.ly")
    assert "Known URL shortener" in result["findings"]


def test_hyphen_alone_is_not_suspicious():
    result = analyze_url("https://my-example.com")
    assert "Hyphenated domain name" not in result["findings"]
    assert result["status"] == "LOW RISK"


def test_local_hostname():
    result = analyze_url("http://printer.local")
    assert "URL uses a local or reserved hostname" in result["findings"]


def test_invalid_port():
    result = analyze_url("https://example.com:99999")
    assert result["status"] == "INVALID"


def test_unsupported_scheme():
    result = analyze_url("javascript:alert(1)")
    assert result["status"] == "INVALID"


def test_whitespace_in_url():
    result = analyze_url("https://example.com/some page")
    assert result["status"] == "INVALID"


def test_url_credentials():
    result = analyze_url("https://trusted.example@evil.example/login")
    assert "URL contains an @ symbol" in result["findings"]
