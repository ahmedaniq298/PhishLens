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
