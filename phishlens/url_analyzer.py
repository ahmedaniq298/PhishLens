from phishlens.scoring import calculate_risk
from phishlens.scoring import calculate_risk
from phishlens.scoring import calculate_risk
import re
import ipaddress
from urllib.parse import urlparse, unquote

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "account", "update",
    "secure", "password", "banking", "signin",
    "confirm", "wallet", "suspended"
]

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co",
    "is.gd", "cutt.ly", "rb.gy"
}


def analyze_url(url):
    findings = []

    if not isinstance(url, str) or not url.strip():
        return {
            "url": url,
            "risk_score": 0,
            "findings": ["Invalid or empty URL"],
            "status": "INVALID"
        }

    url = url.strip()

    if any(ord(char) < 32 or ord(char) == 127 for char in url):
        return {
            "url": url,
            "risk_score": 0,
            "findings": ["Control characters detected"],
            "status": "INVALID"
        }

    if len(url) > 2048:
        return {
            "url": url,
            "risk_score": 0,
            "findings": ["URL exceeds maximum supported length"],
            "status": "INVALID"
        }

    candidate = url if "://" in url else "https://" + url

    try:
        parsed = urlparse(candidate)

        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("Invalid URL")

        host = parsed.hostname
        host_ascii = host.encode("idna").decode("ascii")
        decoded = unquote(url).lower()

        try:
            ipaddress.ip_address(host_ascii)
            findings.append("URL uses a direct IP address")
        except ValueError:
            pass

        if parsed.scheme == "http":
            findings.append("Connection does not use HTTPS")

        if "@" in parsed.netloc:
            findings.append("URL contains an @ symbol")

        if any(ord(c) > 127 for c in host):
            findings.append("Unicode characters in domain")

        if len(host_ascii.split(".")) > 4:
            findings.append("Excessive subdomain depth")

        if host_ascii.lower() in SHORTENERS:
            findings.append("Known URL shortener")

        if any(keyword in decoded for keyword in SUSPICIOUS_KEYWORDS):
            findings.append("Suspicious security or account-related keywords")

        if "-" in host_ascii:
            findings.append("Hyphenated domain name")

        risk = calculate_risk(findings)

        return {
            "url": url,
            "hostname": host_ascii,
            "risk_score": risk["risk_score"],
            "findings": findings,
            "status": risk["status"]
        }

    except (ValueError, UnicodeError):
        return {
            "url": url,
            "risk_score": 0,
            "findings": ["Malformed or invalid URL"],
            "status": "INVALID"
        }
