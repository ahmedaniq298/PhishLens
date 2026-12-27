import ipaddress
import re
from urllib.parse import unquote, urlparse

from phishlens.scoring import calculate_risk


SUSPICIOUS_KEYWORDS = {
    "login", "verify", "account", "update",
    "secure", "password", "banking", "signin",
    "confirm", "wallet", "suspended",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co",
    "is.gd", "cutt.ly", "rb.gy",
}


def invalid_result(url, reason):
    return {
        "url": url,
        "risk_score": 0,
        "findings": [reason],
        "status": "INVALID",
    }


def analyze_url(url):
    findings = []

    if not isinstance(url, str) or not url.strip():
        return invalid_result(url, "Invalid or empty URL")

    url = url.strip()

    if any(ord(char) < 32 or ord(char) == 127 for char in url):
        return invalid_result(url, "Control characters detected")

    if len(url) > 2048:
        return invalid_result(url, "URL exceeds maximum supported length")

    if any(char.isspace() for char in url) or "\\" in url:
        return invalid_result(url, "Whitespace or backslash detected in URL")

    candidate = url if "://" in url else "https://" + url

    try:
        parsed = urlparse(candidate)

        if parsed.scheme.lower() not in ("http", "https"):
            return invalid_result(url, "Unsupported URL scheme")

        if not parsed.hostname:
            return invalid_result(url, "Malformed or invalid URL")

        host = parsed.hostname.rstrip(".").lower()

        if not host:
            return invalid_result(url, "Malformed or invalid hostname")

        # Accessing .port validates malformed and out-of-range ports.
        port = parsed.port

        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            findings.append("URL contains an @ symbol")

        is_ip = False
        try:
            ipaddress.ip_address(host)
            is_ip = True
            findings.append("URL uses a direct IP address")
            host_ascii = host
        except ValueError:
            host_ascii = host.encode("idna").decode("ascii").lower()

            labels = host_ascii.split(".")
            if (
                len(host_ascii) > 253
                or any(
                    not label
                    or len(label) > 63
                    or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
                    for label in labels
                )
            ):
                return invalid_result(url, "Malformed or invalid hostname")

        if any(ord(char) > 127 for char in host):
            findings.append("Unicode characters in domain")

        if any(label.startswith("xn--") for label in host_ascii.split(".")):
            findings.append("Punycode domain detected")

        if not is_ip and len(host_ascii.split(".")) > 4:
            findings.append("Excessive subdomain depth")

        if any(
            host_ascii == shortener or host_ascii.endswith("." + shortener)
            for shortener in SHORTENERS
        ):
            findings.append("Known URL shortener")

        if parsed.scheme.lower() == "http":
            findings.append("Connection does not use HTTPS")

        if port is not None:
            standard_port = 443 if parsed.scheme.lower() == "https" else 80
            if port != standard_port:
                findings.append("URL uses a non-standard port")

        if host_ascii == "localhost" or host_ascii.endswith(
            (".localhost", ".local", ".internal")
        ):
            findings.append("URL uses a local or reserved hostname")

        decoded = unquote(
            parsed.path + "?" + parsed.query + "#" + parsed.fragment
        ).lower()

        if any(keyword in decoded for keyword in SUSPICIOUS_KEYWORDS):
            findings.append(
                "Suspicious security or account-related keywords"
            )

        risk = calculate_risk(findings)

        return {
            "url": url,
            "hostname": host_ascii,
            "risk_score": risk["risk_score"],
            "findings": findings,
            "status": risk["status"],
        }

    except (ValueError, UnicodeError):
        return invalid_result(url, "Malformed or invalid URL")
