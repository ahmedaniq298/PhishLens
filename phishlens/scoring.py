RISK_WEIGHTS = {
    "URL uses a direct IP address": 25,
    "URL contains an @ symbol": 25,
    "Unicode characters in domain": 20,
    "Connection does not use HTTPS": 10,
    "Suspicious security or account-related keywords": 10,
    "Known URL shortener": 10,
    "Excessive subdomain depth": 10,
    "Hyphenated domain name": 5,
}


def calculate_risk(findings):
    score = sum(
        RISK_WEIGHTS.get(finding, 0)
        for finding in set(findings)
    )

    score = min(score, 100)

    if score >= 50:
        status = "HIGH RISK"
    elif score >= 25:
        status = "MEDIUM RISK"
    else:
        status = "LOW RISK"

    return {
        "risk_score": score,
        "status": status
    }
