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

# Email investigation indicators
RISK_WEIGHTS.update({
    "Missing or malformed sender address": 15,
    "Reply-To domain differs from sender domain": 20,
    "Invisible or formatting Unicode character detected": 5,
    "Mixed writing systems detected": 10,
    "Urgency or social-engineering language detected": 10,
    "Request for OTP or verification code detected": 25,
    "Suspicious URL found in email": 20,
    "SPF authentication failed": 15,
    "DKIM authentication failed": 15,
    "DMARC authentication failed": 15,
    "No Authentication-Results header found": 5,
})

# Additional generic email-specific indicators
RISK_WEIGHTS.update({
    "Unusual recruitment or payment claim detected": 15,
    "Unexpected account credentials supplied in message": 20,
})


# Generic account identity mismatch; contextual evidence, not proof of phishing.
RISK_WEIGHTS.update({
    "Account address domain differs from sender domain": 20,
    "Return-Path domain differs from sender domain": 20,
})


def calculate_email_risk(sender_findings, content_findings):
    """Score sender evidence and message-content evidence separately."""

    def stage_score(items):
        return min(
            sum(RISK_WEIGHTS.get(item, 0) for item in set(items)),
            100
        )

    sender_score = stage_score(sender_findings)
    content_score = stage_score(content_findings)
    combined_score = min(sender_score + content_score, 100)

    if combined_score >= 50:
        status = "HIGH RISK"
    elif combined_score >= 25:
        status = "MEDIUM RISK"
    else:
        status = "LOW RISK"

    return {
        "sender_risk_score": sender_score,
        "content_risk_score": content_score,
        "risk_score": combined_score,
        "status": status,
    }


# Additional URL indicators.
RISK_WEIGHTS.update({
    "Punycode domain detected": 20,
    "URL uses a non-standard port": 15,
    "URL uses a local or reserved hostname": 15,
})


# Additional email-link evidence.
RISK_WEIGHTS.update({
    "Displayed link text differs from actual destination": 25,
    "Obfuscated URL format detected": 15,
})
