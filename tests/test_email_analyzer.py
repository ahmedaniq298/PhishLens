from phishlens.email_analyzer import analyze_email, inspect_unicode, detect_social_engineering


def test_basic_email():
    raw = """From: Alice <alice@example.com>
To: bob@example.com
Subject: Hello
Authentication-Results: mx.example.com; spf=pass; dkim=pass; dmarc=pass

Hello Bob.
"""
    result = analyze_email(raw)

    assert result["sender"] == "Alice <alice@example.com>"
    assert result["subject"] == "Hello"
    assert result["status"] == "LOW RISK"


def test_reply_to_mismatch():
    raw = """From: Support <support@example.com>
Reply-To: attacker@other.example
Subject: Account update

Please review.
"""
    result = analyze_email(raw)

    assert "Reply-To domain differs from sender domain" in result["findings"]


def test_suspicious_url():
    raw = """From: test@example.com
Subject: Verify account

Visit https://example.com/login
"""
    result = analyze_email(raw)

    assert len(result["links"]) == 1
    assert "Suspicious URL found in email" in result["findings"]


def test_unicode_mixed_scripts():
    result = inspect_unicode("paypal pаypal")
    assert "Mixed writing systems detected" in result


def test_missing_authentication_is_limitation():
    raw = """From: test@example.com
Subject: Hello

Normal message.
"""
    result = analyze_email(raw)

    assert any("Authentication headers unavailable" in item
               for item in result["limitations"])
    assert "No Authentication-Results header found" not in result["findings"]


def test_display_style_headers():
    raw = """Security Team
From: security@example.com
To: user@example.net
Subject: Account verification required

Your account will be suspended.
"""
    result = analyze_email(raw)

    assert result["sender"] == "security@example.com"
    assert result["subject"] == "Account verification required"
    assert "Your account will be suspended." in result["body"]


def test_body_only_email():
    raw = """Hello,

Your account will be suspended. Verify immediately:
https://example.com/login

Thank you.
"""
    result = analyze_email(raw)

    assert result["sender"] == ""
    assert result["links"]
    assert any("Sender information unavailable" in item
               for item in result["limitations"])
    assert not any("Missing or malformed sender" in item
                   for item in result["findings"])
    assert not any("Authentication headers unavailable" in item
                   for item in result["findings"])


def test_gmail_copied_email_format():
    raw = """Set Up Your Apple Account for Work
Inbox
Apple Business <no-reply@apple.com>

Mon, Dec 7, 10:48 PM

to me

Welcome, Indeed Application Update Remote App Reviewer 330 USD day complete your onboarding TXT 6463194820!

Use this sign-in information to set up your Apple Account for Work.

Your Apple Account for Work:
rsad-hr@recruitment-us.business

Your temporary password:

ExampleTemporaryPassword

Learn More
Get Help
"""
    result = analyze_email(raw)

    assert result["sender"] == "Apple Business <no-reply@apple.com>"
    assert result["subject"] == "Set Up Your Apple Account for Work"
    assert "recruitment-us.business" in result["body"]
    assert result["status"] == "HIGH RISK"
    assert result["risk_score"] >= 50
    assert "Account address domain differs from sender domain" in result["findings"]
    assert "Unusual recruitment or payment claim detected" in result["findings"]
    assert "Unexpected account credentials supplied in message" in result["findings"]


def test_gmail_copy_without_authentication_can_be_low_risk():
    raw = """A normal message
Inbox
Sender <sender@example.com>

Mon, Dec 7, 10:48 PM

to me

Hello, this is a message.
"""
    result = analyze_email(raw)

    assert result["sender"] == "Sender <sender@example.com>"
    assert result["status"] == "LOW RISK"


def test_missing_sender_and_authentication_still_analyzes_body():
    raw = """Hello,

This is an ordinary message with no sender headers.
"""
    result = analyze_email(raw)

    assert result["status"] == "LOW RISK"
    assert result["sender"] == ""
    assert any("Sender information unavailable" in item for item in result["limitations"])


def test_normal_gmail_copy_without_authentication_is_low_risk():
    raw = """Your weekly newsletter
Inbox
Newsletter Team <news@example.com>

Mon, Dec 7, 10:48 PM

to me

Hello!

Here is your weekly newsletter.
Have a nice day.
"""
    result = analyze_email(raw)

    assert result["status"] == "LOW RISK"
    assert result["risk_score"] == 0
    assert any("Authentication headers unavailable" in item
               for item in result["limitations"])


def test_legitimate_apple_notification():
    raw = """Your Apple Account
Inbox
Apple <no-reply@apple.com>

Mon, Dec 7, 10:48 PM

to me

Your Apple Account information was updated.
If you made this change, no action is needed.
"""
    result = analyze_email(raw)

    assert result["status"] == "LOW RISK"
    assert "Account address domain differs from sender domain" not in result["findings"]


def test_legitimate_recruitment_email():
    raw = """Interview Invitation
Inbox
Recruitment Team <careers@example-company.com>

Mon, Dec 7, 10:48 PM

to me

Thank you for applying for our remote work position.
We would like to schedule an interview next week.
The advertised compensation is 30 USD per day.
Please reply to confirm your availability.
"""
    result = analyze_email(raw)

    assert result["status"] == "LOW RISK"
    assert "Unusual recruitment or payment claim detected" not in result["findings"]


def test_unrelated_external_contact_does_not_trigger_brand_mismatch():
    raw = """From: Apple <no-reply@apple.com>
Subject: Your Apple Account

Your account information was updated.
For questions, contact our independent support partner
at help@support.example.net.
"""
    result = analyze_email(raw)

    assert result["status"] == "LOW RISK"
    assert "Account address domain differs from sender domain" not in result["findings"]


def test_explicit_external_apple_account_address_is_flagged():
    raw = """From: Apple <no-reply@apple.com>
Subject: Set Up Your Apple Account

Your Apple Account for Work:
worker@recruitment-example.business
"""
    result = analyze_email(raw)

    assert "Account address domain differs from sender domain" in result["findings"]


def test_explicit_external_microsoft_account_address_is_flagged():
    raw = """From: Microsoft <notice@microsoft.com>
Subject: Set Up Your Microsoft Account

Your Microsoft Account:
worker@recruitment-example.business
"""
    result = analyze_email(raw)

    assert "Account address domain differs from sender domain" in result["findings"]


def test_body_unicode_is_content_evidence_only():
    raw = """From: Security Team <notice@example.com>
Subject: Routine update

Please review this message\u200b when convenient.
"""
    result = analyze_email(raw)

    assert "Invisible or formatting Unicode character detected" in result["findings"]
    assert "Invisible or formatting Unicode character detected" in result["content_findings"]
    assert "Invisible or formatting Unicode character detected" not in result["sender_findings"]
    assert result["content_risk_score"] > 0


def test_sender_unicode_is_sender_evidence_only():
    # The Cyrillic 'а' is intentionally mixed with Latin characters.
    raw = """From: Secur\u0456ty Team <notice@example.com>
Subject: Routine update

Please review this normal message.
"""
    result = analyze_email(raw)

    assert "Mixed writing systems detected" in result["findings"]
    assert "Mixed writing systems detected" in result["sender_findings"]
    assert "Mixed writing systems detected" not in result["content_findings"]
    assert result["sender_risk_score"] > 0


def test_sender_and_content_scores_are_combined():
    raw = """From: Secur\u0456ty Team <notice@example.com>
Reply-To: external@different.example
Subject: Routine update

Please review this message\u200b when convenient.
"""
    result = analyze_email(raw)

    assert result["sender_risk_score"] > 0
    assert result["content_risk_score"] > 0
    assert result["risk_score"] == min(
        result["sender_risk_score"] + result["content_risk_score"],
        100
    )


def test_legitimate_recovery_notice_is_not_flagged_for_urgency():
    raw = """From: Account Support <notice@example.org>
Subject: An account recovery request was made

An account recovery request was made for your account.
If you did not make this request, cancel account recovery immediately
to keep your account secure.
"""
    result = analyze_email(raw)

    assert "Urgency or social-engineering language detected" not in result["findings"]
    assert result["risk_score"] == 0
    assert result["status"] == "LOW RISK"


def test_urgent_word_alone_does_not_trigger_social_engineering():
    raw = """From: Operations <operations@example.org>
Subject: Urgent office announcement

This is an urgent announcement about tomorrow's office schedule.
"""
    result = analyze_email(raw)

    assert "Urgency or social-engineering language detected" not in result["findings"]


def test_pressure_combined_with_account_threat_is_flagged():
    raw = """From: Account Team <notice@example.org>
Subject: Urgent account warning

Your account will be suspended within 30 minutes.
Verify your password immediately using this link:
https://example.org/account
"""
    result = analyze_email(raw)

    assert "Urgency or social-engineering language detected" in result["findings"]


def test_pressure_combined_with_credential_request_is_flagged():
    raw = """From: Security Desk <notice@example.org>
Subject: Immediate action required

Urgent: send your password and one-time code immediately.
"""
    result = analyze_email(raw)

    assert "Urgency or social-engineering language detected" in result["findings"]


def test_invisible_unicode_is_low_weight_supporting_evidence():
    raw = """From: Updates <updates@example.org>
Subject: Routine notice

Please review this message\u200b when convenient.
"""
    result = analyze_email(raw)

    assert "Invisible or formatting Unicode character detected" in result["findings"]
    assert result["content_risk_score"] == 5
    assert result["status"] == "LOW RISK"


def test_detection_is_not_dependent_on_company_name():
    raw = """From: Example Services <notice@example.org>
Subject: Urgent account warning

Your account will be suspended within 30 minutes.
Click the link to claim your account access:
https://example.org/verify
"""
    result = analyze_email(raw)

    assert "Urgency or social-engineering language detected" in result["findings"]
    assert result["status"] in ("MEDIUM RISK", "HIGH RISK")


def test_brand_specific_scoring_rule_is_removed():
    from phishlens.scoring import RISK_WEIGHTS

    assert (
        "Brand and external account-domain mismatch indicator detected"
        not in RISK_WEIGHTS
    )

def test_gmail_markdown_table_copy_extracts_message_metadata():
    raw = """## Project Account Setup

Inbox

| ### Example Services no-reply@example.org | |
| ----------------------------------------- | - |
| Dec 7, 2026, 10:48 PM | |
| to me | [image](https://mail.example.org/blank.gif) |

| Welcome to your account setup. |
| ----------------------------- |
| Please review the information below. |
| Your temporary password: ExampleOnly123 |
"""
    result = analyze_email(raw)

    assert result["sender"] == "Example Services <no-reply@example.org>"
    assert result["recipient"].lower() == "to me"
    assert result["subject"] == "Project Account Setup"
    assert "Welcome to your account setup." in result["body"]
    assert "ExampleOnly123" in result["body"]



# PhishLens v3: context-aware social-engineering regression tests

def test_protective_password_advice_is_not_social_engineering():
    text = "Never share your password or temporary verification codes with anyone."
    assert detect_social_engineering(text) is False


def test_password_change_after_suspected_compromise_is_not_social_engineering():
    text = (
        "If you think you entered your password on a scam website, "
        "immediately change your password."
    )
    assert detect_social_engineering(text) is False


def test_urgent_credential_theft_is_detected():
    text = (
        "Urgent! Send us your password immediately "
        "to keep your account active."
    )
    assert detect_social_engineering(text) is True


def test_account_suspension_threat_is_detected():
    text = "Urgent! Your account will be suspended. Click the link immediately."
    assert detect_social_engineering(text) is True


def test_ordinary_security_education_is_not_social_engineering():
    text = "Use two-factor authentication to protect your account."
    assert detect_social_engineering(text) is False

def test_direct_otp_request_is_detected():
    result = analyze_email(
        "Please reply with your OTP to verify your account."
    )
    assert "Request for OTP or verification code detected" in result["content_findings"]
    assert result["content_risk_score"] >= 25


def test_ordinary_otp_notification_is_not_flagged():
    result = analyze_email(
        "Your OTP is 482913. It is valid for five minutes."
    )
    assert "Request for OTP or verification code detected" not in result["findings"]


def test_protective_otp_advice_is_not_flagged():
    result = analyze_email(
        "Never share your OTP or verification code with anyone."
    )
    assert "Request for OTP or verification code detected" not in result["findings"]


def test_gmail_copy_does_not_mistake_body_address_for_sender():
    from phishlens.email_analyzer import parse_email

    raw = """Welcome, Indeed Job - Remote App Reviewer 330 USD day
complete your onboarding MUST TXT 6067134978!

Use this sign-in information to set up your account.

Your account address:
kawaca-hr@indeed-us.support

Your temporary password:
[REDACTED]
"""

    parsed = parse_email(raw)
    result = analyze_email(raw)

    # The account address must not be mistaken for the sender.
    assert not parsed.get("From")
    assert result["sender"] == ""

    # The address must remain available for content analysis.
    assert "kawaca-hr@indeed-us.support" in result["body"]

    # Existing content detections must continue working.
    assert "Unusual recruitment or payment claim detected" in result["findings"]
    assert "Unexpected account credentials supplied in message" in result["findings"]

    # Missing sender metadata must not create a false sender risk.
    assert result["sender_risk_score"] == 0
    assert result["risk_score"] == 35
    assert result["status"] == "MEDIUM RISK"


def test_html_link_visible_url_mismatch_is_detected():
    raw = """From: sender@example.com
Subject: Review this link
Content-Type: text/html; charset="utf-8"

<html><body>
<a href="https://evil.example/login">https://trusted.example/account</a>
</body></html>
"""
    result = analyze_email(raw)

    assert "Displayed link text differs from actual destination" in result["findings"]
    assert any(
        "Displayed link text differs from actual destination" in link["findings"]
        for link in result["links"]
    )


def test_html_link_normal_visible_text_is_not_misclassified():
    raw = """From: sender@example.com
Subject: Newsletter
Content-Type: text/html; charset="utf-8"

<html><body><a href="https://example.com/news">Read the newsletter</a></body></html>
"""
    result = analyze_email(raw)

    assert "Displayed link text differs from actual destination" not in result["findings"]


def test_hxxps_obfuscated_url_is_normalized_and_flagged():
    result = analyze_email("Please review hxxps://example.com/login")

    assert any(link["url"] == "https://example.com/login" for link in result["links"])
    assert any(link["obfuscated"] for link in result["links"])
    assert "Obfuscated URL format detected" in result["findings"]


def test_bracket_dot_obfuscated_domain_is_normalized():
    result = analyze_email("Visit https://example[.]com/login")

    assert any(link["url"] == "https://example.com/login" for link in result["links"])
    assert "Obfuscated URL format detected" in result["findings"]


def test_email_attachment_metadata_is_reported_without_extracting_file():
    raw = (
        b"From: sender@example.com\r\n"
        b"Subject: Attached file\r\n"
        b"MIME-Version: 1.0\r\n"
        b"Content-Type: multipart/mixed; boundary=BOUNDARY\r\n"
        b"\r\n"
        b"--BOUNDARY\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\n"
        b"Please review the attached document.\r\n"
        b"--BOUNDARY\r\n"
        b"Content-Type: application/octet-stream\r\n"
        b"Content-Disposition: attachment; filename=\"report.bin\"\r\n"
        b"Content-Transfer-Encoding: base64\r\n"
        b"\r\n"
        b"SGVsbG8=\r\n"
        b"--BOUNDARY--\r\n"
    )

    result = analyze_email(raw)

    assert len(result["attachments"]) == 1
    assert result["attachments"][0]["filename"] == "report.bin"
    assert result["attachments"][0]["content_type"] == "application/octet-stream"
    assert result["attachments"][0]["size_bytes"] == 5
    assert any("Attachment contents are not analyzed" in item for item in result["limitations"])
