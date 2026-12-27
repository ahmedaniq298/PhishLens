import re
import html
import unicodedata
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses
from html.parser import HTMLParser
from urllib.parse import urlsplit

from phishlens.scoring import calculate_email_risk
from phishlens.url_analyzer import analyze_url


class LinkExtractor(HTMLParser):
    """Collect anchor destinations and their visible text."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self._active = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            href = dict(attrs).get("href")
            if href:
                item = {"href": href.strip(), "text": []}
                self.links.append(item)
                self._active.append(item)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag.lower() == "a":
            self.handle_endtag(tag)

    def handle_data(self, data):
        for item in self._active:
            item["text"].append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self._active:
            self._active.pop()

    def parsed_links(self):
        return [
            {
                "href": item["href"],
                "text": " ".join(" ".join(item["text"]).split()),
            }
            for item in self.links
        ]


def normalize_obfuscated_url(value):
    """Normalize common text obfuscations without contacting the URL."""
    normalized = html.unescape(str(value)).strip()
    changed = False

    scheme_match = re.match(r"(?i)^hxxps?://", normalized)
    if scheme_match:
        replacement = (
            "https://" if scheme_match.group(0).lower().startswith("hxxps")
            else "http://"
        )
        normalized = replacement + normalized[scheme_match.end():]
        changed = True

    if re.search(r"(?i)(?:\[\.\]|\(\.\))", normalized):
        normalized = re.sub(r"(?i)\[\.\]|\(\.\)", ".", normalized)
        changed = True

    return normalized, changed


def visible_url_host(value):
    """Return a hostname only when anchor text itself looks like a URL."""
    text = html.unescape(str(value or "")).strip()
    if not text or len(text) > 300:
        return ""

    text = text.strip(" \t\r\n<>[](){}.,;!?'\"")
    if not text or re.search(r"\s", text):
        return ""

    text, _ = normalize_obfuscated_url(text)

    if not re.match(r"(?i)^https?://", text):
        if not re.match(r"^[A-Za-z0-9.-]+(?::\d+)?(?:/|$)", text):
            return ""
        text = "https://" + text

    try:
        host = urlsplit(text).hostname
    except ValueError:
        return ""

    if not host or "." not in host:
        return ""

    try:
        return host.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        return host.lower().rstrip(".")


def inspect_unicode(value):
    findings = []
    scripts = set()

    for char in value:
        if unicodedata.category(char) == "Cf":
            findings.append(
                "Invisible or formatting Unicode character detected"
            )

        name = unicodedata.name(char, "")
        for script in ("LATIN", "CYRILLIC", "GREEK", "ARABIC", "HEBREW"):
            if script in name:
                scripts.add(script)

    if len(scripts) > 1:
        findings.append("Mixed writing systems detected")

    return list(dict.fromkeys(findings))


def extract_urls(text):
    """Extract ordinary and commonly obfuscated HTTP(S) URLs."""
    pattern = r"""(?:https?|hxxps?)://[^\s<>"']+"""
    urls = re.findall(pattern, text, re.I)
    cleaned = [
        url.rstrip(".,;:!?)\"]}")
        for url in urls
    ]
    return list(dict.fromkeys(cleaned))


def detect_social_engineering(text):
    """Detect coercive requests while excluding clearly protective advice."""
    analysis_text = text

    protective_patterns = (
        # Advice not to disclose sensitive information.
        r"\b(?:never|do not|don't|avoid)\s+"
        r"(?:ever\s+)?(?:share|send|provide|disclose|give|tell)\b"
        r"[^.!?\n]{0,160}\b"
        r"(?:password|passcode|one[- ]time code|otp|"
        r"verification code|bank details|card number)\b"
        r"[^.!?\n]*",

        # Advice to change a password after possible compromise.
        r"\bif you (?:think|believe|suspect)\b"
        r"[^.!?\n]{0,180}\b(?:entered|shared|provided|submitted)\b"
        r"[^.!?\n]{0,100}\b(?:change|reset)\b"
        r"[^.!?\n]{0,50}\bpassword\b[^.!?\n]*",
    )

    for pattern in protective_patterns:
        analysis_text = re.sub(
            pattern, " ", analysis_text, flags=re.IGNORECASE
        )

    pressure_patterns = (
        r"\burgent\b",
        r"\bimmediately\b",
        r"\bact\s+now\b",
        r"\blast\s+chance\b",
        r"\bfinal\s+(?:warning|notice)\b",
        r"\bimmediate action required\b",
        r"\bwithin\s+\d+\s+(?:minutes?|hours?)\b",
    )

    threat_patterns = (
        r"\baccount\b.{0,50}\b(?:will be|has been)\s+"
        r"(?:suspended|disabled|locked|terminated|closed)\b",
        r"\b(?:permanently delete|lose access to)\b",
        r"\blegal action will be taken\b",
    )

    risky_action_patterns = (
        r"\b(?:enter|send|share|provide|reply with)\b.{0,60}"
        r"\b(?:password|passcode|one[- ]time code|otp|"
        r"verification code|bank details|card number)\b",
        r"\bclick\b.{0,40}\b(?:link|button)\b",
        r"\bclaim\b.{0,30}\b(?:reward|prize|refund)\b",
        r"\bupdate\b.{0,30}\b(?:payment|billing|bank)\b",
    )

    has_pressure = any(
        re.search(pattern, analysis_text, re.IGNORECASE)
        for pattern in pressure_patterns
    )
    has_threat = any(
        re.search(pattern, analysis_text, re.IGNORECASE)
        for pattern in threat_patterns
    )
    has_risky_action = any(
        re.search(pattern, analysis_text, re.IGNORECASE)
        for pattern in risky_action_patterns
    )

    return has_pressure and (has_threat or has_risky_action)


def detect_otp_request(text):
    """Detect direct requests for OTPs or verification codes."""
    analysis_text = text

    credential_terms = (
        r"(?:one[- ]time password|one[- ]time code|otp|"
        r"verification code|security code)"
    )

    protective_pattern = (
        r"\b(?:never|do not|don't|avoid)\s+"
        r"(?:ever\s+)?"
        r"(?:enter|input|submit|send|share|provide|disclose|"
        r"reply with|text|message)\b"
        r"[^.!?\n]{0,120}\b" + credential_terms + r"\b"
        r"[^.!?\n]*"
    )

    analysis_text = re.sub(
        protective_pattern, " ", analysis_text, flags=re.IGNORECASE
    )

    request_pattern = (
        r"\b(?:enter|input|submit|send|share|provide|disclose|"
        r"reply with|text|message)\b"
        r"[^.!?\n]{0,80}\b" + credential_terms + r"\b"
    )

    return bool(re.search(
        request_pattern, analysis_text, flags=re.IGNORECASE
    ))


def parse_gmail_copy(raw_text):
    """Parse plain-text and Markdown/table-style text copied from Gmail."""
    if not isinstance(raw_text, str):
        return None

    flattened_lines = []

    for original_line in html.unescape(raw_text).splitlines():
        line = original_line.strip()

        if not line:
            flattened_lines.append("")
            continue

        if "|" in line:
            cells = [cell.strip() for cell in line.strip("|").split("|")]
            meaningful_cells = [
                cell for cell in cells
                if cell and not re.fullmatch(r"[:\-\s]+", cell)
            ]
            flattened_lines.extend(meaningful_cells or [""])
        else:
            flattened_lines.append(line)

    lines = []
    for line in flattened_lines:
        line = re.sub(r"^\s{0,3}#{1,6}\s*", "", line).strip()
        line = re.sub(r"^\s*[-*_]{3,}\s*$", "", line)
        lines.append(line)

    meaningful = [line for line in lines if line]
    if len(meaningful) < 3:
        return None

    subject = meaningful[0]

    email_pattern = re.compile(
        r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
        r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
        r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+"
    )

    # Find Gmail's recipient metadata boundary before identifying a sender.
    recipient_index = next(
        (
            i for i, line in enumerate(lines[1:], start=1)
            if re.match(r"^to\s+(?:me|you)\b", line, re.IGNORECASE)
        ),
        None,
    )

    sender = None

    # Only addresses before this boundary can be sender metadata.
    if recipient_index is not None:
        for line in lines[1:recipient_index]:
            match = email_pattern.search(line)
            if match:
                address = match.group(0).strip(".,;:")
                display_name = line[:match.start()].strip()
                display_name = display_name.strip(' \t<>"\'–—-')
                sender = (
                    f"{display_name} <{address}>"
                    if display_name else address
                )
                break

    # Without a metadata boundary, preserve everything after the subject.
    body_start = recipient_index + 1 if recipient_index is not None else 1

    headers = [f"Subject: {subject}"]

    if sender:
        headers.insert(0, f"From: {sender}")

    if recipient_index is not None:
        recipient_label = re.sub(
            r"\s+", " ", lines[recipient_index]
        ).strip().strip(chr(34) + chr(39))
        headers.append(f"To: {recipient_label}")

    body = "\n".join(lines[body_start:]).strip()
    return "\n".join(headers) + "\n\n" + body + "\n"



def parse_email(raw_email):
    if isinstance(raw_email, bytes):
        raw_bytes = raw_email
        raw_text = raw_email.decode("utf-8", errors="replace")
    elif isinstance(raw_email, str):
        raw_text = raw_email
        raw_bytes = raw_email.encode("utf-8", errors="replace")
    else:
        raise TypeError("Email must be text or bytes")

    # Preserve standard email headers; only parse Gmail-style copies
    # when the input does not already contain recognizable headers.
    header_names = {
        "from", "to", "cc", "bcc", "reply-to", "return-path",
        "subject", "date", "message-id", "authentication-results",
        "mime-version", "content-type"
    }
    has_standard_headers = any(
        line.partition(":")[0].strip().lower() in header_names
        and ":" in line
        for line in raw_text.splitlines()
    )

    if not has_standard_headers:
        gmail_copy = parse_gmail_copy(raw_text)
        if gmail_copy:
            raw_text = gmail_copy

    message = BytesParser(policy=policy.default).parsebytes(
        raw_bytes if raw_text == raw_bytes.decode("utf-8", errors="replace")
        else raw_text.encode("utf-8", errors="replace")
    )

    # Recover recognizable headers from display-style copied text.
    if not message.get("From") and re.search(
        r"(?im)^(From|Subject):\s*", raw_text
    ):
        header_names = {
            "from", "to", "cc", "reply-to",
            "return-path", "subject", "date",
            "authentication-results"
        }

        extracted = {}
        body_lines = []
        current_header = None
        inside_headers = False

        for line in raw_text.splitlines():
            match = re.match(r"^([A-Za-z-]+):\s*(.*)$", line)

            if match and match.group(1).lower() in header_names:
                inside_headers = True
                current_header = match.group(1)
                extracted.setdefault(current_header, []).append(match.group(2))
            elif inside_headers and line.startswith((" ", "\t")) and current_header:
                extracted[current_header][-1] += " " + line.strip()
            elif inside_headers and not line.strip():
                inside_headers = False
                current_header = None
            elif not inside_headers and line.strip():
                body_lines.append(line)

        if extracted:
            normalized = "".join(
                f"{name}: {' '.join(values)}\n"
                for name, values in extracted.items()
            )
            normalized += "\n" + "\n".join(body_lines)

            message = BytesParser(policy=policy.default).parsebytes(
                normalized.encode("utf-8", errors="replace")
            )

    return message


def analyze_email(raw_email, provided_sender=None):
    message = parse_email(raw_email)
    findings = []
    limitations = []

    # Report attachment metadata only. Never save, open, or execute payloads.
    attachments = []
    for part in message.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        disposition = part.get_content_disposition()
        if filename or disposition == "attachment":
            payload = part.get_payload(decode=True)
            attachments.append({
                "filename": (filename or "Unnamed attachment").replace("\\", "/").split("/")[-1],
                "content_type": part.get_content_type(),
                "size_bytes": len(payload) if payload is not None else 0,
            })

    if attachments:
        limitations.append(
            "Attachment contents are not analyzed or executed; only attachment metadata is reported"
        )

    sender = str(message.get("From", ""))
    recipient = str(message.get("To", ""))
    if recipient.strip(chr(34) + chr(39)).lower() == "to me":
        recipient = "to me"
    reply_to = str(message.get("Reply-To", ""))
    return_path = str(message.get("Return-Path", ""))
    subject = str(message.get("Subject", ""))

    sender_addresses = getaddresses([sender])
    sender_address = sender_addresses[0][1] if sender_addresses else ""

    # A manually supplied address is useful for heuristic comparisons,
    # but it is not original message-header evidence.
    provided_sender = (provided_sender or "").strip()
    if provided_sender:
        if provided_sender.startswith("<") and provided_sender.endswith(">"):
            provided_sender = provided_sender[1:-1].strip()
        elif "<" in provided_sender or ">" in provided_sender:
            raise ValueError("Invalid manually supplied sender address.")

        if not re.fullmatch(
            r"[^@\s]+@[^@\s]+\.[^@\s]+",
            provided_sender,
        ):
            raise ValueError("Invalid manually supplied sender address.")

        if not sender_address:
            sender_address = provided_sender
            limitations.append(
                "Sender address was manually supplied and is not "
                "verified against original email headers"
            )

    reply_addresses = getaddresses([reply_to])
    reply_address = reply_addresses[0][1] if reply_addresses else ""

    def get_domain(address):
        if "@" not in address:
            return ""
        return address.rsplit("@", 1)[1].strip().lower()

    sender_domain = get_domain(sender_address)
    reply_domain = get_domain(reply_address)

    if not sender_address or not sender_domain:
        limitations.append("Sender information unavailable in provided text")

    if not recipient:
        limitations.append("Recipient information unavailable in provided text")

    if sender_domain and reply_domain and sender_domain != reply_domain:
        findings.append("Reply-To domain differs from sender domain")

    return_addresses = getaddresses([return_path])
    return_address = return_addresses[0][1] if return_addresses else ""
    return_domain = get_domain(return_address)

    if (
        sender_domain
        and return_domain
        and sender_domain != return_domain
    ):
        findings.append("Return-Path domain differs from sender domain")

    # Keep sender-origin Unicode evidence separate from message content.
    sender_unicode_findings = inspect_unicode(sender)

    def get_text_content(part):
        # If no charset is declared, decode text as UTF-8 rather than
        # allowing the email content manager to replace Unicode as ASCII.
        charset = part.get_content_charset()
        payload = part.get_payload(decode=True)

        if payload is not None and not charset:
            return payload.decode("utf-8", errors="replace")

        return str(part.get_content())

    plain_parts = []
    html_parts = []

    if message.is_multipart():
        for part in message.walk():
            if part.get_content_disposition() == "attachment":
                continue
            try:
                content = get_text_content(part)
            except Exception:
                continue

            if part.get_content_type() == "text/plain":
                plain_parts.append(str(content))
            elif part.get_content_type() == "text/html":
                html_parts.append(str(content))
    else:
        try:
            content = get_text_content(message)
            if message.get_content_type() == "text/html":
                html_parts.append(content)
            else:
                plain_parts.append(content)
        except Exception:
            pass

    body = "\n".join(plain_parts)
    html_body = "\n".join(html_parts)
    full_text = subject + "\n" + body + "\n" + html_body
    lower_text = full_text.lower()

    content_unicode_findings = inspect_unicode(full_text)

    findings.extend(sender_unicode_findings)
    findings.extend(content_unicode_findings)

    if detect_social_engineering(full_text):
        findings.append("Urgency or social-engineering language detected")

    if detect_otp_request(full_text):
        findings.append("Request for OTP or verification code detected")

    # Recruitment and unusually attractive job claims.
    recruitment_terms = (
        "remote app reviewer",
        "remote app review",
        "application update",
        "complete your onboarding",
        "work from home",
    )
    # Flag unusual compensation wording, not ordinary salary descriptions.
    payment_claim = re.search(
        r"\b\d[\d,]*\s*(?:usd|dollars)\s+(?:day|hour|week)\b",
        lower_text
    )

    if (
        any(term in lower_text for term in recruitment_terms)
        and payment_claim
    ):
        findings.append(
            "Unusual recruitment or payment claim detected"
        )

    # Detect an external address explicitly labelled as an account identity.
    # This is brand-independent: unrelated contact addresses are ignored.
    email_pattern = r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}"
    account_label_pattern = (
        r"\b(?:your\s+)?(?:[\w.-]+\s+)?account"
        r"(?:\s+for\s+[\w.-]+)?\s*:"
        rf"\s*(?:\r?\n\s*)?({email_pattern})"
    )

    account_match = re.search(
        account_label_pattern,
        full_text,
        flags=re.IGNORECASE
    )

    if account_match:
        account_domain = get_domain(account_match.group(1))
        if (
            account_domain
            and sender_domain
            and account_domain.lower() != sender_domain.lower()
        ):
            findings.append(
                "Account address domain differs from sender domain"
            )

    # Unexpected temporary passwords or supplied credentials.
    credential_patterns = [
        r"temporary\s+password\s*:",
        r"temporary\s+password\s*",
        r"your\s+password\s*:",
        r"sign-in\s+information",
        r"sign in information",
    ]

    if any(re.search(pattern, lower_text) for pattern in credential_patterns):
        findings.append(
            "Unexpected account credentials supplied in message"
        )

    html_parser = LinkExtractor()
    if html_body:
        html_parser.feed(html_body)

    candidates = []

    # Extract plain-text URLs and URLs outside anchor elements.
    # Anchor hrefs are handled separately so their visible text is preserved.
    html_without_anchors = re.sub(
        r"(?is)<a\b[^>]*>.*?</a>",
        " ",
        html_body,
    )

    for raw_url in extract_urls(body + "\n" + html_without_anchors):
        candidates.append({
            "url": raw_url,
            "display_text": "",
        })

    for anchor in html_parser.parsed_links():
        candidates.append({
            "url": anchor["href"],
            "display_text": anchor["text"],
        })

    link_results = []
    seen_links = set()

    for candidate in candidates:
        original_url = candidate["url"]
        display_text = candidate["display_text"]
        normalized_url, was_obfuscated = normalize_obfuscated_url(original_url)

        # Preserve the same destination when different anchors display
        # different text; each anchor needs its own mismatch check.
        link_key = (normalized_url, display_text)
        if link_key in seen_links:
            continue
        seen_links.add(link_key)

        result = analyze_url(normalized_url)
        result["original_url"] = original_url
        result["display_text"] = display_text
        result["obfuscated"] = was_obfuscated

        if was_obfuscated:
            result["findings"] = list(dict.fromkeys(
                result.get("findings", []) + ["Obfuscated URL format detected"]
            ))
            findings.append("Obfuscated URL format detected")

        displayed_host = visible_url_host(display_text)
        try:
            actual_host = urlsplit(normalized_url).hostname or ""
            actual_host = (
                actual_host.encode("idna")
                .decode("ascii")
                .lower()
                .rstrip(".")
            )
        except (ValueError, UnicodeError):
            actual_host = ""

        if displayed_host and actual_host and displayed_host != actual_host:
            result["findings"] = list(dict.fromkeys(
                result.get("findings", []) +
                ["Displayed link text differs from actual destination"]
            ))
            findings.append("Displayed link text differs from actual destination")

        link_results.append(result)

        if result.get("findings"):
            findings.append("Suspicious URL found in email")

    authentication = str(
        message.get("Authentication-Results", "")
    ).lower()

    if authentication:
        for mechanism in ("spf", "dkim", "dmarc"):
            if re.search(rf"\b{mechanism}\s*=\s*fail\b", authentication):
                findings.append(
                    f"{mechanism.upper()} authentication failed"
                )
    else:
        limitations.append(
            "Authentication headers unavailable; SPF, DKIM and DMARC "
            "could not be evaluated"
        )

    findings = list(dict.fromkeys(findings))
    limitations = list(dict.fromkeys(limitations))
    sender_indicators = {
        "Reply-To domain differs from sender domain",
        "Return-Path domain differs from sender domain",
        "SPF authentication failed",
        "DKIM authentication failed",
        "DMARC authentication failed",
    }

    unicode_indicators = {
        "Invisible or formatting Unicode character detected",
        "Mixed writing systems detected",
    }

    sender_findings = [
        item for item in findings
        if item in sender_indicators
    ] + sender_unicode_findings

    content_findings = [
        item for item in findings
        if item not in sender_indicators
        and item not in unicode_indicators
    ] + content_unicode_findings

    risk = calculate_email_risk(sender_findings, content_findings)
    status = risk["status"]


    return {
        "sender": sender,
        "provided_sender": provided_sender,
        "recipient": recipient,
        "reply_to": reply_to,
        "return_path": return_path,
        "subject": subject,
        "body": body,
        "html_present": bool(html_body),
        "links": link_results,
        "attachments": attachments,
        "authentication_results": authentication,
        "findings": findings,
        "sender_findings": sender_findings,
        "content_findings": content_findings,
        "sender_risk_score": risk["sender_risk_score"],
        "content_risk_score": risk["content_risk_score"],
        "limitations": limitations,
        "risk_score": risk["risk_score"],
        "status": status
    }
