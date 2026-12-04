import ipaddress
import re
from email import policy
from email.parser import BytesParser
from email.utils import parsedate_to_datetime

ROUTING = {"received", "x-received", "delivered-to", "return-path", "x-original-to", "envelope-to"}
AUTH = {
    "authentication-results",
    "arc-authentication-results",
    "arc-seal",
    "arc-message-signature",
    "dkim-signature",
    "x-google-dkim-signature",
    "received-spf",
}
MESSAGE = {
    "from", "to", "cc", "bcc", "reply-to", "sender", "subject", "date",
    "message-id", "in-reply-to", "references",
}
AUTH_RESULT_RE = re.compile(r"\b(spf|dkim|dmarc|arc|bimi)=([a-z]+)", re.IGNORECASE)


def _category(name: str) -> str:
    key = name.lower()
    if key in ROUTING:
        return "routing"
    if key in AUTH:
        return "auth"
    if key in MESSAGE:
        return "message"
    if key == "mime-version" or key.startswith("content-"):
        return "content"
    return "other"


def _auth_results(name: str, value: str) -> list[tuple[str, str]]:
    key = name.lower()
    if key in ("authentication-results", "arc-authentication-results"):
        return [(m.lower(), r.lower()) for m, r in AUTH_RESULT_RE.findall(value)]
    if key == "received-spf" and value:
        return [("spf", value.split()[0].lower())]
    return []


RECEIVED_FROM_RE = re.compile(r"\s*from\s+(\S+)(?:\s+\(([^)]*)\))?", re.IGNORECASE)
IP_LITERAL_RE = re.compile(r"\[(?:IPv6:)?([0-9A-Fa-f:.]+)\]")
COMMENT_RE = re.compile(r"\([^()]*\)")


def _clause(text: str, keyword: str) -> str | None:
    match = re.search(rf"\b{keyword}\s+(\S+)", text, re.IGNORECASE)
    return match.group(1).strip("<>;") if match else None


def _parse_received(value: str) -> dict:
    main, sep, date_text = value.rpartition(";")
    if not sep:
        main, date_text = value, ""

    from_host = from_detail = None
    from_match = RECEIVED_FROM_RE.match(main)
    if from_match:
        from_host, from_detail = from_match.group(1), from_match.group(2)
    ip_match = IP_LITERAL_RE.search(f"{from_host or ''} {from_detail or ''}")
    if from_host and IP_LITERAL_RE.fullmatch(from_host):
        from_host = None

    # Comments can contain words like "by" or "with"; drop them before finding clauses.
    rest = COMMENT_RE.sub(" ", main[from_match.end():] if from_match else main)
    try:
        date = parsedate_to_datetime(date_text.strip()) if date_text.strip() else None
    except (TypeError, ValueError):
        date = None
    return {
        "from_host": from_host,
        "from_ip": ip_match.group(1) if ip_match else None,
        "from_detail": from_detail,
        "by_host": _clause(rest, "by"),
        "protocol": _clause(rest, "with"),
        "id": _clause(rest, "id"),
        "for": _clause(rest, "for"),
        "date": date_text.strip() or None,
        "_datetime": date if date is not None and date.tzinfo is not None else None,
    }


def _domain(host: str) -> str:
    """Approximate registrable domain: last two labels, three for ccTLD forms like co.uk."""
    labels = host.split(".")
    n = 3 if len(labels) >= 3 and len(labels[-1]) == 2 and len(labels[-2]) <= 3 else 2
    return ".".join(labels[-n:])


def _received_chain(headers: list[dict]) -> list[dict]:
    """Received headers ordered from Hop 1 (first server) to the final hop."""
    chain = []
    for header in sorted((h for h in headers if h["hop"]), key=lambda h: h["hop"]):
        hop = {"hop": header["hop"], **_parse_received(header["value"])}
        prev = chain[-1] if chain else None
        hop["delay_seconds"] = None
        hop["linked"] = None
        if prev and prev["_datetime"] and hop["_datetime"]:
            hop["delay_seconds"] = int((hop["_datetime"] - prev["_datetime"]).total_seconds())
        if prev and prev["by_host"] and hop["from_host"]:
            by = prev["by_host"].lower().rstrip(".")
            from_host = hop["from_host"].lower().rstrip(".")
            hop["linked"] = (
                by == from_host
                or by in (hop["from_detail"] or "").lower()
                or _domain(by) == _domain(from_host)
            )
        chain.append(hop)
    for hop in chain:
        del hop["_datetime"]
    return chain


X_GROUPS = [
    ("Origin", ("x-originating-ip", "x-sender-ip", "x-source-ip", "x-originating-email"), ()),
    ("Client", ("x-mailer", "x-priority", "x-msmail-priority", "x-mimeole"), ()),
    (
        "Sending service",
        ("x-report-abuse",),
        ("x-mailgun-", "x-ses-", "x-sg-", "x-campaign", "x-mailchimp", "x-abuse"),
    ),
    (
        "Spam & filtering",
        (),
        (
            "x-spam-",
            "x-microsoft-antispam",
            "x-forefront-antispam-report",
            "x-virus-",
            "x-proofpoint-",
            "x-barracuda-",
        ),
    ),
    ("Routing", ("x-received", "x-original-to"), ("x-forwarded-",)),
    ("Google", (), ("x-google-", "x-gm-")),
    ("Microsoft", (), ("x-ms-",)),
    ("EML Forensics", (), ("x-eml-forensics-",)),
]

# Exact names first, then prefixes (longest match wins).
X_DESCRIPTIONS = {
    "x-originating-ip": "IP address of the client that submitted the message.",
    "x-sender-ip": "IP address the sender connected from.",
    "x-source-ip": "IP address the message was sent from.",
    "x-originating-email": "Account that submitted the message.",
    "x-mailer": "Software that composed or sent the message.",
    "x-priority": "Priority set by the sender (1 = highest, 5 = lowest).",
    "x-msmail-priority": "Priority set by the sender (Outlook).",
    "x-mimeole": "MIME engine of the sending client (Outlook).",
    "x-report-abuse": "Where to report abuse of the sending service.",
    "x-received": "Provider-internal relay record, similar to Received.",
    "x-original-to": "Recipient address before aliasing or forwarding.",
    "x-ms-exchange-organization-scl": "Spam confidence level: -1 trusted, 5-6 spam, 9 high-confidence spam.",
    "x-spam-": "Spam filter score, status, or report.",
    "x-microsoft-antispam": "Microsoft 365 spam filter report.",
    "x-forefront-antispam-report": "Microsoft 365 filtering summary: client IP, country, SCL, verdict.",
    "x-virus-": "Antivirus scan result.",
    "x-proofpoint-": "Proofpoint filtering data.",
    "x-barracuda-": "Barracuda filtering data.",
    "x-mailgun-": "Mailgun sending metadata.",
    "x-ses-": "Amazon SES sending metadata.",
    "x-sg-": "SendGrid sending metadata.",
    "x-campaign": "Bulk mail campaign identifier.",
    "x-mailchimp": "Mailchimp sending metadata.",
    "x-abuse": "Abuse contact of the sending service.",
    "x-forwarded-": "Forwarding record.",
    "x-google-": "Google-internal processing data.",
    "x-gm-": "Gmail-internal processing data.",
    "x-ms-": "Microsoft Exchange processing metadata.",
    "x-eml-forensics-source": "Added by this tool: the message was rebuilt from a PST item (file, folder, item id, header origin).",
    "x-eml-forensics-warning": "Added by this tool: something in the PST item could not be extracted.",
}


def _x_description(key: str) -> str | None:
    if key in X_DESCRIPTIONS:
        return X_DESCRIPTIONS[key]
    prefixes = [p for p in X_DESCRIPTIONS if key.startswith(p)]
    return X_DESCRIPTIONS[max(prefixes, key=len)] if prefixes else None


X_SERVICES = [
    ("x-ses-", "Amazon SES"),
    ("x-mailgun-", "Mailgun"),
    ("x-sg-", "SendGrid"),
    ("x-mailchimp", "Mailchimp"),
    ("x-mc-", "Mailchimp"),
    ("x-google-", "Google"),
    ("x-gm-", "Google"),
    ("x-ms-exchange-", "Microsoft 365"),
    ("x-microsoft-antispam", "Microsoft 365"),
    ("x-forefront-antispam-report", "Microsoft 365"),
    ("x-proofpoint-", "Proofpoint"),
    ("x-barracuda-", "Barracuda"),
    ("x-mimecast-", "Mimecast"),
]
OPAQUE_TOKEN_RE = re.compile(r"v(\d+):[A-Za-z0-9+/]+=*:[A-Za-z0-9+/]+=*")
BASE64_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
SCL_LEVELS = [
    (-1, -1, "Trusted sender", "pass"),
    (0, 1, "Not spam", "pass"),
    (2, 4, "Low spam score", "neutral"),
    (5, 6, "Spam", "warn"),
    (7, 9, "High-confidence spam", "fail"),
]
PRIORITIES = {
    "1": ("Highest priority", "warn"),
    "2": ("High priority", "warn"),
    "3": ("Normal priority", "neutral"),
    "4": ("Low priority", "neutral"),
    "5": ("Lowest priority", "neutral"),
}


def _ips(value: str) -> list[str]:
    found = []
    for token in re.split(r"[\s;,()\[\]<>=\-]+", value):
        try:
            ip = str(ipaddress.ip_address(token.removeprefix("IPv6:").rstrip(".")))
        except ValueError:
            continue
        if ip not in found:
            found.append(ip)
    return found


def _x_insights(key: str, value: str) -> list[dict]:
    insights = []

    def add(label: str, tone: str) -> None:
        insights.append({"label": label, "tone": tone})

    if key == "x-ses-outgoing":
        if m := re.match(r"(\d{4})\.(\d{2})\.(\d{2})-", value):
            add(f"Sent {m[1]}-{m[2]}-{m[3]}", "info")
    elif key == "x-received":
        received = _parse_received(value)
        if received["by_host"]:
            add(f"by {received['by_host']}", "info")
        if received["protocol"]:
            add(received["protocol"], "neutral")
    elif key == "x-ms-exchange-organization-scl":
        if re.fullmatch(r"-?\d+", value):
            level = int(value)
            for low, high, label, tone in SCL_LEVELS:
                if low <= level <= high:
                    add(label, tone)
    elif key in ("x-spam-status", "x-spam-flag"):
        verdict = value.split(",")[0].strip().lower()
        if verdict == "yes":
            add("Marked spam", "fail")
        elif verdict == "no":
            add("Not spam", "pass")
    elif key == "x-priority" and value[:1] in PRIORITIES:
        add(*PRIORITIES[value[:1]])

    if m := OPAQUE_TOKEN_RE.fullmatch(value):
        add(f"Opaque token (v{m[1]})", "neutral")
    elif BASE64_RE.fullmatch(value):
        add("Base64", "neutral")

    for ip in _ips(value):
        if not any(ip in i["label"] for i in insights):
            add(f"IP {ip}", "info")
    return insights


def _x_headers(headers: list[dict]) -> list[dict]:
    grouped = {name: [] for name, _, _ in X_GROUPS}
    grouped["Other"] = []
    for header in headers:
        key = header["name"].lower()
        if not key.startswith("x-"):
            continue
        group = next(
            (name for name, exact, prefixes in X_GROUPS if key in exact or key.startswith(prefixes)),
            "Other",
        )
        grouped[group].append(
            {
                "name": header["name"],
                "value": header["value"],
                "description": _x_description(key),
                "insights": _x_insights(key, header["value"]),
            }
        )
    groups = [{"group": name, "items": items} for name, items in grouped.items() if items]

    # Unknown headers sharing a prefix (X-Gum-Category, X-Gum-Post-ID, ...) usually come
    # from one platform; give each such family its own group ahead of the singletons.
    others = grouped["Other"]
    families = {}
    for item in others:
        parts = item["name"].split("-")
        if len(parts) >= 3:
            families.setdefault("-".join(parts[:2]).lower(), []).append(item)
    families = {k: v for k, v in families.items() if len(v) >= 2}
    if families:
        groups = [g for g in groups if g["group"] != "Other"]
        for items in families.values():
            prefix = "-".join(items[0]["name"].split("-")[:2])
            groups.append(
                {
                    "group": f"{prefix}-*",
                    "description": f"{len(items)} headers with the same {prefix} prefix, "
                    "likely custom headers from one sending platform.",
                    "items": items,
                }
            )
        family_items = [i for items in families.values() for i in items]
        singles = [i for i in others if i not in family_items]
        if singles:
            groups.append({"group": "Other", "items": singles})
    return groups


def _x_summary(groups: list[dict]) -> dict:
    """Services, client and IPs across X- headers, in display order."""
    services, ips, client = [], [], None
    for item in (i for g in groups for i in g["items"]):
        key = item["name"].lower()
        service = next((s for prefix, s in X_SERVICES if key.startswith(prefix)), None)
        if service and service not in services:
            services.append(service)
        if key == "x-mailer":
            client = item["value"]
        for ip in _ips(item["value"]):
            if ip not in ips:
                ips.append(ip)
    return {"services": services, "client": client, "ips": ips}


def _header(msg, name: str) -> str | None:
    value = msg.get(name)
    return None if value is None else str(value)


def _text(part) -> str | None:
    if part is None:
        return None
    content = part.get_content()
    return content if content.strip() else None


def parse_eml(raw: bytes) -> dict:
    """Parse raw .eml bytes into headers, bodies and attachments."""
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    # Verbatim source values, unfolded; order and duplicates (e.g. Received) preserved.
    raw_headers = [(name, " ".join(value.split())) for name, value in msg.raw_items()]
    # Each server prepends its Received header, so the last one in the file is hop 1.
    hops_left = sum(1 for name, _ in raw_headers if name.lower() == "received")
    headers = []
    for name, value in raw_headers:
        hop = None
        if name.lower() == "received":
            hop = hops_left
            hops_left -= 1
        headers.append(
            {
                "name": name,
                "value": value,
                "category": _category(name),
                "hop": hop,
                "auth": _auth_results(name, value),
            }
        )

    text_part = msg.get_body(preferencelist=("plain",))
    html_part = msg.get_body(preferencelist=("html",))

    attachments = []
    for part in msg.walk():
        if part.is_multipart() or part is text_part or part is html_part:
            continue
        filename = part.get_filename()
        disposition = part.get_content_disposition()
        if disposition != "attachment" and not filename:
            continue
        data = part.get_payload(decode=True) or b""
        attachments.append(
            {
                "index": len(attachments),
                "filename": filename or f"attachment-{len(attachments)}",
                "content_type": part.get_content_type(),
                "size": len(data),
                "data": data,
                # Embedded content (e.g. signature logos) rather than a user attachment.
                "inline": disposition == "inline"
                or (disposition is None and part.get("Content-ID") is not None),
            }
        )

    x_headers = _x_headers(headers)

    return {
        "subject": _header(msg, "Subject"),
        "from": _header(msg, "From"),
        "to": _header(msg, "To"),
        "cc": _header(msg, "Cc"),
        # Raw source text: the parsed DateHeader normalizes and recomputes the weekday,
        # which would hide inconsistencies in forged dates.
        "date": next((v for k, v in raw_headers if k.lower() == "date"), None),
        "message_id": _header(msg, "Message-ID"),
        "headers": headers,
        "received_chain": _received_chain(headers),
        "x_headers": x_headers,
        "x_summary": _x_summary(x_headers),
        "body_text": _text(text_part),
        "body_html": _text(html_part),
        "attachments": attachments,
    }
