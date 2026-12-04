"""Review metadata for eDiscovery: EDRM-style fields, family, hashes, flags, CSV export."""

import csv
import hashlib
import io
import re
from datetime import timezone
from email import policy
from email.parser import BytesParser
from email.utils import parsedate_to_datetime

ADDRESS_HEADERS = ["From", "Sender", "Reply-To", "To", "Cc", "Bcc"]
SUBJECT_PREFIX_RE = re.compile(
    r"^\s*(?:(?:re|fw|fwd|aw|wg|sv|vs|답장|회신|전달)\s*(?:\[\d+\])?\s*:\s*)+", re.IGNORECASE
)
PRIORITY_IMPORTANCE = {"1": "High", "2": "High", "3": "Normal", "4": "Low", "5": "Low"}

# (magic bytes, detected type, extensions consistent with that content)
MAGIC = [
    (b"%PDF", "PDF", {"pdf"}),
    (
        b"PK\x03\x04",
        "ZIP container",
        {"zip", "docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "odt", "ods", "odp", "epub", "jar", "apk"},
    ),
    (b"\x89PNG\r\n\x1a\n", "PNG", {"png"}),
    (b"\xff\xd8\xff", "JPEG", {"jpg", "jpeg", "jpe"}),
    (b"GIF8", "GIF", {"gif"}),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE (legacy Office / Outlook)", {"doc", "xls", "ppt", "msg", "vsd", "pub"}),
    (b"MZ", "Windows executable", {"exe", "dll", "scr", "com", "sys", "cpl"}),
    (b"Rar!\x1a\x07", "RAR", {"rar"}),
    (b"7z\xbc\xaf\x27\x1c", "7z", {"7z"}),
]

CSV_COLUMNS = [
    "DocID", "ParentDocID", "FamilyID", "DocType", "FileName", "FileExtension", "FileSize",
    "MD5", "SHA1", "SHA256", "DetectedType", "Flags", "From", "To", "Cc", "Bcc", "Subject",
    "NormalizedSubject", "DateSentUTC", "DateReceivedUTC", "FamilyDateUTC", "MessageID",
    "InReplyTo", "AttachmentCount", "DedupHash",
    "Responsiveness", "Privileged", "Hot", "Tags", "ReviewNote", "Source",
]

# Reviewer coding values (stored key -> label shown and exported).
RESPONSIVENESS = {
    "responsive": "Responsive",
    "not_responsive": "Not responsive",
    "needs_review": "Needs review",
}


def _utc(date_text: str | None) -> tuple[str | None, str | None, bool]:
    """Return (ISO UTC, source offset like +09:00, parse_failed)."""
    if not date_text:
        return None, None, False
    try:
        dt = parsedate_to_datetime(date_text)
    except (TypeError, ValueError):
        return None, None, True
    if dt.tzinfo is None:  # "-0000": time zone unknown, treated as UTC
        dt = dt.replace(tzinfo=timezone.utc)
    offset = dt.strftime("%z")
    return dt.astimezone(timezone.utc).isoformat(), f"{offset[:3]}:{offset[3:]}", False


def _addresses(msg, name: str) -> list[tuple[str, str]]:
    header = msg.get(name)
    if header is None:
        return []
    try:
        return [(a.display_name, a.addr_spec.lower()) for a in header.addresses if a.addr_spec]
    except AttributeError:
        return []


def _format(addresses: list[tuple[str, str]]) -> str:
    return "; ".join(f"{n} <{a}>" if n else a for n, a in addresses)


def _extension(filename: str) -> str:
    return filename.rsplit(".", 1)[1].lower() if "." in filename else ""


def _attachment_flags(att: dict) -> tuple[str | None, list[dict]]:
    data = att["data"]
    detected = None
    flags = []
    for magic, kind, extensions in MAGIC:
        if data.startswith(magic):
            detected = kind
            if _extension(att["filename"]) not in extensions:
                flags.append({"label": "Extension mismatch", "tone": "fail"})
            break
    encrypted = (
        (data.startswith(b"PK\x03\x04") and len(data) > 6 and data[6] & 1)
        or (data.startswith(b"%PDF") and b"/Encrypt" in data)
        or (data.startswith(MAGIC[5][0]) and "EncryptedPackage".encode("utf-16-le") in data)
    )
    if encrypted:
        flags.append({"label": "Encrypted", "tone": "warn"})
    if not data:
        flags.append({"label": "Zero bytes", "tone": "warn"})
    if att["inline"]:
        flags.append({"label": "Inline", "tone": "neutral"})
    return detected, flags


def _message_protection(msg) -> list[str]:
    found = []
    for part in msg.walk():
        ctype = part.get_content_type()
        if ctype == "multipart/signed":
            protocol = (part.get_param("protocol") or "").lower()
            found.append("Signed message (PGP)" if "pgp" in protocol else "Signed message (S/MIME)")
        elif ctype in ("application/pkcs7-mime", "application/x-pkcs7-mime"):
            smime_type = (part.get_param("smime-type") or "").lower()
            found.append(
                "Signed message (S/MIME)" if smime_type == "signed-data" else "Encrypted message (S/MIME)"
            )
        elif ctype == "multipart/encrypted":
            found.append("Encrypted message (PGP)")
    return list(dict.fromkeys(found))


def _defects(msg) -> list[str]:
    names = []
    for part in msg.walk():
        for defect in part.defects:
            # MissingHeaderBodySeparatorDefect -> Missing header body separator
            words = re.sub(r"(?<!^)(?=[A-Z])", " ", type(defect).__name__.removesuffix("Defect"))
            names.append(words.capitalize())
    return list(dict.fromkeys(names))


def review(raw: bytes, parsed: dict) -> dict:
    """Build eDiscovery review data for one .eml; `parsed` is `parse_eml(raw)`."""
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    sha256 = hashlib.sha256(raw).hexdigest()
    doc_id = f"EML-{sha256[:12].upper()}"

    addresses = {name: _addresses(msg, name) for name in ADDRESS_HEADERS}
    participants = {}
    for role in ADDRESS_HEADERS:
        for display, addr in addresses[role]:
            entry = participants.setdefault(
                addr, {"address": addr, "name": display, "roles": [], "domain": addr.rpartition("@")[2]}
            )
            entry["name"] = entry["name"] or display
            if role not in entry["roles"]:
                entry["roles"].append(role)
    domains = {}
    for p in participants.values():
        domains[p["domain"]] = domains.get(p["domain"], 0) + 1

    subject = parsed["subject"] or ""
    sent_utc, time_zone, sent_unparseable = _utc(parsed["date"])
    chain = parsed["received_chain"]
    received_utc = _utc(chain[-1]["date"])[0] if chain else None

    importance = msg.get("Importance")
    if importance is None:
        importance = PRIORITY_IMPORTANCE.get((msg.get("X-Priority") or "")[:1])
    references = (msg.get("References") or "").split()

    family = []
    flags = []
    for i, att in enumerate(parsed["attachments"], start=1):
        detected, att_flags = _attachment_flags(att)
        family.append(
            {
                "doc_id": f"{doc_id}.{i:04d}",
                "index": att["index"],
                "filename": att["filename"],
                "extension": _extension(att["filename"]),
                "content_type": att["content_type"],
                "detected_type": detected,
                "size": att["size"],
                "md5": hashlib.md5(att["data"]).hexdigest(),
                "sha1": hashlib.sha1(att["data"]).hexdigest(),
                "sha256": hashlib.sha256(att["data"]).hexdigest(),
                "flags": att_flags,
            }
        )
        for flag in att_flags:
            label = {
                "Extension mismatch": "Extension mismatch",
                "Encrypted": "Encrypted attachment",
                "Zero bytes": "Zero-byte attachment",
            }.get(flag["label"])
            if label:
                flags.append({"label": label, "detail": att["filename"], "tone": flag["tone"]})

    if not parsed["message_id"]:
        flags.insert(0, {"label": "No Message-ID", "detail": "Cannot deduplicate or thread by Message-ID.", "tone": "warn"})
    if not parsed["date"]:
        flags.insert(0, {"label": "No Date", "detail": "Date sent is unknown.", "tone": "warn"})
    elif sent_unparseable:
        flags.insert(0, {"label": "Unparseable Date", "detail": parsed["date"], "tone": "warn"})
    for label in _message_protection(msg):
        flags.append({"label": label, "detail": "Content may need decryption or signature validation.", "tone": "warn"})
    defects = _defects(msg)
    if defects:
        flags.append({"label": "Parse defects", "detail": ", ".join(defects), "tone": "warn"})
    # Documents rebuilt from a PST (see pst.py) carry their provenance in X-Eml-Forensics-* headers:
    # the source is metadata (shown and exported), extraction problems are review flags.
    source = str(msg.get("X-Eml-Forensics-Source") or "EML file")
    for warning in msg.get_all("X-Eml-Forensics-Warning") or []:
        label, _, detail = str(warning).partition(": ")
        flags.append({"label": label, "detail": detail, "tone": "warn"})

    body = parsed["body_text"] or parsed["body_html"] or ""
    dedup_source = "\x1f".join(
        [
            ",".join(sorted(a for _, a in addresses[role]))
            for role in ("From", "To", "Cc", "Bcc")
        ]
        + [subject.strip(), sent_utc or "", " ".join(body.split())]
        + sorted(member["sha256"] for member in family)
    )

    body_format = " + ".join(
        name for name, present in (("Plain text", parsed["body_text"]), ("HTML", parsed["body_html"])) if present
    ) or "None"
    metadata = [
        ("Document ID", doc_id),
        ("Source", source),
        ("Subject", subject),
        ("Normalized subject", SUBJECT_PREFIX_RE.sub("", subject)),
        ("From", _format(addresses["From"])),
        ("To", _format(addresses["To"])),
        ("Cc", _format(addresses["Cc"])),
        ("Bcc", _format(addresses["Bcc"])),
        ("Reply-To", _format(addresses["Reply-To"])),
        ("Sender", _format(addresses["Sender"])),
        ("Date sent (source)", parsed["date"] or ""),
        ("Date sent (UTC)", sent_utc or ""),
        ("Time zone", time_zone or ""),
        ("Date received (UTC)", received_utc or ""),
        ("Importance", importance or ""),
        ("Sensitivity", msg.get("Sensitivity") or ""),
        ("Message-ID", parsed["message_id"] or ""),
        ("Attachment count", str(len(family))),
        ("File size", str(len(raw))),
        ("Body format", body_format),
        ("Word count", str(len((parsed["body_text"] or "").split()))),
    ]

    return {
        "doc_id": doc_id,
        "metadata": metadata,
        "participants": list(participants.values()),
        "domains": sorted(domains.items(), key=lambda kv: -kv[1]),
        "thread": {
            "message_id": parsed["message_id"],
            "in_reply_to": msg.get("In-Reply-To"),
            "references": references,
            "depth": len(references),
            "topic": msg.get("Thread-Topic"),
            "index": msg.get("Thread-Index"),
        },
        "family": family,
        "flags": flags,
        "hashes": {
            "md5": hashlib.md5(raw).hexdigest(),
            "sha1": hashlib.sha1(raw).hexdigest(),
            "sha256": sha256,
        },
        "dedup_hash": hashlib.sha256(dedup_source.encode("utf-8", "surrogateescape")).hexdigest(),
        "csv": {
            "from": _format(addresses["From"]),
            "to": _format(addresses["To"]),
            "cc": _format(addresses["Cc"]),
            "bcc": _format(addresses["Bcc"]),
            "subject": subject,
            "normalized_subject": SUBJECT_PREFIX_RE.sub("", subject),
            "sent_utc": sent_utc or "",
            "received_utc": received_utc or "",
            "in_reply_to": msg.get("In-Reply-To") or "",
            "message_id": parsed["message_id"] or "",
            "size": len(raw),
            "source": source,
        },
    }


def csv_text(reviews: list[dict]) -> str:
    """Load-file style CSV: per email one row, then one row per attachment."""
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=CSV_COLUMNS)
    writer.writeheader()
    for data in reviews:
        c = data["csv"]
        writer.writerow(
            {
                "DocID": data["doc_id"],
                "ParentDocID": "",
                "FamilyID": data["doc_id"],
                "DocType": "Email",
                "FileName": "",
                "FileExtension": "eml",
                "FileSize": c["size"],
                "MD5": data["hashes"]["md5"],
                "SHA1": data["hashes"]["sha1"],
                "SHA256": data["hashes"]["sha256"],
                "DetectedType": "",
                "Flags": "; ".join(f["label"] for f in data["flags"]),
                "From": c["from"],
                "To": c["to"],
                "Cc": c["cc"],
                "Bcc": c["bcc"],
                "Subject": c["subject"],
                "NormalizedSubject": c["normalized_subject"],
                "DateSentUTC": c["sent_utc"],
                "DateReceivedUTC": c["received_utc"],
                "FamilyDateUTC": c["sent_utc"],
                "MessageID": c["message_id"],
                "InReplyTo": c["in_reply_to"],
                "AttachmentCount": len(data["family"]),
                "DedupHash": data["dedup_hash"],
                "Source": c["source"],
                # Reviewer coding: present only for batch exports.
                "Responsiveness": RESPONSIVENESS.get(data.get("coding", {}).get("responsiveness"), ""),
                "Privileged": "Yes" if data.get("coding", {}).get("privileged") else "",
                "Hot": "Yes" if data.get("coding", {}).get("hot") else "",
                "Tags": "; ".join(data.get("coding", {}).get("tags", [])),
                "ReviewNote": data.get("coding", {}).get("note", ""),
            }
        )
        for member in data["family"]:
            writer.writerow(
                {
                    "DocID": member["doc_id"],
                    "ParentDocID": data["doc_id"],
                    "FamilyID": data["doc_id"],
                    "DocType": "Attachment",
                    "FileName": member["filename"],
                    "FileExtension": member["extension"],
                    "FileSize": member["size"],
                    "MD5": member["md5"],
                    "SHA1": member["sha1"],
                    "SHA256": member["sha256"],
                    "DetectedType": member["detected_type"] or "",
                    "Flags": "; ".join(f["label"] for f in member["flags"]),
                    "FamilyDateUTC": c["sent_utc"],
                }
            )
    return out.getvalue()
