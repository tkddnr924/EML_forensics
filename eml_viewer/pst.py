"""Read Outlook .pst files with libpff (pypff).

Email items are rebuilt as RFC 5322 messages so the rest of the app treats them like
.eml files. Everything else (calendar, contacts, tasks, …) is only inventoried.
Provenance and extraction problems travel inside the rebuilt message as
`X-Eml-Forensics-Source` / `X-Eml-Forensics-Warning` headers.
"""

import mimetypes
from datetime import timezone
from email import policy
from email.message import EmailMessage
from email.utils import format_datetime, formataddr
from pathlib import Path

import pypff

# MAPI property tags
MESSAGE_CLASS = 0x001A
SUBJECT = 0x0037
TRANSPORT_HEADERS = 0x007D
SENDER_NAME = 0x0C1A
SENDER_EMAIL = 0x0C1F
SENDER_SMTP = 0x5D01
INTERNET_MESSAGE_ID = 0x1035
HAS_ATTACHMENTS = 0x0E1B
RECIPIENT_TYPE = 0x0C15
DISPLAY_NAME = 0x3001
EMAIL_ADDRESS = 0x3003
SMTP_ADDRESS = 0x39FE
ATTACH_METHOD = 0x3705
ATTACH_FILENAME = 0x3704
ATTACH_MIME = 0x370E
ATTACH_EMBEDDED_MESSAGE = 5

MAIL_CLASSES = ("IPM.Note", "IPM.Schedule.Meeting", "REPORT.IPM.Note")
OTHER_KINDS = [
    ("IPM.Appointment", "Calendar"),
    ("IPM.Contact", "Contacts"),
    ("IPM.DistList", "Contacts"),
    ("IPM.Task", "Tasks"),
    ("IPM.StickyNote", "Notes"),
    ("IPM.Activity", "Journal"),
    ("IPM.Post", "Posts"),
]
# Standard store roots carry no information for the reviewer.
ROOT_FOLDERS = {"Top of Personal Folders", "Top of Outlook data file", "Top of Information Store"}
MIME_HEADERS = {"content-type", "content-transfer-encoding", "content-disposition", "mime-version"}

# Raw view: names for common MAPI property tags and value types.
TAG_NAMES = {
    0x0002: "AlternateRecipientAllowed", 0x0017: "Importance", 0x001A: "MessageClass",
    0x0023: "OriginatorDeliveryReportRequested", 0x0026: "Priority", 0x0029: "ReadReceiptRequested",
    0x0036: "Sensitivity", 0x0037: "Subject", 0x0039: "ClientSubmitTime", 0x003B: "SentRepresentingSearchKey",
    0x0042: "SentRepresentingName", 0x0064: "SentRepresentingAddressType",
    0x0065: "SentRepresentingEmailAddress", 0x0070: "ConversationTopic", 0x0071: "ConversationIndex",
    0x007D: "TransportMessageHeaders", 0x0C1A: "SenderName", 0x0C1E: "SenderAddressType",
    0x0C1F: "SenderEmailAddress", 0x0E02: "DisplayBcc", 0x0E03: "DisplayCc", 0x0E04: "DisplayTo",
    0x0E06: "MessageDeliveryTime", 0x0E07: "MessageFlags", 0x0E08: "MessageSize",
    0x0E1B: "HasAttachments", 0x0E1D: "NormalizedSubject", 0x1000: "Body", 0x1009: "RtfCompressed",
    0x1013: "Html", 0x1035: "InternetMessageId", 0x1039: "InternetReferences", 0x1042: "InReplyToId",
    0x3007: "CreationTime", 0x3008: "LastModificationTime", 0x300B: "SearchKey",
    0x3FDE: "InternetCodepage", 0x3FFA: "LastModifierName", 0x5D01: "SenderSmtpAddress",
}
VALUE_TYPES = {
    0x0002: "Int16", 0x0003: "Int32", 0x0005: "Double", 0x0006: "Currency", 0x000B: "Boolean",
    0x0014: "Int64", 0x001E: "String8", 0x001F: "Unicode", 0x0040: "Time", 0x0048: "Guid",
    0x0102: "Binary", 0x1003: "MultiInt32", 0x101E: "MultiString8", 0x101F: "MultiUnicode",
    0x1102: "MultiBinary",
}
TEXT_LIMIT = 4000
HEX_LIMIT = 256


def _props(item) -> dict:
    found = {}
    for r in range(item.number_of_record_sets):
        record_set = item.get_record_set(r)
        for e in range(record_set.number_of_entries):
            entry = record_set.get_entry(e)
            found.setdefault(entry.entry_type, entry)
    return found


def _value(entry, kind: str) -> str:
    data = entry.data or b""
    try:
        if kind in ("Int16", "Int32", "Int64"):
            return str(entry.get_data_as_integer())
        if kind == "Boolean":
            return str(entry.get_data_as_boolean())
        if kind == "Double":
            return repr(entry.get_data_as_floating_point())
        if kind == "Time":
            return entry.get_data_as_datetime().replace(tzinfo=timezone.utc).isoformat()
        if kind in ("Unicode", "String8"):
            text = entry.get_data_as_string() or ""
            if len(text) > TEXT_LIMIT:
                return f"{text[:TEXT_LIMIT]}… ({len(text):,} characters in total)"
            return text
    except Exception:
        pass  # fall through to hex: the raw view shows what is there
    shown = " ".join(f"{b:02x}" for b in data[:HEX_LIMIT])
    return shown + (" …" if len(data) > HEX_LIMIT else "")


def _dump(item) -> list[dict]:
    """Every MAPI property of the item in storage order, for the raw view."""
    rows = []
    for r in range(item.number_of_record_sets):
        record_set = item.get_record_set(r)
        for e in range(record_set.number_of_entries):
            entry = record_set.get_entry(e)
            tag, type_id = entry.entry_type, entry.value_type
            kind = VALUE_TYPES.get(type_id, f"0x{type_id:04X}")
            rows.append({
                "tag": f"0x{tag:04X}",
                # Named properties (>= 0x8000) map to names per store; libpff's Python binding
                # does not expose that map, so they are labelled but not resolved.
                "name": TAG_NAMES.get(tag) or ("Named property (name not resolved)" if tag >= 0x8000 else ""),
                "type": kind,
                "value": _value(entry, kind),
                "size": len(entry.data or b""),
            })
    return rows


def _string(props: dict, tag: int) -> str:
    entry = props.get(tag)
    if entry is None:
        return ""
    try:
        return entry.get_data_as_string() or ""
    except Exception:
        return ""


def _integer(props: dict, tag: int) -> int | None:
    entry = props.get(tag)
    if entry is None:
        return None
    for read in ("get_data_as_integer", "get_data_as_boolean"):
        try:
            return int(getattr(entry, read)())
        except Exception:
            continue
    return None


def _subject(props: dict) -> str:
    subject = _string(props, SUBJECT)
    # PidTagSubject may start with a 2-character prefix-length marker ("\x01\x01").
    return subject[2:] if subject.startswith("\x01") else subject


def _kind(message_class: str) -> str:
    if message_class.upper().startswith(tuple(c.upper() for c in MAIL_CLASSES)):
        return "Email"
    for prefix, kind in OTHER_KINDS:
        if message_class.upper().startswith(prefix.upper()):
            return kind
    return "Other"


def _decode(data: bytes | None) -> str:
    if not data:
        return ""
    for encoding in ("utf-8", "cp1252"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", "replace")


def _body(item, name: str) -> bytes | None:
    try:
        return getattr(item, name)
    except Exception:
        return None


def _recipients(message) -> dict[int, list[str]]:
    """Recipient table grouped by type (1 To, 2 Cc, 3 Bcc), as formatted addresses."""
    grouped: dict[int, list[str]] = {1: [], 2: [], 3: []}
    table = getattr(message, "recipients", None)
    if table is None:
        return grouped
    for r in range(table.number_of_record_sets):
        record_set = table.get_record_set(r)
        props = {
            record_set.get_entry(e).entry_type: record_set.get_entry(e)
            for e in range(record_set.number_of_entries)
        }
        address = _string(props, SMTP_ADDRESS) or _string(props, EMAIL_ADDRESS)
        if "@" not in address:
            address = ""
        name = _string(props, DISPLAY_NAME)
        kind = _integer(props, RECIPIENT_TYPE) or 1
        grouped.setdefault(kind, []).append(formataddr((name, address)) if address else name)
    return grouped


def _header_block(fields: list[tuple[str, str]]) -> bytes:
    """Encode header fields (RFC 2047 where needed) as CRLF lines without a blank line."""
    holder = EmailMessage(policy=policy.SMTP)
    for name, value in fields:
        holder[name] = value
    return bytes(holder).removesuffix(b"\r\n")


def _transport_block(headers: str) -> bytes:
    """Original Internet headers minus the MIME headers (the body is rebuilt)."""
    kept, keep = [], False
    for line in headers.replace("\r\n", "\n").split("\n"):
        if not line.strip():
            continue
        if line[0] in " \t":
            if keep:
                kept.append(line)
            continue
        keep = line.split(":", 1)[0].strip().lower() not in MIME_HEADERS
        if keep:
            kept.append(line)
    return "".join(f"{line}\r\n" for line in kept).encode("utf-8", "surrogateescape")


def _message_to_eml(message, props: dict, pst_name: str, folder: str) -> bytes:
    warnings = []
    body = EmailMessage(policy=policy.SMTP)

    plain = _decode(_body(message, "plain_text_body"))
    html = _decode(_body(message, "html_body"))
    rtf = _body(message, "rtf_body")
    if plain:
        body.set_content(plain)
    if html:
        if plain:
            body.add_alternative(html, subtype="html")
        else:
            body.set_content(html, subtype="html")
    if not plain and not html:
        body.set_content("")
        if rtf:
            warnings.append("Body only in RTF; attached as message-body.rtf")

    for k in range(message.number_of_attachments):
        attachment = message.get_attachment(k)
        aprops = _props(attachment)
        name = attachment.long_filename or _string(aprops, ATTACH_FILENAME) or f"attachment-{k + 1}"
        if _integer(aprops, ATTACH_METHOD) == ATTACH_EMBEDDED_MESSAGE:
            warnings.append(f"Embedded message not extracted: {name}")
            continue
        data = attachment.read_buffer(attachment.size) if attachment.size else b""
        mime = _string(aprops, ATTACH_MIME) or mimetypes.guess_type(name)[0] or "application/octet-stream"
        maintype, _, subtype = mime.partition("/")
        body.add_attachment(data, maintype=maintype, subtype=subtype or "octet-stream", filename=name)
    if rtf and not plain and not html:
        body.add_attachment(rtf, maintype="application", subtype="rtf", filename="message-body.rtf")
    if _integer(props, HAS_ATTACHMENTS) and message.number_of_attachments == 0:
        warnings.append("Attachments not extracted: the item is marked as having attachments, but none could be read")
    # Fixed boundaries: the same item must always rebuild to the same bytes (hash, Doc ID, batch).
    for n, part in enumerate(p for p in body.walk() if p.is_multipart()):
        part.set_boundary(f"=_eml-forensics_{message.identifier}_{n}")

    transport = _string(props, TRANSPORT_HEADERS)
    provenance = [
        ("X-Eml-Forensics-Source", f"PST {pst_name}; folder={folder}; item={message.identifier}; "
                                f"headers={'original' if transport else 'rebuilt'}"),
        *[("X-Eml-Forensics-Warning", w) for w in warnings],
    ]
    if transport:
        headers = _transport_block(transport)
    else:
        recipients = _recipients(message)
        sender = _string(props, SENDER_SMTP) or _string(props, SENDER_EMAIL)
        sent = message.client_submit_time or message.creation_time
        fields = [
            ("From", formataddr((_string(props, SENDER_NAME), sender if "@" in sender else ""))),
            ("To", ", ".join(recipients[1])),
            ("Cc", ", ".join(recipients[2])),
            ("Bcc", ", ".join(recipients[3])),
            ("Subject", _subject(props)),
            ("Date", format_datetime(sent.replace(tzinfo=timezone.utc)) if sent else ""),
            ("Message-ID", _string(props, INTERNET_MESSAGE_ID)),
        ]
        headers = _header_block([(n, v) for n, v in fields if v])
    return _header_block(provenance) + headers + bytes(body)


def read_pst(path: str | Path) -> tuple[list[dict], list[dict]]:
    """Return (mail items with rebuilt .eml bytes, inventory of non-mail items)."""
    pst_name = Path(path).name
    mails, others = [], []
    store = pypff.file()
    store.open(str(path))
    try:
        def walk(folder, names: list[str]) -> None:
            label = "/".join(names) or "/"
            for i in range(folder.number_of_sub_messages):
                item = folder.get_sub_message(i)
                props = _props(item)
                message_class = _string(props, MESSAGE_CLASS) or "IPM.Note"
                kind = _kind(message_class)
                if kind == "Email" and isinstance(item, pypff.message):
                    mails.append({
                        "folder": label,
                        "item_id": item.identifier,
                        "eml": _message_to_eml(item, props, pst_name, label),
                        "properties": _dump(item),
                    })
                else:
                    others.append({
                        "kind": "Other" if kind == "Email" else kind,
                        "message_class": message_class,
                        "folder": label,
                        "subject": _subject(props),
                        "item_id": item.identifier,
                    })
            for j in range(folder.number_of_sub_folders):
                sub = folder.get_sub_folder(j)
                name = sub.name or ""
                walk(sub, names if not name or name in ROOT_FOLDERS else [*names, name])

        walk(store.get_root_folder(), [])
    finally:
        store.close()
    return mails, others
