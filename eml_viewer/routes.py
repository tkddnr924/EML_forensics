import calendar
import hashlib
import io
import json
import os
import re
import tempfile
from collections import Counter
from datetime import datetime, timezone
from email.utils import parseaddr
from pathlib import Path

from flask import (
    Blueprint,
    abort,
    current_app,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from werkzeug.exceptions import HTTPException

from eml_viewer.ediscovery import RESPONSIVENESS, csv_text, review
from eml_viewer.parser import parse_eml
from eml_viewer.pst import read_pst
from eml_viewer.search import (
    QueryError,
    highlight,
    hit_counts,
    matches,
    parse_query,
    query_terms,
    searchable,
    snippet,
)

bp = Blueprint("viewer", __name__)


@bp.app_context_processor
def coding_labels():
    return {"RESPONSIVENESS": RESPONSIVENESS}


SHA256_RE = re.compile(r"[0-9a-f]{64}")

# Applied to every response. srcdoc iframes inherit this policy, so remote images,
# scripts and stylesheets inside the email HTML are never fetched. App scripts and
# fonts are self-hosted only.
CSP = (
    "default-src 'none'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "frame-src 'self'; "
    "form-action 'self'; "
    "base-uri 'none'"
)


@bp.after_app_request
def set_security_headers(response):
    response.headers["Content-Security-Policy"] = CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@bp.app_errorhandler(400)
@bp.app_errorhandler(403)
@bp.app_errorhandler(404)
@bp.app_errorhandler(413)
def error_page(error: HTTPException):
    limit_mb = _limit_mb()
    title, detail = {
        400: ("No file was selected", "Choose an .eml file or a folder and try again."),
        403: (
            "Only available on this computer",
            "Opening a local path is allowed only when the browser runs on the same computer as the viewer.",
        ),
        404: (
            "Not found",
            "This page, message, or attachment does not exist. If the upload was removed, open the files again.",
        ),
        413: (
            f"The selection is larger than {limit_mb} MB",
            f"Up to {limit_mb} MB can be opened at once. Open a smaller folder or fewer files.",
        ),
    }[error.code]
    return render_template("error.html", title=title, detail=detail), error.code


def _limit_mb() -> int:
    return current_app.config["MAX_CONTENT_LENGTH"] // (1024 * 1024)


@bp.get("/")
def index():
    return render_template("index.html", limit_mb=_limit_mb(), recent=_all_batches()[:5])


@bp.post("/open")
def open_selection():
    """Open uploaded files or a folder (.eml and .pst); they become a batch (PRG)."""
    uploads = [f for f in request.files.getlist("files") if f.filename]
    if not uploads:
        abort(400)

    collected = _Collected()
    for upload in uploads:
        # Folder uploads carry the relative path (e.g. "inbox/sub/a.eml") as the filename.
        name = upload.filename
        if name.lower().endswith(".eml"):
            collected.emls.append((name, upload.read()))
        elif name.lower().endswith(".pst"):
            # pypff reads from a file path; keep the upload on disk only while reading.
            with tempfile.NamedTemporaryFile(suffix=".pst", delete=False) as tmp:
                upload.save(tmp)
            try:
                collected.add_pst(name, tmp.name)
            finally:
                os.unlink(tmp.name)
        else:
            collected.skipped.append(name)
    return _open_batch(collected)


@bp.post("/open-path")
def open_path():
    """Open a .eml / .pst file or a folder from this computer (large PSTs need no upload)."""
    if request.remote_addr not in ("127.0.0.1", "::1"):
        abort(403)
    raw_path = request.form.get("path", "").strip()
    target = Path(raw_path).expanduser()
    if not raw_path or not target.exists():
        return render_template(
            "error.html",
            title="Path not found",
            detail=f"Nothing exists at {raw_path or '(empty)'}. Enter the full path of a .eml file, a .pst file, or a folder.",
        ), 400

    files = sorted(p for p in target.rglob("*") if p.is_file()) if target.is_dir() else [target]
    collected = _Collected()
    for file in files:
        # Relative to the chosen folder's parent, like a browser folder upload ("case/sub/a.eml").
        name = file.relative_to(target.parent).as_posix()
        if file.suffix.lower() == ".eml":
            collected.emls.append((name, file.read_bytes()))
        elif file.suffix.lower() == ".pst":
            collected.add_pst(name, str(file))
        else:
            collected.skipped.append(name)
    return _open_batch(collected)


class _Collected:
    """Files gathered from one selection: .eml bytes, PST non-mail items, skipped paths."""

    def __init__(self):
        self.emls: list[tuple[str, bytes]] = []
        self.other_items: list[dict] = []
        self.skipped: list[str] = []

    def add_pst(self, name: str, path: str) -> None:
        try:
            mails, others = read_pst(path)
        except Exception as exc:  # corrupt or unsupported store (e.g. ANSI format)
            self.skipped.append(f"{name} (could not be read: {exc})")
            return
        for mail in mails:
            self.emls.append((f"{name}/{mail['folder'].strip('/')}/{mail['item_id']}.eml", mail["eml"]))
            # The PST may be a temp upload or a huge local file: keep the item's raw MAPI
            # properties now, keyed like the rebuilt .eml, for the Raw tab.
            sha256 = hashlib.sha256(mail["eml"]).hexdigest()
            with open(_properties_path(sha256), "w", encoding="utf-8") as f:
                json.dump(mail["properties"], f)
        self.other_items.extend({**item, "pst": name} for item in others)


def _open_batch(collected: _Collected):
    entries = [_summarize(path, raw, _store(raw)) for path, raw in collected.emls]
    skipped = collected.skipped
    if not entries:
        return render_template(
            "error.html",
            title="No email files were found in the selection",
            detail="Choose an .eml or .pst file, or a folder that contains them.",
        ), 400

    # Newest first; ISO UTC strings sort chronologically, unknown dates ("") go last.
    entries.sort(key=lambda e: (e["date_utc"], e["path"]), reverse=True)
    entries.sort(key=lambda e: e["date_utc"] == "")
    lines = sorted(f"{e['path']}\t{e['sha256']}" for e in entries) + sorted(skipped)
    batch_id = hashlib.sha256("\n".join(lines).encode("utf-8", "surrogateescape")).hexdigest()
    # Reopening the same selection keeps its batch number, first open time and coding.
    existing = _read_batch_file(batch_id) or {}
    record = {
        "number": existing.get("number")
        or max((b["number"] or 0 for b in _all_batches()), default=0) + 1,
        "name": _batch_name([e["path"] for e in entries]),
        "opened_utc": existing.get("opened_utc")
        or datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "entries": entries,
        "skipped": sorted(skipped),
        "coding": existing.get("coding", {}),
        "other_items": collected.other_items,
    }
    _write_batch(batch_id, record)

    # A single document opens directly, unless there is a non-email inventory to show first.
    if len(entries) == 1 and not collected.other_items:
        return redirect(url_for(".message", batch_id=batch_id, sha256=entries[0]["sha256"]))
    return redirect(url_for(".batch", batch_id=batch_id))


def _store(raw: bytes) -> str:
    sha256 = hashlib.sha256(raw).hexdigest()
    path = os.path.join(current_app.config["UPLOAD_DIR"], f"{sha256}.eml")
    if not os.path.exists(path):
        with open(path, "wb") as f:
            f.write(raw)
    return sha256


def _summarize(path: str, raw: bytes, sha256: str) -> dict:
    """List-pane fields, computed once when the selection is opened."""
    msg = parse_eml(raw)
    data = review(raw, msg)
    name, address = parseaddr(msg["from"] or "")
    return {
        "path": path,
        "sha256": sha256,
        "size": len(raw),
        "subject": msg["subject"] or "",
        "from": msg["from"] or "",
        "from_name": name or address,
        "date": msg["date"] or "",
        "date_utc": dict(data["metadata"])["Date sent (UTC)"],
        "attachments": len(msg["attachments"]),
        "flags": [f["label"] for f in data["flags"]],
        "doc_id": data["doc_id"],
        "doc": searchable(msg, data, path),
    }


def _batch_path(batch_id: str) -> str:
    return os.path.join(current_app.config["UPLOAD_DIR"], "batches", f"{batch_id}.json")


def _batch_name(paths: list[str]) -> str:
    """Common top folder ("inbox"), else the file name of a single document, else "N files"."""
    tops = {p.split("/", 1)[0] for p in paths if "/" in p}
    if len(tops) == 1 and all("/" in p for p in paths):
        return tops.pop()
    if len(paths) == 1:
        return paths[0].rsplit("/", 1)[-1]
    return f"{len(paths)} files"


def _read_batch_file(batch_id: str) -> dict | None:
    if not os.path.exists(_batch_path(batch_id)):
        return None
    with open(_batch_path(batch_id), encoding="utf-8") as f:
        data = json.load(f)
    data["id"] = batch_id
    # Batches stored before numbering / coding existed.
    data.setdefault("number", None)
    data.setdefault("name", _batch_name([e["path"] for e in data["entries"]]))
    data.setdefault("opened_utc", "")
    data.setdefault("coding", {})
    data.setdefault("other_items", [])
    data["label"] = f"BATCH-{data['number']:04d}" if data["number"] else "Unnumbered"
    # Runtime convenience for templates and search; not persisted (see _write_batch).
    for e in data["entries"]:
        e["coding"] = data["coding"].get(e["sha256"], {})
    return data


def _write_batch(batch_id: str, data: dict) -> None:
    record = {
        k: data[k] for k in ("number", "name", "opened_utc", "skipped", "coding", "other_items")
    }
    record["entries"] = [{k: v for k, v in e.items() if k != "coding"} for e in data["entries"]]
    with open(_batch_path(batch_id), "w", encoding="utf-8") as f:
        json.dump(record, f)


def _load_batch(batch_id: str) -> dict:
    data = _read_batch_file(batch_id) if SHA256_RE.fullmatch(batch_id) else None
    if data is None:
        abort(404)
    if not data["number"]:
        _all_batches()  # migrates legacy batches in place
        data = _read_batch_file(batch_id)
    return data


def _all_batches() -> list[dict]:
    """Every stored batch, newest number first. Batches saved before numbering existed
    are numbered once (by file time, after existing numbers) and their entries rebuilt
    from the stored .eml files, so Doc IDs and search work for them too."""
    folder = os.path.join(current_app.config["UPLOAD_DIR"], "batches")
    ids = [
        name.removesuffix(".json")
        for name in os.listdir(folder)
        if SHA256_RE.fullmatch(name.removesuffix(".json"))
    ]
    batches = [_read_batch_file(batch_id) for batch_id in ids]
    legacy = sorted(
        (b for b in batches if not b["number"]),
        key=lambda b: os.path.getmtime(_batch_path(b["id"])),
    )
    next_number = max((b["number"] or 0 for b in batches), default=0) + 1
    for b in legacy:
        mtime = datetime.fromtimestamp(os.path.getmtime(_batch_path(b["id"])), timezone.utc)
        record = {
            "number": next_number,
            "name": b["name"],
            "opened_utc": mtime.isoformat(timespec="seconds"),
            "entries": [
                _summarize(e["path"], _read_stored(e["sha256"]), e["sha256"]) for e in b["entries"]
            ],
            "skipped": b["skipped"],
            "coding": b["coding"],
            "other_items": b["other_items"],
        }
        _write_batch(b["id"], record)
        b.update(record, label=f"BATCH-{next_number:04d}")
        next_number += 1
    return sorted(batches, key=lambda b: b["number"], reverse=True)


@bp.get("/batches")
def batches():
    rows = []
    for b in _all_batches():
        dates = [e["date_utc"] for e in b["entries"] if e["date_utc"]]
        rows.append(
            {
                "batch": b,
                "first": min(dates) if dates else None,
                "last": max(dates) if dates else None,
                "with_flags": sum(1 for e in b["entries"] if e["flags"]),
                "size": sum(e["size"] for e in b["entries"]),
            }
        )
    return render_template("batches.html", rows=rows)


@bp.get("/batch/<batch_id>/export.csv")
def export_batch_csv(batch_id: str):
    data = _load_batch(batch_id)
    reviews = []
    for e in data["entries"]:
        raw = _read_stored(e["sha256"])
        reviews.append({**review(raw, parse_eml(raw)), "coding": e["coding"]})
    return send_file(
        io.BytesIO(csv_text(reviews).encode("utf-8-sig")),
        mimetype="text/csv",
        as_attachment=True,
        download_name=f"{data['label']}.csv",
    )


SEARCH_PARAMS = (
    "q", "date_from", "date_to", "has_attachments", "has_flags", "flag",
    "responsiveness", "privileged", "hot",
)


def _search(entries: list[dict], source) -> dict:
    """Apply query and filters from `source` (request args or form) to the batch entries."""
    args = {k: source.get(k, "").strip() for k in SEARCH_PARAMS}
    args = {k: v for k, v in args.items() if v}
    error, node = None, None
    try:
        node = parse_query(args.get("q", ""))
    except QueryError as exc:
        error = str(exc)

    def passes(e: dict) -> bool:
        day = e["date_utc"][:10]
        code = e["coding"]
        doc = {**e["doc"], "tag": " ".join(code.get("tags", [])), "note": code.get("note", "")}
        wanted = args.get("responsiveness")
        return (
            matches(node, doc)
            and (not args.get("date_from") or (day and day >= args["date_from"]))
            and (not args.get("date_to") or (day and day <= args["date_to"]))
            and (not args.get("has_attachments") or e["attachments"] > 0)
            and (not args.get("has_flags") or bool(e["flags"]))
            and (not args.get("flag") or args["flag"] in e["flags"])
            and (
                not wanted
                or (wanted == "uncoded" and not code.get("responsiveness"))
                or code.get("responsiveness") == wanted
            )
            and (not args.get("privileged") or bool(code.get("privileged")))
            and (not args.get("hot") or bool(code.get("hot")))
        )

    terms = query_terms(node)
    every = [p for patterns in terms.values() for p in patterns]
    return {
        "args": args,
        "active": bool(args),
        "error": error,
        "results": [e for e in entries if passes(e)],
        "terms": terms,
        "flag_choices": sorted({f for e in entries for f in e["flags"]}),
        # Template helpers: highlight a field's hits, or a snippet around the first hit.
        "hl": lambda text, field=None: highlight(
            text, every if field is None else terms.get(field)
        ),
        "snippet": lambda text, field: snippet(text, terms.get(field)),
    }


@bp.get("/batch/<batch_id>")
def batch(batch_id: str):
    data = _load_batch(batch_id)
    search = _search(data["entries"], request.args)
    results = search["results"]
    dates = [e["date_utc"] for e in results if e["date_utc"]]
    overview = {
        "emails": len(results),
        "first": min(dates) if dates else None,
        "last": max(dates) if dates else None,
        "with_attachments": sum(1 for e in results if e["attachments"]),
        "with_flags": sum(1 for e in results if e["flags"]),
        "coded": sum(1 for e in results if e["coding"].get("responsiveness")),
        "privileged": sum(1 for e in results if e["coding"].get("privileged")),
        "duplicates": len(results) - len({e["sha256"] for e in results}),
        "size": sum(e["size"] for e in results),
    }
    return render_template(
        "batch.html",
        batch=data,
        search=search,
        overview=overview,
        facets=_facets(data["id"], results, search["args"]),
        current_sha=None,
    )


def _facets(batch_id: str, results: list[dict], args: dict) -> list[dict]:
    """Facet groups (label, count, link adding the filter) over the current results."""

    def link(**changes) -> str:
        merged = {k: v for k, v in {**args, **changes}.items() if v}
        return url_for(".batch", batch_id=batch_id, **merged)

    def with_term(term: str) -> str:
        return link(q=f"{args.get('q', '')} {term}".strip())

    def top(counter: Counter, make_href, limit: int = 10) -> list[dict]:
        return [
            {"label": label, "count": n, "href": make_href(label)}
            for label, n in counter.most_common(limit)
        ]

    codes = Counter(e["coding"].get("responsiveness") or "uncoded" for e in results)
    coding = [
        {"label": label, "count": codes[value], "href": link(responsiveness=value),
         "active": args.get("responsiveness") == value}
        for value, label in [("uncoded", "Uncoded"), *RESPONSIVENESS.items()]
    ]
    for key, label in (("privileged", "Privileged"), ("hot", "Hot")):
        coding.append({"label": label, "count": sum(1 for e in results if e["coding"].get(key)),
                       "href": link(**{key: "1"}), "active": bool(args.get(key))})
    content = [
        {"label": "Has attachments", "count": sum(1 for e in results if e["attachments"]),
         "href": link(has_attachments="1"), "active": bool(args.get("has_attachments"))},
        {"label": "Has review flags", "count": sum(1 for e in results if e["flags"]),
         "href": link(has_flags="1"), "active": bool(args.get("has_flags"))},
    ]
    senders = Counter(parseaddr(e["from"])[1].lower() for e in results if parseaddr(e["from"])[1])
    domains = Counter(d for e in results for d in set(e["doc"]["domain"].split()))
    months = Counter(e["date_utc"][:7] for e in results if e["date_utc"])

    def month_href(month: str) -> str:
        year, mon = int(month[:4]), int(month[5:7])
        last = calendar.monthrange(year, mon)[1]
        return link(date_from=f"{month}-01", date_to=f"{month}-{last:02d}")

    return [
        {"title": "Coding", "items": coding},
        {"title": "Content", "items": content},
        {"title": "Senders", "items": top(senders, lambda a: with_term(f"from:{a}"))},
        {"title": "Domains", "items": top(domains, lambda d: with_term(f"domain:{d}"))},
        {"title": "Month sent (UTC)",
         "items": [{"label": m, "count": n, "href": month_href(m)} for m, n in sorted(months.items(), reverse=True)]},
    ]


@bp.get("/batch/<batch_id>/message/<sha256>")
def message(batch_id: str, sha256: str):
    data = _load_batch(batch_id)
    if not any(e["sha256"] == sha256 for e in data["entries"]):
        abort(404)
    search = _search(data["entries"], request.args)
    # Navigate within the search results; a message outside them navigates the full set.
    shown = search["results"]
    if not any(e["sha256"] == sha256 for e in shown):
        shown = data["entries"]
    index = next(i for i, e in enumerate(shown) if e["sha256"] == sha256)

    raw = _read_stored(sha256)
    msg = parse_eml(raw)
    review_data = review(raw, msg)
    return render_template(
        "view.html",
        msg=msg,
        review=review_data,
        sha256=sha256,
        filename=shown[index]["path"],
        size=len(raw),
        batch=data,
        search=search,
        shown=shown,
        current_sha=sha256,
        position=index + 1,
        hits=hit_counts(searchable(msg, review_data, shown[index]["path"]), search["terms"]),
        prev_entry=shown[index - 1] if index > 0 else None,
        coding=data["coding"].get(sha256, {}),
        next_entry=shown[index + 1] if index + 1 < len(shown) else None,
        raw_lines=_raw_lines(raw),
        raw_truncated=len(raw) > RAW_VIEW_LIMIT,
        pst_properties=_read_properties(sha256),
    )


RAW_VIEW_LIMIT = 2 * 1024 * 1024


def _raw_lines(raw: bytes) -> list[str]:
    """Source lines for the Raw tab; invalid UTF-8 bytes become visible \\xNN escapes."""
    return raw[:RAW_VIEW_LIMIT].decode("utf-8", "backslashreplace").splitlines()


def _properties_path(sha256: str) -> str:
    return os.path.join(current_app.config["UPLOAD_DIR"], "pst-properties", f"{sha256}.json")


def _read_properties(sha256: str) -> list[dict] | None:
    if not os.path.exists(_properties_path(sha256)):
        return None
    with open(_properties_path(sha256), encoding="utf-8") as f:
        return json.load(f)


@bp.get("/raw/<sha256>.eml")
def raw_download(sha256: str):
    return send_file(
        io.BytesIO(_read_stored(sha256)),
        mimetype="application/octet-stream",
        as_attachment=True,
        download_name=f"{sha256}.eml",
    )


@bp.post("/batch/<batch_id>/message/<sha256>/coding")
def save_coding(batch_id: str, sha256: str):
    data = _load_batch(batch_id)
    if not any(e["sha256"] == sha256 for e in data["entries"]):
        abort(404)
    form = request.form
    # Coding fields are prefixed so they never collide with search filters of the same name.
    responsiveness = form.get("code_responsiveness", "")
    if responsiveness and responsiveness not in RESPONSIVENESS:
        abort(400)
    coding = {
        "responsiveness": responsiveness,
        "privileged": bool(form.get("code_privileged")),
        "hot": bool(form.get("code_hot")),
        "tags": list(dict.fromkeys(t.strip() for t in form.get("code_tags", "").split(",") if t.strip())),
        "note": form.get("code_note", "").strip(),
    }
    if any(coding.values()):
        coding["updated_utc"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        data["coding"][sha256] = coding
    else:
        data["coding"].pop(sha256, None)
    _write_batch(batch_id, data)

    # Stay in the reviewer's result set; "Save and next" moves to the following document.
    search = _search(data["entries"], form)
    target = sha256
    if form.get("next"):
        order = [e["sha256"] for e in search["results"]] or [e["sha256"] for e in data["entries"]]
        if sha256 in order and order.index(sha256) + 1 < len(order):
            target = order[order.index(sha256) + 1]
    return redirect(url_for(".message", batch_id=batch_id, sha256=target, **search["args"]))


def _read_stored(sha256: str) -> bytes:
    """Raw bytes of a previously uploaded file; 404 for malformed or unknown ids."""
    if not SHA256_RE.fullmatch(sha256):
        abort(404)
    path = os.path.join(current_app.config["UPLOAD_DIR"], f"{sha256}.eml")
    if not os.path.exists(path):
        abort(404)
    with open(path, "rb") as f:
        return f.read()


@bp.get("/attachment/<sha256>/<int:index>")
def attachment(sha256: str, index: int):
    attachments = parse_eml(_read_stored(sha256))["attachments"]
    if index >= len(attachments):
        abort(404)

    att = attachments[index]
    return send_file(
        io.BytesIO(att["data"]),
        mimetype="application/octet-stream",
        as_attachment=True,
        download_name=att["filename"],
    )


@bp.get("/export/<sha256>.csv")
def export_csv(sha256: str):
    raw = _read_stored(sha256)
    data = review(raw, parse_eml(raw))
    return send_file(
        io.BytesIO(csv_text([data]).encode("utf-8-sig")),
        mimetype="text/csv",
        as_attachment=True,
        download_name=f"{data['doc_id']}.csv",
    )
