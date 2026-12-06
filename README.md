# EML Forensics

Flask web app for inspecting `.eml` files: headers, plain/HTML body, and attachments (with download).

Tabs: HTML / Plain text / All headers / Analysis (Received path, X- headers) / eDiscovery (review flags, metadata, participants, thread, family, hashes, CSV export).

## Run

With uv:

```sh
uv sync
uv run flask --app eml_viewer run
```

With pip (Python 3.12+):

```sh
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
flask --app eml_viewer run
```

Open http://127.0.0.1:5000 and open an `.eml` / `.pst` file or a folder.

`requirements.txt` is generated from `uv.lock`; after changing dependencies in `pyproject.toml`, regenerate it:

```sh
uv export --no-hashes --no-dev --no-emit-project --format requirements-txt -o requirements.txt
```

## Notes

- HTML bodies render in a sandboxed `<iframe srcdoc>` under a Content-Security-Policy that blocks scripts and remote images (no tracking pixels are fetched).
- Uploaded files are stored as `instance/uploads/<sha256>.eml` so attachments can be downloaded later. They are not cleaned up automatically.
- Attachments are always served as `application/octet-stream` with `Content-Disposition: attachment`.
- Open one file or a whole folder (`webkitdirectory`, subfolders included); non-.eml files are skipped and listed. A selection is stored as a batch (`instance/uploads/batches/<id>.json`) so viewer URLs are plain GET links: `/batch/<id>` (list + overview) and `/batch/<id>/message/<sha256>`.
- Upload size limit: 200 MB per selection (`MAX_CONTENT_LENGTH`), up to 10,000 files (`MAX_FORM_PARTS`).
- Batches: each opened selection is numbered (`BATCH-0001`, …) with a name (top folder, or file name) and open time; reopening the same selection keeps its number. `/batches` lists all batches; the top-bar breadcrumb (Batches / batch / Doc ID) leads back to the batch overview. `/batch/<id>/export.csv` downloads one load file for the whole batch. Batches saved before numbering existed are numbered by file time and re-indexed the first time they are listed or opened.
- Search (list pane): Everlaw-style query language with fields (`from:` `to:` `cc:` `bcc:` `participant:` `subject:` `body:` `attachment:` `path:` `messageid:` `domain:`), `AND` (implicit) / `OR` / `NOT` / `-`, parentheses, `"phrases"` and `word*` wildcards, plus date / attachment / review-flag filters. ASCII words match whole words; Korean matches inside words. Search parameters stay on every link, so Previous / Next walk the results.
- Reviewer coding (per document, stored in the batch JSON): Responsiveness (Responsive / Not responsive / Needs review), Privileged, Hot, tags, note. "Save and next" stays within the current search results. Filters for coding, `tag:` / `note:` in queries, Coding and Tags columns in the Documents table, and Responsiveness / Privileged / Hot / Tags / ReviewNote columns in the batch load file. Single-user local tool: no login or CSRF protection.
- PST (Outlook archives) via `libpff-python` (pypff, LGPL-3.0): email items (`IPM.Note*`, meeting requests, reports) are rebuilt as .eml (original transport headers when the item has them, otherwise headers rebuilt from MAPI properties and the recipient table) with fixed MIME boundaries so the same store always gives the same hashes. Provenance is kept in `X-Eml-Forensics-Source` (shown as the "Source" metadata field and CSV column); anything that could not be extracted (embedded messages, unreadable attachments, RTF-only bodies) becomes an `X-Eml-Forensics-Warning` review flag. Calendar, contacts, tasks, notes, journal and other items are listed per batch under "Non-email items", not reviewed. Large PSTs: "Open from a path on this computer" (`POST /open-path`, loopback clients only) reads files directly without upload.
- Fonts (Public Sans, IBM Plex Mono) are self-hosted in `eml_viewer/static/fonts/` under the SIL Open Font License 1.1 (license files alongside). The app makes no third-party requests.
- eDiscovery CSV export: `GET /export/<sha256>.csv`, one row per family member, UTF-8 with BOM (Excel-friendly). Document IDs (`EML-<12 hex>` / `.0001`) and the dedup hash are this tool's own scheme, not compatible with Relativity/Nuix.
- Raw tab: exact bytes of the stored .eml with line numbers (invalid UTF-8 shown as `\xNN`, first 2 MB on screen) and `GET /raw/<sha256>.eml` to download it. For PST documents it also lists every MAPI property of the original item (tag, name, type, size, value), captured at import time in `instance/uploads/pst-properties/`; named properties (0x8000+) are labelled but not resolved, because libpff's Python binding does not expose the name map.
