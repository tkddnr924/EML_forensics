"""Everlaw-style search over an opened set: query language, matching, highlighting.

Query nodes are tuples:
    ("term", field | None, text, kind)   kind: "word" | "prefix" | "phrase"
    ("and", [nodes]) / ("or", [nodes]) / ("not", node)
"""

import re
from functools import lru_cache
from html.parser import HTMLParser

from markupsafe import Markup, escape

FIELDS = {
    "from", "to", "cc", "bcc", "participant", "subject", "body",
    "attachment", "path", "messageid", "domain", "tag", "note",
}
DEFAULT_FIELDS = ("subject", "from", "to", "cc", "bcc", "body", "attachment", "path")
PARTICIPANT_FIELDS = ("from", "to", "cc", "bcc")
OPERATORS = {"AND", "OR", "NOT"}

TOKEN_RE = re.compile(r'\s*(?:(\()|(\))|(-)?(?:([A-Za-z]+):)?(?:"([^"]*)"|([^\s()"]+)))')


class QueryError(ValueError):
    pass


def _tokens(query: str) -> list[tuple]:
    tokens, pos = [], 0
    query = query.strip()
    while pos < len(query):
        m = TOKEN_RE.match(query, pos)
        if not m or m.end() == pos:
            raise QueryError(f"unexpected character at position {pos + 1}")
        pos = m.end()
        lparen, rparen, neg, field, phrase, word = m.groups()
        if lparen:
            tokens.append(("(",))
        elif rparen:
            tokens.append((")",))
        elif word in OPERATORS and not neg and not field:
            tokens.append(("op", word))
        else:
            tokens.append(("term", bool(neg), field, phrase, word))
    return tokens


def _term(field: str | None, phrase: str | None, word: str | None) -> tuple:
    if field and field.lower() not in FIELDS:
        # Not a search field (e.g. "https://..."): search the text as written.
        word = f"{field}:{phrase if phrase is not None else word}"
        field, phrase = None, None
    field = field.lower() if field else None
    if phrase is not None:
        if not phrase.strip():
            raise QueryError("empty phrase")
        return ("term", field, phrase, "phrase")
    if word.endswith("*") and len(word) > 1:
        return ("term", field, word[:-1], "prefix")
    return ("term", field, word, "word")


def parse_query(query: str) -> tuple | None:
    """Parse a query string; None for an empty query. Raises QueryError."""
    tokens = _tokens(query)
    if not tokens:
        return None
    pos = 0

    def peek():
        return tokens[pos] if pos < len(tokens) else None

    def take():
        nonlocal pos
        pos += 1
        return tokens[pos - 1]

    def parse_or():
        items = [parse_and()]
        while peek() == ("op", "OR"):
            take()
            items.append(parse_and())
        return items[0] if len(items) == 1 else ("or", items)

    def parse_and():
        items = [parse_not()]
        while peek() is not None and peek() not in ((")",), ("op", "OR")):
            if peek() == ("op", "AND"):
                take()
            items.append(parse_not())
        return items[0] if len(items) == 1 else ("and", items)

    def parse_not():
        if peek() == ("op", "NOT"):
            take()
            return ("not", parse_not())
        return parse_atom()

    def parse_atom():
        token = peek()
        if token is None:
            raise QueryError("the query ends where a search term was expected")
        if token == ("(",):
            take()
            node = parse_or()
            if peek() != (")",):
                raise QueryError("missing closing parenthesis")
            take()
            return node
        if token[0] == "term":
            take()
            _, neg, field, phrase, word = token
            node = _term(field, phrase, word)
            return ("not", node) if neg else node
        raise QueryError(f"unexpected {'parenthesis' if token == (')',) else token[1]}")

    node = parse_or()
    if peek() is not None:
        raise QueryError("unexpected closing parenthesis")
    return node


@lru_cache(maxsize=512)
def _pattern(text: str, kind: str) -> re.Pattern:
    words = text.split() if kind == "phrase" else [text]
    body = r"\s+".join(re.escape(w) for w in words)
    if not text.isascii():
        # Korean and other scripts attach particles to words: match as substring.
        return re.compile(body, re.IGNORECASE)
    tail = r"\w*" if kind == "prefix" else r"(?!\w)"
    return re.compile(rf"(?<!\w){body}{tail}", re.IGNORECASE)


def _fields(field: str | None) -> tuple:
    if field is None:
        return DEFAULT_FIELDS
    if field == "participant":
        return PARTICIPANT_FIELDS
    return (field,)


def matches(node: tuple | None, doc: dict) -> bool:
    if node is None:
        return True
    kind = node[0]
    if kind == "and":
        return all(matches(n, doc) for n in node[1])
    if kind == "or":
        return any(matches(n, doc) for n in node[1])
    if kind == "not":
        return not matches(node[1], doc)
    _, field, text, term_kind = node
    if field == "domain":
        wanted = text.lower().lstrip("@")
        return any(d == wanted or d.endswith("." + wanted) for d in doc["domain"].split())
    pattern = _pattern(text, term_kind)
    return any(pattern.search(doc.get(f) or "") for f in _fields(field))


def query_terms(node: tuple | None) -> dict[str, list[re.Pattern]]:
    """Patterns of positive (non-negated) terms per field, for highlighting."""
    terms: dict[str, list[re.Pattern]] = {}

    def walk(n, negated=False):
        if n is None:
            return
        if n[0] in ("and", "or"):
            for child in n[1]:
                walk(child, negated)
        elif n[0] == "not":
            walk(n[1], not negated)
        elif not negated and n[1] != "domain":
            for f in _fields(n[1]):
                terms.setdefault(f, []).append(_pattern(n[2], n[3]))

    walk(node)
    return terms


def _spans(text: str, patterns: list[re.Pattern]) -> list[tuple[int, int]]:
    spans = sorted(m.span() for p in patterns for m in p.finditer(text) if m.end() > m.start())
    merged: list[list[int]] = []
    for start, end in spans:
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return [(s, e) for s, e in merged]


def highlight(text: str | None, patterns: list[re.Pattern] | None) -> Markup:
    """HTML-escaped text with search hits wrapped in <mark>."""
    text = text or ""
    if not patterns:
        return escape(text)
    out, last = [], 0
    for start, end in _spans(text, patterns):
        out.append(escape(text[last:start]))
        out.append(Markup("<mark>%s</mark>") % text[start:end])
        last = end
    out.append(escape(text[last:]))
    return Markup("").join(out)


def snippet(text: str | None, patterns: list[re.Pattern] | None, width: int = 70) -> Markup | None:
    """Short context around the first hit, or None when there is no hit."""
    text = " ".join((text or "").split())
    spans = _spans(text, patterns or [])
    if not spans:
        return None
    start, end = spans[0]
    left = max(0, start - width // 2)
    right = min(len(text), end + width)
    prefix = "…" if left else ""
    suffix = "…" if right < len(text) else ""
    return Markup("%s%s%s") % (prefix, highlight(text[left:right], patterns), suffix)


def hit_counts(doc: dict, terms: dict[str, list[re.Pattern]]) -> dict[str, int]:
    counts = {}
    for field, patterns in terms.items():
        n = len(_spans(doc.get(field) or "", patterns))
        if n:
            counts[field] = n
    return counts


class _TextExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "head"):
            self._skip += 1

    def handle_endtag(self, tag):
        if tag in ("script", "style", "head") and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if not self._skip:
            self.parts.append(data)


def html_text(html: str) -> str:
    parser = _TextExtractor()
    parser.feed(html)
    return " ".join(" ".join(parser.parts).split())


def searchable(msg: dict, review_data: dict, path: str) -> dict:
    """Fields a query can match, from `parse_eml()` and `ediscovery.review()` output."""
    meta = dict(review_data["metadata"])
    return {
        "subject": msg["subject"] or "",
        "from": meta["From"],
        "to": meta["To"],
        "cc": meta["Cc"],
        "bcc": meta["Bcc"],
        "body": msg["body_text"] or html_text(msg["body_html"] or ""),
        "attachment": " ".join(a["filename"] for a in msg["attachments"]),
        "path": path,
        "messageid": msg["message_id"] or "",
        "domain": " ".join(domain for domain, _ in review_data["domains"]),
    }
