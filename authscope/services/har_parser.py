"""Read HAR 1.2 data. Persist metadata, never raw credentials or body values."""
from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import parse_qsl, unquote, urlsplit

MAX_ENTRIES = 2500
MAX_KEY_PATHS = 48
MAX_PATH_LENGTH = 600
MAX_ARRAY_SCAN = 3
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", re.I)
HEX_ID = re.compile(r"^[0-9a-f]{24,64}$", re.I)
ULID = re.compile(r"^[0-9A-HJKMNP-TV-Z]{26}$")
JWT = re.compile(r"^[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}(?:\.[A-Za-z0-9_-]+)?$")
TOKEN_SECTIONS = {"token", "tokens", "reset", "reset-password", "verify", "verification", "activate", "activation", "magic-link", "invitation", "invite", "callback"}


@dataclass(frozen=True)
class ImportReport:
    rows: list[dict]
    total: int
    out_of_scope: int
    malformed: int


def normalize_scope(raw: str) -> str:
    """Accept host or scheme://host, but not arbitrary URLs/path/globs."""
    raw = raw.strip().lower()
    if not raw or any(x in raw for x in ("*", "?", "#", "@", "\\")):
        raise ValueError("Hedef yalnızca bir hostname veya IP olmalı; wildcard girme.")
    candidate = raw if "://" in raw else "http://" + raw
    try:
        url = urlsplit(candidate)
        if url.scheme not in {"http", "https"} or not url.hostname or url.username or url.password:
            raise ValueError
        if url.path not in {"", "/"} or url.query or url.fragment or url.port is not None:
            raise ValueError
        host = url.hostname.rstrip(".")
        if len(host) > 253:
            raise ValueError
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*", host):
                raise ValueError
        return host
    except (ValueError, TypeError) as exc:
        raise ValueError("Geçersiz hedef. Örnek: api.example.test") from exc


def is_in_scope(host: str, scope: str, include_subdomains: bool) -> bool:
    host = host.lower().rstrip(".")
    return host == scope or (include_subdomains and host.endswith("." + scope))


def clean_path(path: str) -> str:
    """Mask obvious URL path tokens. URL paths may still contain PII; warn users."""
    items = (path or "/").split("/")
    cleaned = []
    prev = ""
    for item in items:
        decoded = unquote(item)
        if prev in TOKEN_SECTIONS or JWT.fullmatch(decoded) or len(decoded) > 100:
            cleaned.append("{redacted}")
        else:
            cleaned.append(item[:100])
        prev = decoded.lower()
    result = "/".join(cleaned)
    return (result or "/")[:MAX_PATH_LENGTH]


def route_pattern(path: str) -> str:
    output = []
    for component in path.split("/"):
        raw = unquote(component)
        if component == "{redacted}":
            output.append(component)
        elif raw.isdecimal() and len(raw) <= 20:
            output.append("{id}")
        elif UUID.fullmatch(raw):
            output.append("{uuid}")
        elif HEX_ID.fullmatch(raw):
            output.append("{hex_id}")
        elif ULID.fullmatch(raw):
            output.append("{ulid}")
        else:
            output.append(component)
    return "/".join(output)


def _header_value(items: object, name: str) -> str:
    if not isinstance(items, list):
        return ""
    for header in items[:200]:
        if isinstance(header, Mapping) and str(header.get("name", "")).lower() == name:
            return str(header.get("value", ""))[:500]
    return ""


def _auth_kind(req: Mapping) -> str:
    authorization = _header_value(req.get("headers"), "authorization").strip()
    if authorization:
        scheme = authorization.partition(" ")[0].lower()
        return {"bearer": "Bearer", "basic": "Basic", "digest": "Digest"}.get(scheme, "Authorization header")
    if _header_value(req.get("headers"), "cookie") or req.get("cookies"):
        return "Cookie"
    return "None observed"


def _safe_key(key: str) -> str:
    key = str(key)
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]{0,55}", key):
        return "{dynamic_key}"
    return key


def _json_fields(value: object, prefix: str = "", depth: int = 0, result: list[str] | None = None) -> list[str]:
    if result is None:
        result = []
    if depth >= 4 or len(result) >= MAX_KEY_PATHS:
        return result
    if isinstance(value, Mapping):
        for key, child in list(value.items())[:MAX_KEY_PATHS]:
            name = f"{prefix}.{_safe_key(key)}" if prefix else _safe_key(key)
            if name not in result:
                result.append(name)
            if len(result) >= MAX_KEY_PATHS:
                break
            _json_fields(child, name, depth + 1, result)
    elif isinstance(value, list):
        for child in value[:MAX_ARRAY_SCAN]:
            _json_fields(child, f"{prefix}[]", depth + 1, result)
    return result


def _shape_keys(body: object, mime: str, encoding: str = "") -> list[str]:
    if encoding.lower() == "base64" or not isinstance(body, str) or len(body) > 500_000:
        return []
    if "json" not in mime.lower() and not body.lstrip().startswith(("{", "[")):
        return []
    try:
        parsed = json.loads(body)
    except (ValueError, RecursionError):
        return []
    return _json_fields(parsed)


def _parse_entry(entry: object, scope: str, include_subdomains: bool) -> tuple[str, dict | None]:
    if not isinstance(entry, Mapping):
        return "malformed", None
    req, resp = entry.get("request"), entry.get("response")
    if not isinstance(req, Mapping) or not isinstance(resp, Mapping):
        return "malformed", None
    try:
        url = urlsplit(str(req.get("url", "")))
        host = (url.hostname or "").lower().rstrip(".")
        if url.scheme not in {"http", "https"} or not host or url.username or url.password:
            return "malformed", None
        port = url.port  # validates malformed port
        method = str(req.get("method", "")).upper()
        if not re.fullmatch(r"[A-Z]{3,15}", method):
            return "malformed", None
    except ValueError:
        return "malformed", None
    if not is_in_scope(host, scope, include_subdomains):
        return "out_of_scope", None
    request_content = req.get("postData") if isinstance(req.get("postData"), Mapping) else {}
    response_content = resp.get("content") if isinstance(resp.get("content"), Mapping) else {}
    req_mime = str(request_content.get("mimeType") or _header_value(req.get("headers"), "content-type"))[:100]
    resp_mime = str(response_content.get("mimeType") or _header_value(resp.get("headers"), "content-type"))[:100]
    query_names = set()
    for k, _ in parse_qsl(url.query, keep_blank_values=True, max_num_fields=300):
        query_names.add(_safe_key(k))
    # Never store query values, cookies, authorization headers, or raw request/response bodies.
    try:
        status = int(resp.get("status", 0))
        status = status if 100 <= status <= 599 else 0
    except (TypeError, ValueError):
        status = 0
    try:
        duration = float(entry.get("time", 0))
        duration = round(duration, 1) if 0 <= duration <= 3_600_000 else None
    except (TypeError, ValueError):
        duration = None
    path = clean_path(url.path)
    return "ok", {
        "host": host,
        "scheme": url.scheme,
        "port": port,
        "method": method,
        "path": path,
        "route": route_pattern(path),
        "query_keys": json.dumps(sorted(query_names), ensure_ascii=False),
        "request_fields": json.dumps(_shape_keys(request_content.get("text"), req_mime), ensure_ascii=False),
        "response_fields": json.dumps(_shape_keys(response_content.get("text"), resp_mime, str(response_content.get("encoding", ""))), ensure_ascii=False),
        "auth_kind": _auth_kind(req),
        "request_mime": req_mime,
        "response_mime": resp_mime,
        "status": status,
        "duration_ms": duration,
    }


def parse_har(data: bytes, scope_host: str, include_subdomains: bool) -> ImportReport:
    try:
        document = json.loads(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError("HAR dosyası geçerli UTF-8 JSON değil.") from exc
    if not isinstance(document, Mapping) or not isinstance(document.get("log"), Mapping):
        raise ValueError("HAR formatı bekleniyor: log.entries alanı bulunamadı.")
    entries = document["log"].get("entries")
    if not isinstance(entries, list):
        raise ValueError("HAR içinde log.entries listesi bulunamadı.")
    if len(entries) > MAX_ENTRIES:
        raise ValueError(f"Bir HAR dosyasında en fazla {MAX_ENTRIES} istek destekleniyor.")
    rows: list[dict] = []
    counts = {"out_of_scope": 0, "malformed": 0}
    for entry in entries:
        try:
            result, row = _parse_entry(entry, scope_host, include_subdomains)
        except (ValueError, TypeError, RecursionError):
            result, row = "malformed", None
        if result == "ok":
            rows.append(row)
        else:
            counts[result] += 1
    return ImportReport(rows, len(entries), counts["out_of_scope"], counts["malformed"])


def candidate_reason(route: str) -> str | None:
    """Only a prioritization hint; cannot determine authorization or vulnerability."""
    route = route.lower()
    if not route.startswith("/api/"):
        return None
    if not any(k in route for k in ("{id}", "{uuid}", "{hex_id}", "{ulid}")):
        return None
    return "Kaynak kimliği içeriyor; sahiplik/erişim kontrolü için inceleme adayı"
