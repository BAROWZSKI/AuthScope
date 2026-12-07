"""Tool-specific parsing; persist only safe, bounded metadata, not raw HTTP bodies."""
import json
import re
from urllib.parse import urlsplit, urljoin
from .har_parser import clean_path, is_in_scope

MAX_RESULTS = 1000


def safe_host(host, project):
    return is_in_scope(host or "", project["scope_host"], bool(project["include_subdomains"]))


def safe_url(value, project):
    if not isinstance(value, str) or len(value) > 4096:
        return None
    try:
        p = urlsplit(value)
        if p.scheme not in ("http", "https") or not p.hostname or not safe_host(p.hostname, project):
            return None
        if p.username or p.password: return None
        path = clean_path(p.path or "/")
        port = ":" + str(p.port) if p.port else ""
        return f"{p.scheme}://{p.hostname}{port}{path}"
    except (ValueError, TypeError):
        return None


def safe_finding(tool, value, title="", detail="", severity=""):
    # Store only bounded output, never raw request/response or token values.
    return {"tool":tool, "value":value[:600], "title":str(title)[:140], "detail":str(detail)[:200], "severity":str(severity)[:16]}


def parse_line(tool, line, project):
    try:
        obj = json.loads(line)
    except (ValueError, TypeError):
        return None
    if not isinstance(obj, dict):
        return None
    if tool == "subfinder":
        hostname = str(obj.get("host", "")).lower().rstrip(".")
        if not re.fullmatch(r"[a-z0-9.-]{1,253}", hostname) or not safe_host(hostname, project):
            return None
        sources = obj.get("sources", [])
        if not isinstance(sources, list): sources = []
        sources = [v for v in sources[:6] if isinstance(v,str) and re.fullmatch(r"[\w-]{1,30}", v)]
        return safe_finding(tool, hostname, "Subdomain", ", ".join(sources))
    if tool == "katana":
        req = obj.get("request") if isinstance(obj.get("request"), dict) else {}
        endpoint = req.get("endpoint") or obj.get("endpoint") or obj.get("url")
        url = safe_url(endpoint, project)
        if url:
            return safe_finding(tool, url, "Discovered URL", req.get("method", "GET"))
    if tool == "nuclei":
        url = safe_url(obj.get("matched-at") or obj.get("matched") or obj.get("host"), project)
        if url:
            info = obj.get("info") if isinstance(obj.get("info"), dict) else {}
            name = re.sub(r"[^\w ./:()-]", "", str(info.get("name", "Nuclei match")))[:140]
            severity = str(info.get("severity", "info")).lower()
            if severity not in {"info","low","medium","high","critical"}: severity = "info"
            template_id = str(obj.get("template-id", ""))[:120]
            return safe_finding(tool, url + " # " + template_id, name, template_id, severity)
    return None


def parse_dirsearch_report(path, project, target=""):
    if not path.exists() or path.stat().st_size > 5 * 1024 * 1024:
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (ValueError, OSError):
        return []
    if isinstance(data, dict):
        # dirsearch JSON reports may be keyed by URL with per-host result lists.
        raw = data.get("results", data)
        if isinstance(raw, dict):
            entries = [v for values in raw.values() if isinstance(values, list) for v in values]
        elif isinstance(raw, list):
            entries = raw
        else: entries = []
    elif isinstance(data, list): entries = data
    else: entries = []
    results = []
    for entry in entries[:MAX_RESULTS]:
        if not isinstance(entry, dict): continue
        raw_url = entry.get("url") or entry.get("path")
        if isinstance(raw_url, str) and raw_url.startswith("/") and target:
            raw_url = urljoin(target + "/", raw_url)
        url = safe_url(raw_url, project)
        if not url: continue
        status = entry.get("status") or entry.get("status_code") or ""
        if isinstance(status, int) and 100 <= status <= 599: status = str(status)
        results.append(safe_finding("dirsearch", url, "Discovered path", str(status)[:3]))
    return results
