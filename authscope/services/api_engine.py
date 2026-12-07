"""Bounded, same-scope HTTP replay and authorization comparison for owner-operated tests.

Never persist supplied authentication credentials. Do not use as an SSRF boundary for
untrusted users: the local UI and the project scope must both be trusted.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit, parse_qsl

import httpx
from .har_parser import is_in_scope, route_pattern, clean_path

MAX_BODY = 8_192
MAX_RESPONSE = 32_768
MAX_HAR_REQUESTS = 100
METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}
SENSITIVE_QUERY = {"token", "apikey", "api_key", "access_token", "key", "secret", "password", "jwt", "session", "auth", "code"}
REDACT_KEYS = {"password", "password_hash", "token", "access_token", "refresh_token", "secret", "authorization", "cookie", "email", "address", "phone", "name", "credit_card", "card_number", "ssn", "api_key"}
ID_KEYS = re.compile(r"(?:^|_)(?:id|uuid|guid|key|number)$|(?:user|order|invoice|account|customer|document|owner|profile|tenant)_?id$", re.I)
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)


def _project(project, key):
    return project[key]


def validate_url(url: str, project, *, require_network: bool = False, public_enabled: bool = False) -> str:
    """Validate project scope; for network execution check resolution as best effort."""
    if not isinstance(url, str) or not 8 <= len(url) <= 2000 or any(ord(c) < 32 or ord(c) == 127 for c in url):
        raise ValueError("Enter a valid HTTP URL (max 2000 characters).")
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError as exc:
        raise ValueError("Malformed URL/port.") from exc
    if parts.scheme not in ("http", "https") or not host or parts.username or parts.password or parts.fragment:
        raise ValueError("Only http(s) URLs without embedded credentials/fragments are allowed.")
    lab = bool(_project(project,"lab_mode"))
    equivalent_loopback = lab and host in ("localhost", "127.0.0.1", "::1") and _project(project,"scope_host") in ("localhost", "127.0.0.1", "::1")
    if not (equivalent_loopback or is_in_scope(host, _project(project,"scope_host"), bool(_project(project,"include_subdomains")))):
        raise ValueError("This URL is outside the declared project scope.")
    for key, _ in parse_qsl(parts.query, keep_blank_values=True):
        if key.lower() in SENSITIVE_QUERY:
            raise ValueError("Sensitive URL query parameters must not be stored in request templates.")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if lab:
        if host not in ("localhost", "127.0.0.1", "::1"):
            raise ValueError("Lab projects may only send requests to the loopback host.")
        if port not in (8765, 5001, 8000, 8080, 8443, 80, 443, None):
            raise ValueError("This lab port is not on the permitted list.")
    else:
        if require_network and not public_enabled:
            raise ValueError("Public API replay is disabled. Set AUTHSCOPE_ENABLE_PUBLIC_API_TESTS=1 only for authorized targets.")
        if port not in (None, 80, 443):
            raise ValueError("Only standard HTTP(S) ports are allowed for non-lab tests.")
        if ip and not ip.is_global:
            raise ValueError("Private, loopback or reserved IPs require lab mode.")
        if require_network:
            try:
                info = socket.getaddrinfo(host, port or (443 if parts.scheme=="https" else 80), type=socket.SOCK_STREAM)
            except OSError as exc:
                raise ValueError("Target DNS resolution failed.") from exc
            if not info or any(not ipaddress.ip_address(i[4][0]).is_global for i in info):
                raise ValueError("Target DNS resolution includes a non-public IP; blocked.")
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))


def candidate_ids(url: str, body: str = "") -> list[str]:
    parts = urlsplit(url)
    segments = [p for p in parts.path.split("/") if p]
    hits = []
    for idx, seg in enumerate(segments):
        if seg.isdecimal() or UUID_RE.fullmatch(seg):
            hits.append(f"Path: /{segments[idx-1] if idx else 'root'}/{seg}")
    for key, val in parse_qsl(parts.query):
        if ID_KEYS.search(key) or UUID_RE.fullmatch(val) or (val.isdecimal() and key.lower() not in ("page", "limit", "size", "offset")):
            hits.append("Query key: " + key[:45])
    if body and len(body) <= MAX_BODY:
        try:
            obj = json.loads(body)
            if isinstance(obj, dict):
                hits += ["JSON field: " + k[:45] for k in obj if ID_KEYS.search(k)]
        except (ValueError, TypeError):
            pass
    return hits[:15]


def _mask(value, depth=0):
    if depth > 6:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        return {str(k)[:90]: "[REDACTED]" if str(k).lower() in REDACT_KEYS or any(x in str(k).lower() for x in ("password", "secret", "token")) else _mask(v, depth+1) for k,v in list(value.items())[:80]}
    if isinstance(value, list):
        return [_mask(x, depth+1) for x in value[:25]]
    if isinstance(value, str):
        return value[:250]
    return value


def json_keys(value, prefix="", depth=0):
    if depth > 5: return []
    if isinstance(value, dict):
        found=[]
        for key, item in list(value.items())[:80]:
            path = f"{prefix}.{key}" if prefix else str(key)
            found.append(path)
            found += json_keys(item, path, depth+1)
        return found[:200]
    if isinstance(value,list) and value:
        return json_keys(value[0], prefix + "[]", depth+1)
    return []


@dataclass(frozen=True)
class ResponseSummary:
    status: int
    json_fields: list[str]
    redacted_preview: str
    body_sha256: str
    error: str = ""

    def to_dict(self):
        return {"status":self.status,"json_fields":self.json_fields,
                "redacted_preview":self.redacted_preview,"body_sha256":self.body_sha256,"error":self.error}


def parse_auth_token(raw, kind):
    raw = (raw or "").strip()
    if not raw or len(raw) > 2500 or any(c in raw for c in "\r\n\0"):
        raise ValueError("Authentication value is missing, oversized, or malformed.")
    if kind == "bearer":
        return {"Authorization": "Bearer " + raw.removeprefix("Bearer ")}
    if kind == "cookie":
        return {"Cookie": raw}
    raise ValueError("Supported authentication modes: bearer, cookie.")


def _request(method, url, project, token, auth_kind, *, body=None, public_enabled=False):
    target = validate_url(url,project,require_network=True,public_enabled=public_enabled)
    headers = parse_auth_token(token,auth_kind)
    headers.update({"Accept":"application/json", "User-Agent":"AuthScope-Lab/1.0"})
    if body is not None:
        if len(body)>MAX_BODY: raise ValueError("Request body is too large.")
        headers["Content-Type"]="application/json"
    try:
        # Never follow redirects or inherit HTTP(S)_PROXY from the analyst's environment.
        with httpx.Client(timeout=httpx.Timeout(5.0,connect=3.0), follow_redirects=False, trust_env=False) as client:
            with client.stream(method, target, headers=headers, content=body) as resp:
                data = b""
                for block in resp.iter_bytes():
                    data += block
                    if len(data)>MAX_RESPONSE:
                        break
                status=resp.status_code
                mime=resp.headers.get("content-type", "")
    except httpx.RequestError as exc:
        return ResponseSummary(0, [], "", "", f"Network request failed: {type(exc).__name__}")
    sha=hashlib.sha256(data).hexdigest()
    preview="[Binary or non-JSON response]"
    keys=[]
    if "json" in mime.lower() or data.lstrip().startswith((b"{",b"[")):
        try:
            parsed=json.loads(data)
            keys=json_keys(parsed)
            preview=json.dumps(_mask(parsed),ensure_ascii=False,indent=2)[:2500]
        except (ValueError, UnicodeDecodeError):
            preview="[Invalid or truncated JSON response]"
    return ResponseSummary(status,keys,preview,sha)


def _success(r):
    return 200 <= r.status < 300


def run_authorization_test(test_type, project, template, *, token_a, token_b="", auth_kind="bearer", expected_fields="", public_enabled=False):
    url=validate_url(template["url"],project)
    method=template["method"].upper()
    if test_type not in ("bola", "bfla", "bopla_read", "replay"):
        raise ValueError("Unknown API test mode.")
    if method != "GET":
        raise ValueError("Comparison/replay MVP permits only GET requests; this prevents unexpected mutations.")
    baseline=_request("GET",url,project,token_a,auth_kind,public_enabled=public_enabled)
    result={"test_type":test_type,"method":method,"url":url,"baseline":baseline.to_dict(),"candidate":None,
            "verdict":"inconclusive","reason":"", "expected_fields":[],"id_candidates":candidate_ids(url)}
    if baseline.error:
        result["reason"]="Baseline request failed: " + baseline.error
        return result
    if test_type == "replay":
        result.update(verdict="observed", reason="GET replay completed; inspect the response. Not a vulnerability assertion.")
        return result
    if test_type == "bopla_read":
        fields=[x.strip() for x in expected_fields.split(",") if x.strip()][:20]
        if not fields or any(not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.\[\]]{0,90}", x) for x in fields):
            raise ValueError("Enter comma-separated JSON fields such as role, internal_score, password_hash.")
        observed=[f for f in fields if any(k==f or k.endswith("."+f) for k in baseline.json_fields)]
        result["expected_fields"]=fields
        result["observed_fields"]=observed
        result["verdict"]="potential" if _success(baseline) and observed else "not_observed"
        result["reason"]=("Fields were included in the response; verify whether this identity is allowed to read them." if observed else "Selected fields were not present in the response.")
        return result
    if not token_b or token_a.strip() == token_b.strip():
        raise ValueError("Use two different owned test identities for BOLA/BFLA comparisons.")
    candidate=_request("GET",url,project,token_b,auth_kind,public_enabled=public_enabled)
    result["candidate"]=candidate.to_dict()
    result["comparison"]={"same_response_hash": bool(baseline.body_sha256 and baseline.body_sha256==candidate.body_sha256),
                           "shared_json_fields": sorted(set(baseline.json_fields).intersection(candidate.json_fields))[:30]}
    if candidate.error:
        result["reason"]="Comparison request failed: " + candidate.error
    elif not _success(baseline):
        result["reason"]="Privileged/owner baseline did not succeed, so authorization cannot be evaluated."
    elif _success(candidate):
        result["verdict"]="potential"
        label="other user" if test_type=="bola" else "lower-privilege user"
        same=" The response body hashes match." if result["comparison"]["same_response_hash"] else " Response bodies differ."
        result["reason"]=(f"Both baseline and {label} received 2xx." + same + " Inspect resource ownership, access rules and returned data before confirming a vulnerability.")
    elif candidate.status in (401,403,404):
        result["verdict"]="denied"
        result["reason"]="Comparison identity was denied/not found. No unauthorized read was observed in this test."
    else:
        result["reason"]="Unexpected comparison response; investigate manually."
    return result


def run_lab_mass_assignment(project, *, token, auth_kind="bearer", public_enabled=False):
    """Lab-only, state-changing test of the intentionally vulnerable /api/profile endpoint.

    Writes `role=admin` and restores the observed original value afterwards.
    The loopback fixture resets state on restart; this does not support public targets.
    """
    if not bool(project["lab_mode"]):
        raise ValueError("Mass assignment write tests are restricted to explicit loopback lab projects.")
    url="http://127.0.0.1:8765/api/profile"
    if project["scope_host"] not in ("localhost","127.0.0.1","::1"):
        raise ValueError("Invalid loopback scope.")
    baseline=_request("GET",url,project,token,auth_kind)
    if not (baseline.status==200 and baseline.redacted_preview.startswith("{")):
        raise ValueError("Cannot read original profile with supplied test identity.")
    try:
        before=json.loads(baseline.redacted_preview)
        role=before.get("role")
        if not isinstance(role,str) or len(role)>40:
            raise ValueError
    except (ValueError,TypeError):
        raise ValueError("The lab baseline response must contain a readable role.")
    if role == "admin":
        raise ValueError("Use an ordinary lab user, not admin, for this test.")
    injected=_request("PATCH",url,project,token,auth_kind,body=json.dumps({"role":"admin"}))
    changed=_request("GET",url,project,token,auth_kind)
    observed_role=None
    try: observed_role=json.loads(changed.redacted_preview).get("role")
    except (ValueError,TypeError,AttributeError): pass
    finally:
        # Restore the known original role even if verification failed.
        _request("PATCH",url,project,token,auth_kind,body=json.dumps({"role":role}))
    return {"test_type":"bopla_write_lab", "method":"PATCH", "url":url,"baseline":baseline.to_dict(),
            "candidate":changed.to_dict(), "injection_status":injected.status,
            "verdict":"potential" if observed_role=="admin" and _success(injected) else "not_observed",
            "reason":("Role changed to admin following unauthorized mass assignment; lab role was restored." if observed_role=="admin" and _success(injected)
                      else "Role was not confirmed to have changed. Lab role restoration was attempted."),
            "expected_fields":["role"],"id_candidates":[]}


def templates_from_har(raw:bytes, project) -> tuple[list[dict],int]:
    if len(raw)>6_000_000: raise ValueError("HAR maximum size is 6 MB.")
    try:
        log=json.loads(raw)
        entries=log["log"]["entries"]
        if not isinstance(entries,list): raise TypeError
    except (ValueError,TypeError,KeyError) as exc:
        raise ValueError("Expected a valid HAR 1.2 file containing log.entries.") from exc
    templates=[]
    seen=set()
    for entry in entries[:2500]:
        try:
            req=entry["request"]
            method=str(req["method"]).upper()
            if method not in METHODS: continue
            parsed=urlsplit(str(req["url"]))
            # Strip all query VALUES (can contain secrets); preserve only safe key names.
            target=urlunsplit((parsed.scheme,parsed.netloc,clean_path(parsed.path or "/"), "", ""))
            target=validate_url(target,project)
            norm=route_pattern(urlsplit(target).path)
            key=(method,target)
            if key in seen: continue
            seen.add(key)
            templates.append({"method":method,"url":target,"label":f"{method} {norm}"[:110],"source":"HAR (query stripped; no credentials/body stored)","body":""})
            if len(templates)>=MAX_HAR_REQUESTS: break
        except (KeyError,ValueError,TypeError):
            continue
    return templates,len(entries)
