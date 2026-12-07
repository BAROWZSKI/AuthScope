"""Scope validation before external tools run; DNS checks are best effort, not sandboxing."""
import ipaddress
import re
import socket
from urllib.parse import urlsplit
from .har_parser import normalize_scope, is_in_scope

HOST_PATTERN = re.compile(r"^[a-z0-9.-]{1,253}$")


def normalize_target(raw, project, tool):
    raw = (raw or "").strip()
    scope = project["scope_host"]
    if tool == "subfinder":
        domain = normalize_scope(raw or scope)
        if not is_in_scope(domain, scope, bool(project["include_subdomains"])):
            raise ValueError("Subfinder domain is outside the project scope.")
        if "." not in domain or domain == "localhost":
            raise ValueError("Subfinder requires a public DNS domain.")
        return domain
    if not raw:
        raw = "https://" + scope
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password:
        raise ValueError("Target must be an http(s) URL without credentials.")
    if parts.query or parts.fragment or parts.path not in ("", "/"):
        raise ValueError("For recon start at host root (no path/query/fragment).")
    if parts.port and parts.port not in (80, 443, 8000, 8080, 8443):
        raise ValueError("Target port not permitted; choose 80, 443, 8000, 8080 or 8443.")
    hostname = parts.hostname.lower().rstrip(".")
    if not is_in_scope(hostname, scope, bool(project["include_subdomains"])):
        raise ValueError("Target host is not in this project's declared scope.")
    try:
        parsed = ipaddress.ip_address(hostname)
    except ValueError:
        parsed = None
    if parsed and (parsed.is_private or parsed.is_loopback or parsed.is_link_local or parsed.is_reserved):
        if not (project["lab_mode"] and parsed.is_loopback):
            raise ValueError("Private or loopback IPs are only allowed in explicit loopback lab mode.")
    elif hostname == "localhost" and not project["lab_mode"]:
        raise ValueError("localhost requires loopback lab mode.")
    return parts.scheme + "://" + hostname + (f":{parts.port}" if parts.port else "")


def preflight_target(target, project, tool):
    """DNS precheck for direct host only. External binaries may re-resolve; see README."""
    if tool == "subfinder":
        return
    parts = urlsplit(target)
    host = parts.hostname
    if project["lab_mode"] and host in ("localhost", "127.0.0.1", "::1"):
        return
    try:
        addresses = socket.getaddrinfo(host, parts.port or 443, type=socket.SOCK_STREAM)
    except socket.gaierror as err:
        raise ValueError(f"DNS lookup failed: {err}") from err
    for answer in addresses:
        address = ipaddress.ip_address(answer[4][0])
        if not address.is_global:
            raise ValueError("DNS returned non-public address; scan blocked.")
