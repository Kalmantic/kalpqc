"""Read HTTP security headers and look for exposed admin paths.

Only GET requests are sent. A path is reported when the server answers
with 200, 401, or 403. We do not log in, submit forms, or try passwords.
"""

from __future__ import annotations

import socket
import ssl
from typing import Any

from kalqscan.models import Asset
from kalqscan.safety import RateLimiter

# Short list. This is discovery, not a directory brute force.
ADMIN_PATHS = (
    "/admin",
    "/administrator",
    "/login",
    "/wp-login.php",
    "/manager/html",
    "/phpmyadmin",
    "/console",
    "/.git/HEAD",
    "/server-status",
)

HEADER_CHECKS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)


def collect_http(host: str, port: int, timeout: float, limiter: RateLimiter, use_tls: bool) -> Asset:
    asset_id = f"http:{host}:{port}"
    facts: dict[str, Any] = {"http.host": host, "http.port": port, "http.reachable": False}
    limiter.wait()
    status, headers, _body = _get(host, port, "/", timeout, use_tls)
    if status is None:
        return Asset(asset_id, "http", f"{host}:{port}", facts, error="no HTTP response")

    facts["http.reachable"] = True
    facts["http.status"] = status
    facts["http.tls"] = use_tls
    for header in HEADER_CHECKS:
        facts[f"http.header.{header}"] = header in headers
    facts["http.server"] = headers.get("server", "")

    exposed = []
    for path in ADMIN_PATHS:
        limiter.wait()
        path_status, _h, body = _get(host, port, path, timeout, use_tls)
        if path_status in {200, 401, 403}:
            # /.git/HEAD is only interesting when the body looks like a git ref.
            if path == "/.git/HEAD" and path_status == 200 and "ref:" not in body and len(body) > 80:
                continue
            exposed.append({"path": path, "status": path_status})
    facts["http.exposed_paths"] = [item["path"] for item in exposed]
    facts["http.git_exposed"] = "/.git/HEAD" in facts["http.exposed_paths"]
    return Asset(asset_id, "http", f"{host}:{port}", facts, evidence={"exposed": exposed, "headers": headers})


def _get(host, port, path, timeout, use_tls) -> tuple[int | None, dict[str, str], str]:
    request = (
        f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n"
        "User-Agent: kalqscan\r\nAccept: */*\r\n\r\n"
    )
    try:
        raw = socket.create_connection((host, port), timeout)
        sock: socket.socket | ssl.SSLSocket = raw
        if use_tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                ctx.set_ciphers("ALL:@SECLEVEL=0")
            except ssl.SSLError:
                pass
            sock = ctx.wrap_socket(raw, server_hostname=None if _is_ip(host) else host)
        with sock:
            sock.settimeout(timeout)
            sock.sendall(request.encode("ascii"))
            data = _recv(sock)
    except (OSError, ssl.SSLError, TimeoutError):
        return None, {}, ""
    return _parse_response(data)


def _recv(sock) -> bytes:
    chunks = []
    total = 0
    while total < 65536:
        try:
            chunk = sock.recv(4096)
        except TimeoutError:
            break
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


def _parse_response(data: bytes) -> tuple[int | None, dict[str, str], str]:
    text = data.decode("latin1", "replace")
    if "\r\n\r\n" not in text:
        return None, {}, ""
    head, body = text.split("\r\n\r\n", 1)
    lines = head.split("\r\n")
    if not lines or not lines[0].startswith("HTTP/"):
        return None, {}, ""
    try:
        status = int(lines[0].split()[1])
    except (IndexError, ValueError):
        return None, {}, ""
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
    return status, headers, body[:500]


def _is_ip(host: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False
