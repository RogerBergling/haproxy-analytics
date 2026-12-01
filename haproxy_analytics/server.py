"""HTTP server for the dashboard and JSON API."""

from __future__ import annotations

import base64
import ipaddress
import json
import logging
import mimetypes
import os
import secrets
import sys
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from .config import Settings
from .livestats import LiveStatsService, disabled_payload
from .logsource import normalize_ip
from .privacy import mask_ip, should_mask
from .snapshot import SnapshotService
from .version import version_info

LOGGER = logging.getLogger(__name__)

APP_THEME_VALUES = {"dark", "light", "system"}
APP_THEME_ALIASES = {"auto": "system", "white": "light"}


def _theme_default() -> str:
    value = os.environ.get("APP_THEME", "dark").strip().lower()
    value = APP_THEME_ALIASES.get(value, value)
    return value if value in APP_THEME_VALUES else "dark"


APP_THEME = _theme_default()
THEME_JS = f'window.__APP_THEME__ = "{APP_THEME}";\n'

MAIN_CSP = (
    "default-src 'none'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "frame-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'; "
    "form-action 'none'"
)
SECURITY_HEADERS = {
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
}
MIME_OVERRIDES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
    ".txt": "text/plain; charset=utf-8",
    ".map": "application/json; charset=utf-8",
}
STATIC_ROOT_FILES = {"favicon.svg", "robots.txt"}
LOCAL_HOST_SUFFIXES = (".localhost", ".local", ".lan", ".home.arpa", ".internal")


class AnalyticsHandler(BaseHTTPRequestHandler):
    server_version = ""
    sys_version = ""
    protocol_version = "HTTP/1.1"
    # Bound how long a client may hold a worker on a partial request.
    timeout = 15

    def version_string(self) -> str:
        return ""

    def log_message(self, fmt: str, *args: object) -> None:
        # Never log request paths or client addresses by default. They can
        # contain or reveal sensitive traffic information.
        LOGGER.debug("request: " + fmt, *args)

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        # Keep parser-generated errors plain, short and covered by the same
        # security headers as every other response.
        try:
            status = HTTPStatus(code)
        except ValueError:
            status = HTTPStatus.BAD_REQUEST
        self._send_text(status, message or status.phrase)

    @property
    def settings(self) -> Settings:
        return self.server.settings  # type: ignore[attr-defined]

    @property
    def service(self) -> SnapshotService:
        return self.server.service  # type: ignore[attr-defined]

    @property
    def live(self) -> LiveStatsService | None:
        return self.server.live  # type: ignore[attr-defined]

    def _common_headers(self, *, csp: str = MAIN_CSP, frame_options: str = "DENY") -> None:
        self.send_header("Content-Security-Policy", csp)
        for name, value in SECURITY_HEADERS.items():
            if name == "X-Frame-Options":
                self.send_header(name, frame_options)
            else:
                self.send_header(name, value)

    def _send_bytes(
        self,
        status: HTTPStatus,
        body: bytes,
        content_type: str,
        *,
        head_only: bool = False,
        extra_headers: dict[str, str] | None = None,
        csp: str = MAIN_CSP,
        frame_options: str = "DENY",
    ) -> None:
        self.send_response(status)
        self._common_headers(csp=csp, frame_options=frame_options)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for name, value in extra_headers.items():
                self.send_header(name, value)
        self.end_headers()
        if not head_only:
            self.wfile.write(body)

    def _send_json(
        self,
        payload: Any,
        status: HTTPStatus = HTTPStatus.OK,
        *,
        head_only: bool = False,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8", head_only=head_only)

    def _send_text(
        self,
        status: HTTPStatus,
        text: str,
        *,
        head_only: bool = False,
    ) -> None:
        self._send_bytes(
            status,
            text.encode("utf-8"),
            "text/plain; charset=utf-8",
            head_only=head_only,
        )

    def _resolve_static(self, path: str) -> Path | None:
        public_dir = self.settings.public_dir.resolve()
        if path in ("/", "/index.html"):
            relative = "index.html"
        elif path.startswith("/assets/"):
            relative = path.lstrip("/")
        elif path in {f"/{name}" for name in STATIC_ROOT_FILES}:
            relative = path.lstrip("/")
        else:
            return None

        decoded = unquote(relative)
        if "\x00" in decoded:
            return None
        candidate = (public_dir / decoded).resolve()
        try:
            candidate.relative_to(public_dir)
        except ValueError:
            return None
        if any(part.startswith(".") for part in candidate.relative_to(public_dir).parts):
            return None
        if not candidate.is_file():
            return None
        return candidate

    def _serve_static(self, path: str, *, head_only: bool = False) -> None:
        candidate = self._resolve_static(path)
        if candidate is None:
            self._send_text(HTTPStatus.NOT_FOUND, "Not found", head_only=head_only)
            return
        try:
            data = candidate.read_bytes()
        except OSError:
            self._send_text(HTTPStatus.NOT_FOUND, "Not found", head_only=head_only)
            return
        suffix = candidate.suffix.lower()
        content_type = (
            MIME_OVERRIDES.get(suffix)
            or mimetypes.guess_type(candidate.name)[0]
            or "application/octet-stream"
        )
        self._send_bytes(HTTPStatus.OK, data, content_type, head_only=head_only)

    def _client_ip(self) -> str:
        peer = normalize_ip(self.client_address[0])
        trusted = self.settings.trusted_proxies
        if not trusted:
            return peer
        try:
            peer_address = ipaddress.ip_address(peer)
        except ValueError:
            return peer
        if not any(peer_address in network for network in trusted):
            return peer

        forwarded = self.headers.get("X-Forwarded-For", "")
        hops: list[str] = []
        for item in forwarded.split(","):
            item = item.strip()
            if not item:
                continue
            try:
                hops.append(str(ipaddress.ip_address(item)))
            except ValueError:
                continue
        for hop in reversed(hops):
            try:
                address = ipaddress.ip_address(hop)
            except ValueError:
                continue
            if not any(address in network for network in trusted):
                return hop
        return peer

    def _peer_allowed(self) -> bool:
        """Deny direct public clients unless the operator allowlists them.

        Loopback and private/link-local peers keep the documented Compose and
        HAProxy-on-the-same-host deployments working. A directly exposed
        listener therefore rejects public source addresses by default instead
        of serving dashboard data to the internet.
        """
        peer = normalize_ip(self.client_address[0])
        try:
            address = ipaddress.ip_address(peer)
        except ValueError:
            return False
        if address.is_loopback:
            return True
        configured = self.settings.allowed_peers
        if configured:
            return any(address in network for network in configured)
        return address.is_private or address.is_link_local

    def _auth_ok(self) -> bool:
        """Check optional HTTP Basic credentials in constant time."""
        expected_user = self.settings.auth_user
        expected_password = self.settings.auth_password
        if not expected_user and not expected_password:
            return True
        header = self.headers.get("Authorization", "")
        if not header.startswith("Basic "):
            return False
        try:
            decoded = base64.b64decode(header[6:].strip(), validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return False
        supplied_user, separator, supplied_password = decoded.partition(":")
        if not separator:
            return False
        return secrets.compare_digest(supplied_user, expected_user) and secrets.compare_digest(
            supplied_password, expected_password
        )

    def _authorize(self, *, head_only: bool = False, allow_health: bool = False) -> bool:
        if not self._peer_allowed():
            self._send_text(HTTPStatus.FORBIDDEN, "Forbidden", head_only=head_only)
            return False
        if not self._host_ok():
            self._send_text(HTTPStatus.FORBIDDEN, "Forbidden", head_only=head_only)
            return False
        if allow_health:
            return True
        if not self._auth_ok():
            self._send_bytes(
                HTTPStatus.UNAUTHORIZED,
                b"Authentication required",
                "text/plain; charset=utf-8",
                head_only=head_only,
                extra_headers={
                    "WWW-Authenticate": 'Basic realm="HAProxy Analytics", charset="UTF-8"'
                },
            )
            return False
        return True

    def _host_ok(self) -> bool:
        """Reject unknown Host headers to block DNS-rebinding reads."""
        raw = (self.headers.get("Host") or "").strip()
        if not raw:
            return False
        try:
            parsed = urlsplit("//" + raw)
            name = (parsed.hostname or "").strip().lower().rstrip(".")
        except ValueError:
            return False
        if not name:
            return False
        if name in self.settings.allowed_hosts:
            return True
        try:
            ipaddress.ip_address(name)
            return True
        except ValueError:
            pass
        if "." not in name:
            return True
        return name.endswith(LOCAL_HOST_SUFFIXES)

    def _serve_root(self, *, head_only: bool = False) -> None:
        self._serve_static("/index.html", head_only=head_only)

    def _serve_snapshot(self, *, head_only: bool = False) -> None:
        self._send_json(self.service.snapshot(), head_only=head_only)

    def _serve_live(self, *, head_only: bool = False) -> None:
        if self.live is None:
            self._send_json(disabled_payload(), head_only=head_only)
            return
        self._send_json(self.live.snapshot(), head_only=head_only)

    def _serve_whoami(self, *, head_only: bool = False) -> None:
        ip = self._client_ip()
        enabled = self.settings.mask_internal_ips or bool(self.settings.mask_networks)
        masked = bool(
            enabled
            and should_mask(
                ip,
                self.settings.mask_networks,
                self.settings.mask_internal_ips,
            )
        )
        if masked:
            ip = mask_ip(
                ip,
                self.settings.mask_networks,
                self.settings.mask_internal_ips,
                self.settings.mask_full,
            )
        self._send_json({"ip": ip, "masked": masked}, head_only=head_only)

    def _serve_health(self, *, head_only: bool = False) -> None:
        health = self.service.health()
        health["live"] = (
            self.live.status() if self.live is not None else {"enabled": False}
        )
        status = HTTPStatus.OK if health.get("status") == "ok" else HTTPStatus.SERVICE_UNAVAILABLE
        self._send_json(health, status, head_only=head_only)

    def _serve_version(self, *, head_only: bool = False) -> None:
        self._send_json(version_info(), head_only=head_only)

    def _serve_theme(self, *, head_only: bool = False) -> None:
        body = THEME_JS.encode("utf-8")
        self._send_bytes(
            HTTPStatus.OK,
            body,
            "text/javascript; charset=utf-8",
            head_only=head_only,
        )

    def _serve_clear_token(self, *, head_only: bool = False) -> None:
        self._send_json({"token": self.server.clear_token}, head_only=head_only)

    def _serve_clear_syslog(self) -> None:
        self.close_connection = True
        supplied = self.headers.get("X-CSRF-Token", "")
        expected = self.server.clear_token
        if not supplied or not secrets.compare_digest(supplied, expected):
            self._send_json(
                {"cleared": False, "error": "Invalid or missing clear token."},
                HTTPStatus.FORBIDDEN,
            )
            return
        result = self.service.clear_syslog_history()
        status = HTTPStatus.OK if result.get("cleared") else HTTPStatus.CONFLICT
        self._send_json(result, status)

    def do_GET(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if not self._authorize(allow_health=path in ("/healthz", "/api/health")):
            return
        if path in ("/", "/index.html"):
            self._serve_root()
        elif path == "/api/snapshot":
            self._serve_snapshot()
        elif path == "/api/live":
            self._serve_live()
        elif path == "/api/whoami":
            self._serve_whoami()
        elif path in ("/healthz", "/api/health"):
            self._serve_health()
        elif path == "/version.json":
            self._serve_version()
        elif path == "/theme.js":
            self._serve_theme()
        elif path == "/api/clear-token":
            self._serve_clear_token()
        elif path.startswith("/assets/") or path in {f"/{name}" for name in STATIC_ROOT_FILES}:
            self._serve_static(path)
        else:
            self._send_text(HTTPStatus.NOT_FOUND, "Not found")

    def do_HEAD(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if not self._authorize(
            head_only=True, allow_health=path in ("/healthz", "/api/health")
        ):
            return
        if path in ("/", "/index.html"):
            self._serve_root(head_only=True)
        elif path == "/api/snapshot":
            self._serve_snapshot(head_only=True)
        elif path == "/api/live":
            self._serve_live(head_only=True)
        elif path == "/api/whoami":
            self._serve_whoami(head_only=True)
        elif path in ("/healthz", "/api/health"):
            self._serve_health(head_only=True)
        elif path == "/version.json":
            self._serve_version(head_only=True)
        elif path == "/theme.js":
            self._serve_theme(head_only=True)
        elif path == "/api/clear-token":
            self._serve_clear_token(head_only=True)
        elif path.startswith("/assets/") or path in {f"/{name}" for name in STATIC_ROOT_FILES}:
            self._serve_static(path, head_only=True)
        else:
            self._send_text(HTTPStatus.NOT_FOUND, "Not found", head_only=True)

    def _reject_method(self) -> None:
        self.close_connection = True
        body = b"Method not allowed"
        self.send_response(HTTPStatus.METHOD_NOT_ALLOWED)
        self._common_headers()
        self.send_header("Allow", "GET, HEAD")
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802
        if not self._authorize():
            return
        if urlsplit(self.path).path == "/api/syslog/clear":
            self._serve_clear_syslog()
        else:
            self._reject_method()

    do_PUT = _reject_method  # type: ignore[assignment]
    do_DELETE = _reject_method  # type: ignore[assignment]
    do_PATCH = _reject_method  # type: ignore[assignment]
    do_OPTIONS = _reject_method  # type: ignore[assignment]


class AnalyticsHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    max_workers = 32

    def process_request(self, request: object, client_address: object) -> None:
        if not self._worker_slots.acquire(blocking=False):
            try:
                request.sendall(  # type: ignore[attr-defined]
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Connection: close\r\nContent-Length: 0\r\n\r\n"
                )
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._worker_slots.release()
            raise

    def process_request_thread(self, request: object, client_address: object) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._worker_slots.release()

    def handle_error(self, request: object, client_address: object) -> None:
        error = sys.exc_info()[1]
        if isinstance(
            error,
            (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, TimeoutError),
        ):
            LOGGER.debug("Client %s disconnected without a complete request: %s", client_address, error)
            return
        super().handle_error(request, client_address)

    def __init__(
        self,
        address: tuple[str, int],
        settings: Settings,
        service: SnapshotService,
        live: LiveStatsService | None = None,
    ):
        self.settings = settings
        self.service = service
        self.live = live
        self.clear_token = secrets.token_urlsafe(32)
        self._worker_slots = threading.BoundedSemaphore(self.max_workers)
        super().__init__(address, AnalyticsHandler)


def create_server(
    settings: Settings,
    service: SnapshotService,
    live: LiveStatsService | None = None,
) -> AnalyticsHTTPServer:
    return AnalyticsHTTPServer((settings.bind, settings.port), settings, service, live)
