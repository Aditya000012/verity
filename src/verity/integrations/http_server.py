"""Lightweight stdlib HTTP ingestion boundary, call-trace API, and metrics endpoint."""

from __future__ import annotations

from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socket
import threading
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

import orjson

from verity import __version__
from verity.integrations.adapters import AdapterValidationError, VoiceIngestionGateway
from verity.observability import collect_operational_metrics, emit_structured_event, get_structured_logger
from verity.storage.models import StorageError
from verity.storage.repository import AuditRepository
from verity.storage.schema import SCHEMA_VERSION
from verity.streaming.models import StreamBackpressureError


class VerityIngestionHTTPServer:
    """Thread-safe HTTP boundary persisting voice events durably before acknowledgment."""

    def __init__(
        self,
        repo: AuditRepository,
        *,
        gateway: VoiceIngestionGateway | None = None,
        host: str = "127.0.0.1",
        port: int = 0,
        worker_id: str | None = None,
    ) -> None:
        self.repo = repo
        self.gateway = gateway or VoiceIngestionGateway(repo)
        self.host = host
        self.port = port
        self.worker_id = worker_id
        self._logger = get_structured_logger("verity.http")
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def bound_port(self) -> int:
        if self._server is None:
            raise RuntimeError("HTTP server is not started.")
        return int(self._server.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.bound_port}"

    def start(self) -> "VerityIngestionHTTPServer":
        if self._server is not None:
            return self
        self.repo.ensure_initialized()
        owner = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(
                self, status_code: int, payload: dict[str, Any], *, close: bool = False
            ) -> None:
                body = orjson.dumps(payload)
                self.send_response(status_code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                if close:
                    self.close_connection = True
                    self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
                self.wfile.flush()
                if close:
                    # RFC 7230 §6.6 tear-down: half-close write side and discard bounded
                    # incoming buffer so clients (especially on Windows loopback) read
                    # the 4xx error cleanly instead of hitting TCP RST (WinError 10053).
                    try:
                        self.connection.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    try:
                        self.connection.settimeout(0.05)
                        drained = 0
                        while drained < 65_536:
                            chunk = self.connection.recv(4096)
                            if not chunk:
                                break
                            drained += len(chunk)
                    except OSError:
                        pass

            def do_GET(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                path = parsed.path
                if path == "/v1/health":
                    self._send_json(
                        200,
                        {
                            "status": "ok",
                            "service": "verity",
                            "version": __version__,
                            "schema_version": SCHEMA_VERSION,
                            "time_utc": datetime.now(timezone.utc).isoformat(),
                        },
                    )
                    return
                if path == "/v1/metrics":
                    snap = collect_operational_metrics(
                        owner.repo,
                        worker_id=owner.worker_id,
                        verify_integrity=True,
                    )
                    self._send_json(200, snap.model_dump(mode="json"))
                    return
                if path.startswith("/v1/calls/") and path.endswith("/trace"):
                    parts = path.strip("/").split("/")
                    if len(parts) == 4 and parts[0] == "v1" and parts[1] == "calls" and parts[3] == "trace":
                        call_id = unquote(parts[2]).strip()
                        if not call_id or len(call_id) > 128:
                            self._send_json(400, {"error": "INVALID_CALL_ID"})
                            return
                        trace = owner.repo.get_call_trace(call_id)
                        if trace is None:
                            self._send_json(
                                404,
                                {"error": "CALL_TRACE_NOT_FOUND", "call_id": call_id},
                            )
                        else:
                            self._send_json(200, trace.model_dump(mode="json"))
                        return
                self._send_json(404, {"error": "NOT_FOUND", "path": path})

            def do_POST(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                if parsed.path != "/v1/events":
                    self._send_json(404, {"error": "NOT_FOUND", "path": parsed.path})
                    return

                transfer_enc = (self.headers.get("Transfer-Encoding") or "").strip().lower()
                if transfer_enc:
                    self._send_json(
                        411,
                        {"error": "LENGTH_REQUIRED", "message": "Transfer-Encoding is not supported; send Content-Length."},
                        close=True,
                    )
                    return

                raw_len = self.headers.get("Content-Length")
                try:
                    content_length = int(raw_len) if raw_len is not None else 0
                except ValueError:
                    self._send_json(400, {"error": "INVALID_CONTENT_LENGTH"}, close=True)
                    return
                if content_length <= 0:
                    self._send_json(400, {"error": "EMPTY_REQUEST_BODY"}, close=True)
                    return
                if content_length > owner.gateway.max_event_bytes:
                    self._send_json(
                        413,
                        {
                            "error": "PAYLOAD_TOO_LARGE",
                            "max_event_bytes": owner.gateway.max_event_bytes,
                        },
                        close=True,
                    )
                    return

                raw_bytes = self.rfile.read(content_length)
                if len(raw_bytes) != content_length:
                    self._send_json(400, {"error": "INCOMPLETE_REQUEST_BODY"}, close=True)
                    return
                try:
                    payload = orjson.loads(raw_bytes)
                except orjson.JSONDecodeError as exc:
                    self._send_json(400, {"error": "MALFORMED_JSON", "message": str(exc)[:200]})
                    return
                if not isinstance(payload, dict):
                    self._send_json(400, {"error": "EXPECTED_JSON_OBJECT"})
                    return

                qs = parse_qs(parsed.query)
                adapter_name = qs.get("adapter", ["canonical"])[0]
                hdr_map = {str(k): str(v) for k, v in self.headers.items()}
                try:
                    outcome = owner.gateway.submit_payload(
                        payload,
                        adapter_name=adapter_name,
                        headers=hdr_map,
                        source_channel=f"http:{adapter_name}",
                        raw_byte_len=len(raw_bytes),
                    )
                except AdapterValidationError as exc:
                    self._send_json(422, {"error": "CONTRACT_VALIDATION_ERROR", "message": str(exc)})
                    return
                except StreamBackpressureError as exc:
                    self._send_json(429, {"error": exc.category, "message": exc.message})
                    return
                except StorageError as exc:
                    self._send_json(503, {"error": "STORAGE_ERROR", "message": str(exc)})
                    return

                if outcome.disposition == "conflicting_duplicate":
                    self._send_json(409, outcome.model_dump(mode="json"))
                    return
                if outcome.disposition == "duplicate_idempotent":
                    self._send_json(200, outcome.model_dump(mode="json"))
                    return
                self._send_json(202, outcome.model_dump(mode="json"))

        self._server = ThreadingHTTPServer((self.host, self.port), _Handler)
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name=f"verity-http-{self.bound_port}",
            daemon=True,
        )
        self._thread.start()
        emit_structured_event(
            self._logger,
            event="http_ingestion_server_started",
            base_url=self.base_url,
            db_path=str(self.repo.db_path),
        )
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None

    def __enter__(self) -> "VerityIngestionHTTPServer":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()
