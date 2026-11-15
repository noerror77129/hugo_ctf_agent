"""Contract tests for every tool plugin.

These tests are intentionally black-box: they use the same registry and
ToolContext a live run uses.  They cover schema validation, scope checks,
redirect scoping, timeouts, output caps, artifact provenance and idempotency.
"""
from __future__ import annotations

import base64
import hashlib
import http.server
import json
import socket
import threading
import time
from pathlib import Path

import pytest

from ctf_agent.blackboard.store import Blackboard
from ctf_agent.bootstrap import build_catalog, create_run
from ctf_agent.config import AgentConfig
from ctf_agent.contracts import (
    Budget,
    ChallengeSpec,
    ObservationSource,
    Scope,
    ToolResultStatus,
)
from ctf_agent.core.runner import ScopedArtifactReader
from ctf_agent.cookies import OriginCookieJar
from ctf_agent.tools.base import ToolContext
from ctf_agent.tools.local_command import LocalCommandTool, _RunResult
from ctf_agent.tools.local_python import LocalPythonTool
from ctf_agent.policy.scope import ScopeChecker


pytestmark = pytest.mark.contract


@pytest.fixture()
def state_dir(tmp_path: Path) -> Path:
    return tmp_path / "state"


@pytest.fixture()
def board(state_dir: Path) -> Blackboard:
    board = Blackboard(state_dir)
    yield board
    board.close()


@pytest.fixture()
def run_fixture(board: Blackboard):
    scope = Scope(
        scope_id="scope-contract",
        authorized=True,
        allowed_hosts=["127.0.0.1"],
        allowed_ports=[],
        allowed_schemes=["http", "https"],
    )
    budget = Budget(
        max_wall_seconds=300,
        max_model_tokens=100000,
        max_tool_calls=50,
        max_tool_calls_per_task=20,
        max_submissions=10,
    )
    return create_run(
        board,
        challenge=ChallengeSpec(challenge_id="contract", goal="contract test"),
        scope=scope,
        budget=budget,
        target="http://127.0.0.1:1/",
        instance_id="inst-contract",
        platform_name="mock",
    )


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        return

    def _send(self, status: int, body: bytes, ctype: str = "text/plain"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        if self.path.startswith("/exec"):
            from urllib.parse import parse_qs, urlsplit

            query = parse_qs(urlsplit(self.path).query)
            self._send(200, b"cmd=" + query.get("cmd", [""])[0].encode())
        elif self.path.startswith("/tunnel"):
            from urllib.parse import parse_qs, urlsplit

            query = parse_qs(urlsplit(self.path).query)
            self._send(200, b"target=" + query.get("url", [""])[0].encode())
        elif self.path.startswith("/ok"):
            self._send(200, b"hello world flag{contract-direct-flag}")
        elif self.path.startswith("/big"):
            self._send(200, b"A" * 5000)
        elif self.path.startswith("/slow"):
            time.sleep(1.5)
            self._send(200, b"slow")
        elif self.path.startswith("/download-big"):
            self._send(200, b"B" * (2 * 1024 * 1024), "application/octet-stream")
        elif self.path.startswith("/download-text"):
            self._send(200, b"download flag{contract-download-flag}", "text/plain")
        elif self.path.startswith("/download-disposition"):
            body = b"disposition-body"
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header(
                "Content-Disposition", 'attachment; filename="../../evil.zip"'
            )
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/download-redirect-out"):
            self.send_response(302)
            self.send_header("Location", "http://192.0.2.10/")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path.startswith("/download-redirect"):
            self.send_response(302)
            self.send_header("Location", "/download-text")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path.startswith("/redirect-out"):
            self.send_response(302)
            self.send_header("Location", "http://192.0.2.10/")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path.startswith("/set-cookie"):
            self.send_response(200)
            self.send_header("Set-Cookie", "sid=abc; Path=/")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path.startswith("/probe-ok"):
            self._send(200, b"ok")
        elif self.path.startswith("/probe-redirect"):
            self.send_response(302)
            self.send_header("Location", "/probe-ok")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path.startswith("/probe-missing"):
            self._send(404, b"missing")
        elif self.path.startswith("/private"):
            if "sid=abc" in self.headers.get("Cookie", ""):
                self._send(200, b"private-ok")
            else:
                self._send(401, b"denied")
        elif self.path.startswith("/redirect-loop"):
            self.send_response(302)
            self.send_header("Location", "/redirect-loop")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path.startswith("/redirect"):
            self.send_response(302)
            self.send_header("Location", "/ok")
            self.send_header("Set-Cookie", "sid=abc; Path=/")
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self._send(404, b"not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        self._send(200, body)


@pytest.fixture()
def http_target():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.handle_error = lambda *args: None
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    yield f"http://127.0.0.1:{port}", port
    server.shutdown()
    server.server_close()


def _context(board: Blackboard, run, *, scope: Scope | None = None,
             options: dict | None = None, cancel_event=None,
             cookie_jar=None) -> ToolContext:
    base_options = {
        "action_id": "act-contract",
        "timeout_seconds": 3,
        "enable_local_command": False,
        "enable_local_python": False,
        "local_command_allowlist": ["python3"],
        "local_command_timeout_seconds": 5,
        "state_dir": str(board.state_dir),
        "workspace": str(board.state_dir / "runs" / run.run_id / "workspace"),
    }
    base_options.update(options or {})
    return ToolContext(
        run_id=run.run_id,
        instance_id=run.instance_id,
        scope=scope or run.scope,
        scope_checker=ScopeChecker(),
        artifact_sink=board.artifacts,
        artifact_reader=ScopedArtifactReader(board, run.run_id, set(run.carryover_refs)),
        logger=__import__("logging").getLogger("test"),
        cancel_event=cancel_event,
        cookie_jar=cookie_jar,
        options=base_options,
    )


def test_catalog_profiles_and_specs():
    test_catalog = build_catalog(profile="test")
    production = build_catalog(profile="production")
    assert "fixture.replay" in test_catalog.tool_ids()
    assert "fixture.replay" not in production.tool_ids()
    for tool_id in (
        "http.probe_paths",
        "js.extract_endpoints",
        "wordlist.read",
        "http.download",
        "tcp.exchange",
        "redis.command",
    ):
        assert tool_id in production.tool_ids()
    assert "local.python" not in production.tool_ids()
    local_python_catalog = build_catalog(profile="production", enable_local_python=True)
    assert "local.python" in local_python_catalog.tool_ids()
    local_python_spec = local_python_catalog.get("local.python").spec()
    assert local_python_spec.requires_authorization
    assert local_python_spec.evidence_class == ObservationSource.LOCAL_DERIVATION
    specs = {spec.tool_id: spec for spec in test_catalog.specs()}
    for spec in specs.values():
        assert spec.input_schema
        assert spec.output_schema
        assert spec.max_preview_bytes <= spec.max_output_bytes
        assert spec.contract_test_ref.endswith("test_tool_contracts.py")
    assert specs["artifact.read"].retry_policy.retryable
    assert specs["artifact.read"].retry_policy.idempotency_required
    assert not specs["http.request"].retry_policy.retryable
    local_specs = {
        spec.tool_id: spec
        for spec in build_catalog(
            profile="production", enable_local_command=True
        ).specs()
    }
    assert not local_specs["local.command"].retry_policy.retryable


def test_http_request_success_and_artifact_hash(board, run_fixture, http_target):
    url, port = http_target
    scope = run_fixture.scope.model_copy(update={"allowed_ports": [port]})
    tool = build_catalog(profile="production").get("http.request")
    result = tool.execute(
        {"method": "GET", "url": f"{url}/ok"},
        _context(board, run_fixture, scope=scope),
    )
    assert result.status == ToolResultStatus.OK
    assert len(result.artifact_refs) == 1
    ref = result.artifact_refs[0]
    assert ref.raw_complete
    raw = board.artifacts.read(ref.artifact_id, run_id=run_fixture.run_id)
    assert hashlib.sha256(raw).hexdigest() == ref.sha256
    assert b"flag{contract-direct-flag}" in raw
    assert result.metadata["body_sha256"] == hashlib.sha256(
        b"hello world flag{contract-direct-flag}"
    ).hexdigest()
    assert "flag{contract-direct-flag}" in result.preview


def test_http_request_redirect_stays_in_scope(board, run_fixture, http_target):
    url, port = http_target
    scope = run_fixture.scope.model_copy(update={"allowed_ports": [port]})
    tool = build_catalog(profile="production").get("http.request")
    result = tool.execute(
        {"method": "GET", "url": f"{url}/redirect"},
        _context(board, run_fixture, scope=scope),
    )
    assert result.status == ToolResultStatus.OK
    assert result.metadata["status_code"] == 200
    assert len(result.metadata["redirects"]) == 1
    assert result.metadata["cookies"].get("sid") == "abc"


def test_http_request_redirect_loop_is_rejected(board, run_fixture, http_target):
    url, port = http_target
    scope = run_fixture.scope.model_copy(update={"allowed_ports": [port]})
    tool = build_catalog(profile="production").get("http.request")
    result = tool.execute(
        {"method": "GET", "url": f"{url}/redirect-loop"},
        _context(board, run_fixture, scope=scope),
    )
    assert result.status == ToolResultStatus.TOOL_ERROR
    assert result.error_code == "too_many_redirects"


def test_http_request_redirect_out_of_scope_is_rejected(board, run_fixture, http_target):
    url, port = http_target
    scope = run_fixture.scope.model_copy(update={"allowed_ports": [port]})
    tool = build_catalog(profile="production").get("http.request")
    result = tool.execute(
        {"method": "GET", "url": f"{url}/redirect-out"},
        _context(board, run_fixture, scope=scope),
    )
    assert result.status == ToolResultStatus.TOOL_ERROR
    assert result.error_code == "scope_rejected"


def test_http_redirect_does_not_forward_credentials_cross_origin(board, run_fixture):
    seen: list[dict[str, str]] = []

    class _B(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            return

        def do_GET(self):
            seen.append({k.lower(): v for k, v in self.headers.items()})
            body = b"landing"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server_b = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _B)
    server_b.handle_error = lambda *args: None
    threading.Thread(target=server_b.serve_forever, daemon=True).start()
    port_b = server_b.server_address[1]

    class _A(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            return

        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{port_b}/landing")
            self.send_header("Set-Cookie", "a=1")
            self.send_header("Content-Length", "0")
            self.end_headers()

    server_a = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _A)
    server_a.handle_error = lambda *args: None
    threading.Thread(target=server_a.serve_forever, daemon=True).start()
    port_a = server_a.server_address[1]
    try:
        scope = run_fixture.scope.model_copy(
            update={"allowed_ports": [port_a, port_b]}
        )
        tool = build_catalog(profile="production").get("http.request")
        result = tool.execute(
            {
                "method": "GET",
                "url": f"http://127.0.0.1:{port_a}/redirect",
                "headers": {"Authorization": "Bearer secret"},
                "cookies": {"model": "cookie"},
            },
            _context(board, run_fixture, scope=scope),
        )
        assert result.status == ToolResultStatus.OK
        assert seen
        assert "authorization" not in seen[0]
        assert "cookie" not in seen[0]
        assert result.metadata["cookies"] == {}
    finally:
        server_a.shutdown()
        server_a.server_close()
        server_b.shutdown()
        server_b.server_close()


def test_http_request_timeout_and_cancellation(board, run_fixture, http_target):
    url, port = http_target
    scope = run_fixture.scope.model_copy(update={"allowed_ports": [port]})
    tool = build_catalog(profile="production").get("http.request")
    result = tool.execute(
        {"method": "GET", "url": f"{url}/slow"},
        _context(board, run_fixture, scope=scope, options={"timeout_seconds": 0.2}),
    )
    assert result.status == ToolResultStatus.TIMEOUT

    cancel = threading.Event()
    cancel.set()
    result = tool.execute(
        {"method": "GET", "url": f"{url}/ok"},
        _context(board, run_fixture, scope=scope, cancel_event=cancel),
    )
    assert result.status == ToolResultStatus.TIMEOUT
    assert result.error_code == "cancelled"


def test_http_connection_error_is_outcome_unknown(board, run_fixture):
    tool = build_catalog(profile="production").get("http.request")
    result = tool.execute(
        {"method": "GET", "url": "http://127.0.0.1:1/"},
        _context(board, run_fixture),
    )
    assert result.status in {
        ToolResultStatus.OUTCOME_UNKNOWN,
        ToolResultStatus.TIMEOUT,
    }
    assert result.metadata.get("outcome_unknown") is True


def test_http_request_output_cap_marks_raw_incomplete(board, run_fixture, http_target):
    url, port = http_target
    scope = run_fixture.scope.model_copy(update={"allowed_ports": [port]})
    tool = build_catalog(profile="production").get("http.request")
    tool._spec = tool.spec().model_copy(
        update={"max_output_bytes": 200, "max_preview_bytes": 50}
    )
    result = tool.execute(
        {"method": "GET", "url": f"{url}/big"},
        _context(board, run_fixture, scope=scope),
    )
    assert result.status == ToolResultStatus.OK
    assert result.raw_complete is False
    assert result.artifact_refs[0].truncated is True
    assert result.artifact_refs[0].raw_complete is False


def test_http_request_rejects_out_of_scope_before_network(board, run_fixture):
    scope = run_fixture.scope.model_copy(update={"allowed_hosts": ["127.0.0.1"]})
    tool = build_catalog(profile="production").get("http.request")
    result = tool.execute(
        {"method": "GET", "url": "http://192.0.2.10/"},
        _context(board, run_fixture, scope=scope),
    )
    assert result.status == ToolResultStatus.TOOL_ERROR
    assert result.error_code == "scope_rejected"


def test_artifact_read_preserves_parent_provenance(board, run_fixture):
    ref = board.artifacts.put_bytes(
        b"0123456789abcdef",
        run_id=run_fixture.run_id,
        instance_id=run_fixture.instance_id,
        media_type="text/plain",
        source_tool="test",
        source_action_id=None,
        observation_source=ObservationSource.TARGET_DIRECT,
        max_bytes=1024,
    )
    tool = build_catalog(profile="production").get("artifact.read")
    result = tool.execute(
        {"artifact_id": ref.artifact_id, "offset_bytes": 2, "limit_bytes": 4},
        _context(board, run_fixture),
    )
    assert result.status == ToolResultStatus.OK
    child = result.artifact_refs[0]
    assert child.parent_artifact_id == ref.artifact_id
    assert child.observation_source == ObservationSource.ARTIFACT
    data = board.artifacts.read(child.artifact_id, run_id=run_fixture.run_id)
    assert data == b"2345"


def test_artifact_read_rejects_traversal(board, run_fixture):
    ref = board.artifacts.put_bytes(
        b"secret",
        run_id=run_fixture.run_id,
        instance_id=run_fixture.instance_id,
        media_type="text/plain",
        source_tool="test",
        source_action_id=None,
        observation_source=ObservationSource.TARGET_DIRECT,
        max_bytes=1024,
    )
    with board.db.tx() as conn:
        conn.execute(
            "UPDATE artifacts SET relative_path = '../escape' WHERE artifact_id = ?",
            (ref.artifact_id,),
        )
    with pytest.raises(Exception):
        board.artifacts.read(ref.artifact_id, run_id=run_fixture.run_id)


def test_fixture_replay_source_and_truncation(board, run_fixture):
    tool = build_catalog(
        profile="test",
        fixture_responses={
            "weak": {
                "body": "script output flag{weak-script}",
                "source_class": "target_script",
                "raw_complete": True,
            },
            "truncated": {
                "body": "flag{truncated}",
                "source_class": "target_direct",
                "truncated": True,
            },
        },
    ).get("fixture.replay")
    result = tool.execute({"fixture_id": "weak"}, _context(board, run_fixture))
    assert result.status == ToolResultStatus.OK
    assert result.artifact_refs[0].observation_source == ObservationSource.TARGET_SCRIPT
    result = tool.execute({"fixture_id": "truncated"}, _context(board, run_fixture))
    assert result.raw_complete is False
    assert result.artifact_refs[0].raw_complete is False


def test_local_command_allowlist_and_env(board, run_fixture):
    tool = build_catalog(profile="production", enable_local_command=True).get("local.command")
    result = tool.execute(
        {"argv": ["curl", "http://192.0.2.10"]},
        _context(board, run_fixture, options={"enable_local_command": True}),
    )
    assert result.status == ToolResultStatus.TOOL_ERROR
    assert result.error_code == "command_rejected"

    result = tool.execute(
        {"argv": ["bash", "-c", "id"]},
        _context(board, run_fixture, options={"enable_local_command": True}),
    )
    assert result.status == ToolResultStatus.TOOL_ERROR
    assert result.error_code == "command_rejected"


def test_local_command_archives_stderr_separately(board, run_fixture, monkeypatch):
    tool = LocalCommandTool()

    def fake_run(self, argv, workspace, sandbox_root, timeout, stdin, ctx):
        return _RunResult(
            stdout=b"stdout-data",
            stderr=b"stderr-data",
            returncode=0,
            timed_out=False,
            truncated=False,
            setup_failed=False,
            duration_ms=1,
        )

    monkeypatch.setattr(LocalCommandTool, "_run", fake_run)
    result = tool.execute(
        {"argv": ["python3", "-c", "pass"]},
        _context(board, run_fixture, options={"enable_local_command": True}),
    )
    assert result.status == ToolResultStatus.OK
    assert len(result.artifact_refs) == 2
    assert result.metadata["stderr_artifact_id"] == result.artifact_refs[1].artifact_id
    assert board.artifacts.read(
        result.artifact_refs[1].artifact_id, run_id=run_fixture.run_id
    ) == b"stderr-data"
    assert result.raw_complete is True


def test_local_command_runs_in_sandbox_or_fails_closed(board, run_fixture):
    tool = build_catalog(profile="production", enable_local_command=True).get("local.command")
    result = tool.execute(
        {"argv": ["python3", "-c", "import os; print('CTF_MODEL_API_KEY' in os.environ)"]},
        _context(board, run_fixture, options={"enable_local_command": True}),
    )
    if result.error_code == "sandbox_unavailable":
        pytest.skip("unprivileged namespace/chroot unavailable in this environment")
    assert result.status == ToolResultStatus.OK
    data = board.artifacts.read(result.artifact_refs[0].artifact_id, run_id=run_fixture.run_id)
    assert b"False" in data

def test_http_cookie_jar_persists_across_calls(board, run_fixture, http_target):
    url, port = http_target
    scope = run_fixture.scope.model_copy(update={"allowed_ports": [port]})
    tool = build_catalog(profile="production").get("http.request")
    jar = OriginCookieJar()
    first = tool.execute(
        {"method": "GET", "url": f"{url}/set-cookie", "follow_redirects": False},
        _context(board, run_fixture, scope=scope, cookie_jar=jar),
    )
    assert first.status == ToolResultStatus.OK
    assert first.metadata["cookies"].get("sid") == "abc"
    second = tool.execute(
        {"method": "GET", "url": f"{url}/private", "follow_redirects": False},
        _context(board, run_fixture, scope=scope, cookie_jar=jar),
    )
    assert second.status == ToolResultStatus.OK
    assert second.metadata["status_code"] == 200
    assert "private-ok" in board.artifacts.read(
        second.artifact_refs[0].artifact_id, run_id=run_fixture.run_id
    ).decode(errors="replace")


def test_cookie_jar_is_origin_scoped():
    jar = OriginCookieJar()
    jar.update_from_headers("http://127.0.0.1:8080/login", ["sid=abc; Path=/"])
    assert jar.values("http://127.0.0.1:8080/private")["sid"] == "abc"
    assert jar.values("http://127.0.0.1:9090/private") == {}
    assert jar.header("http://127.0.0.1:8080/x") == "sid=abc"

def test_probe_paths_summary(board, run_fixture, http_target):
    url, port = http_target
    scope = run_fixture.scope.model_copy(update={"allowed_ports": [port]})
    tool = build_catalog(profile="production").get("http.probe_paths")
    result = tool.execute(
        {
            "base_url": url,
            "paths": ["/probe-ok", "/probe-missing", "/probe-redirect"],
        },
        _context(board, run_fixture, scope=scope),
    )
    assert result.status == ToolResultStatus.OK
    assert len(result.artifact_refs) == 1
    artifact_payload = json.loads(
        board.artifacts.read(
            result.artifact_refs[0].artifact_id, run_id=run_fixture.run_id
        )
    )
    results = result.metadata["results"]
    assert [item["status"] for item in results] == [200, 404, 302]
    assert [item["status"] for item in artifact_payload["results"]] == [200, 404, 302]
    assert results[0]["length"] == 2
    assert results[2]["location"].endswith("/probe-ok")


def test_probe_paths_rejects_out_of_scope_path(board, run_fixture, http_target):
    url, port = http_target
    scope = run_fixture.scope.model_copy(update={"allowed_ports": [port]})
    tool = build_catalog(profile="production").get("http.probe_paths")
    result = tool.execute(
        {"base_url": url, "paths": ["/probe-ok", "http://192.0.2.10/"]},
        _context(board, run_fixture, scope=scope),
    )
    assert result.status == ToolResultStatus.OK
    assert "error" in result.metadata["results"][1]
    assert "scope" in result.metadata["results"][1]["error"]


def test_js_extract_endpoints_from_artifact(board, run_fixture):
    ref = board.artifacts.put_bytes(
        b"""<html><body>
        <form action="/submit" method="post"></form>
        <a href="/login">login</a>
        <script src="/static/app.js"></script>
        <script>
        fetch('/api/logs/list');
        axios.post('/api/logs/read', {});
        </script></body></html>""",
        run_id=run_fixture.run_id,
        instance_id=run_fixture.instance_id,
        media_type="text/html",
        source_tool="http.request",
        source_action_id="act-js",
        observation_source=ObservationSource.TARGET_DIRECT,
        max_bytes=65536,
    )
    tool = build_catalog(profile="production").get("js.extract_endpoints")
    result = tool.execute(
        {"artifact_id": ref.artifact_id, "base_url": "http://target.test"},
        _context(board, run_fixture),
    )
    assert result.status == ToolResultStatus.OK
    endpoints = result.metadata["endpoints"]
    assert "http://target.test/api/logs/list" in endpoints
    assert "http://target.test/api/logs/read" in endpoints
    assert "http://target.test/submit" in endpoints
    assert "http://target.test/static/app.js" in endpoints


def test_wordlist_read_lists_and_reads():
    tool = build_catalog(profile="production").get("wordlist.read")
    # The tool only needs a context for the wordlist path; use a minimal one.
    from ctf_agent.blackboard.store import Blackboard
    import tempfile
    with tempfile.TemporaryDirectory() as temp:
        board = Blackboard(Path(temp))
        try:
            from helpers import make_run
            run = make_run(board)
            ctx = _context(board, run)
            listing = tool.execute({}, ctx)
            assert "paths" in listing.metadata["available"]
            some = tool.execute({"name": "paths", "limit": 5}, ctx)
            assert some.metadata["total"] > 0
            assert len(some.metadata["words"]) == 5
            missing = tool.execute({"name": "../paths"}, ctx)
            assert missing.status == ToolResultStatus.TOOL_ERROR
        finally:
            board.close()

def test_http_multipart_with_artifact_file_part(board, run_fixture, http_target):
    url, port = http_target
    scope = run_fixture.scope.model_copy(update={"allowed_ports": [port]})
    artifact = board.artifacts.put_bytes(
        b"file-body",
        run_id=run_fixture.run_id,
        instance_id=run_fixture.instance_id,
        media_type="text/plain",
        source_tool="test",
        source_action_id=None,
        observation_source=ObservationSource.TARGET_DIRECT,
        max_bytes=65536,
    )
    tool = build_catalog(profile="production").get("http.request")
    result = tool.execute(
        {
            "method": "POST",
            "url": f"{url}/upload",
            "multipart": {
                "field": "value",
                "file": {
                    "artifact_id": artifact.artifact_id,
                    "filename": "x.txt",
                    "content_type": "text/plain",
                },
            },
        },
        _context(board, run_fixture, scope=scope),
    )
    assert result.status == ToolResultStatus.OK
    assert artifact.artifact_id in result.metadata["request_artifact_ids"]
    raw = board.artifacts.read(
        result.artifact_refs[0].artifact_id, run_id=run_fixture.run_id
    )
    assert b'name="field"' in raw and b"value" in raw
    assert b'name="file"; filename="x.txt"' in raw and b"file-body" in raw


def test_cookie_jar_login_redirect_does_not_clobber_session():
    jar = OriginCookieJar()
    jar.update_from_headers("http://127.0.0.1:8080/login", ["session=good; Path=/"])
    jar.update_from_headers(
        "http://127.0.0.1:8080/api",
        ["session=flash; Path=/"],
        status_code=302,
        location="/login",
    )
    assert jar.values("http://127.0.0.1:8080/api")["session"] == "good"
    jar.update_from_headers(
        "http://127.0.0.1:8080/dashboard",
        ["session=new; Path=/"],
        status_code=200,
    )
    assert jar.values("http://127.0.0.1:8080/api")["session"] == "new"


def test_cookie_jar_last_known_good_signin_and_max_age():
    jar = OriginCookieJar()
    jar.observe(
        "http://127.0.0.1:8080/dashboard",
        ["session=good; Path=/"],
        status_code=200,
    )
    assert jar.observe(
        "http://127.0.0.1:8080/private",
        ["session=flash; Path=/"],
        status_code=302,
        location="/signin",
    )
    assert jar.values("http://127.0.0.1:8080/private")["session"] == "good"

    assert jar.observe(
        "http://127.0.0.1:8080/private",
        ["session=; Max-Age=0; Path=/"],
        status_code=302,
        location="/login",
    )
    assert jar.values("http://127.0.0.1:8080/private")["session"] == "good"

    assert jar.observe("http://127.0.0.1:8080/private", [], status_code=401)
    assert jar.values("http://127.0.0.1:8080/private")["session"] == "good"


def test_http_download_archives_and_materializes(board, run_fixture, http_target):
    url, port = http_target
    scope = run_fixture.scope.model_copy(update={"allowed_ports": [port]})
    tool = build_catalog(profile="production").get("http.download")
    result = tool.execute(
        {"url": f"{url}/download-big", "materialize": True},
        _context(board, run_fixture, scope=scope),
    )
    assert result.status == ToolResultStatus.OK
    assert result.raw_complete is True
    ref = result.artifact_refs[0]
    assert ref.size_bytes == 2 * 1024 * 1024
    raw = board.artifacts.read(
        ref.artifact_id, run_id=run_fixture.run_id, limit_bytes=ref.size_bytes
    )
    assert raw == b"B" * (2 * 1024 * 1024)
    workspace_path = result.metadata["workspace_path"]
    assert workspace_path.startswith("downloads/")
    materialized = (
        Path(board.state_dir)
        / "runs"
        / run_fixture.run_id
        / "workspace"
        / workspace_path
    )
    assert materialized.read_bytes() == raw
    assert (materialized.stat().st_mode & 0o777) == 0o600
    assert result.metadata["sandbox_path"].startswith("/workspace/downloads/")


def test_http_download_truncation_marks_raw_incomplete(board, run_fixture, http_target):
    url, port = http_target
    scope = run_fixture.scope.model_copy(update={"allowed_ports": [port]})
    tool = build_catalog(profile="production").get("http.download")
    result = tool.execute(
        {"url": f"{url}/big", "max_bytes": 100},
        _context(board, run_fixture, scope=scope),
    )
    assert result.status == ToolResultStatus.OK
    assert result.raw_complete is False
    assert result.metadata["truncated"] is True
    assert result.artifact_refs[0].size_bytes == 100
    assert result.artifact_refs[0].raw_complete is False


def test_http_download_filename_sanitization(board, run_fixture, http_target):
    url, port = http_target
    scope = run_fixture.scope.model_copy(update={"allowed_ports": [port]})
    tool = build_catalog(profile="production").get("http.download")
    result = tool.execute(
        {"url": f"{url}/download-disposition", "materialize": True},
        _context(board, run_fixture, scope=scope),
    )
    assert result.status == ToolResultStatus.OK
    assert result.metadata["filename"] == "evil.zip"
    assert result.metadata["workspace_path"] == "downloads/evil.zip"


def test_http_download_rejects_out_of_scope_redirect(board, run_fixture, http_target):
    url, port = http_target
    scope = run_fixture.scope.model_copy(update={"allowed_ports": [port]})
    tool = build_catalog(profile="production").get("http.download")
    result = tool.execute(
        {"url": f"{url}/download-redirect-out"},
        _context(board, run_fixture, scope=scope),
    )
    assert result.status == ToolResultStatus.TOOL_ERROR
    assert result.error_code == "scope_rejected"


def test_http_download_follows_same_origin_redirect(board, run_fixture, http_target):
    url, port = http_target
    scope = run_fixture.scope.model_copy(update={"allowed_ports": [port]})
    tool = build_catalog(profile="production").get("http.download")
    result = tool.execute(
        {"url": f"{url}/download-redirect"},
        _context(board, run_fixture, scope=scope),
    )
    assert result.status == ToolResultStatus.OK
    assert result.metadata["status_code"] == 200
    assert len(result.metadata["redirects"]) == 1
    raw = board.artifacts.read(
        result.artifact_refs[0].artifact_id, run_id=run_fixture.run_id
    )
    assert b"contract-download-flag" in raw


def test_http_multipart_content_base64(board, run_fixture, http_target):
    url, port = http_target
    scope = run_fixture.scope.model_copy(update={"allowed_ports": [port]})
    payload = b"\x00\x01binary-data"
    tool = build_catalog(profile="production").get("http.request")
    result = tool.execute(
        {
            "method": "POST",
            "url": f"{url}/upload",
            "multipart": {
                "file": {
                    "content_base64": base64.b64encode(payload).decode("ascii"),
                    "filename": "x.bin",
                    "content_type": "application/octet-stream",
                }
            },
        },
        _context(board, run_fixture, scope=scope),
    )
    assert result.status == ToolResultStatus.OK
    raw = board.artifacts.read(
        result.artifact_refs[0].artifact_id, run_id=run_fixture.run_id
    )
    assert payload in raw
    assert b'filename="x.bin"' in raw


def test_http_multipart_rejects_ambiguous_part(board, run_fixture, http_target):
    url, port = http_target
    scope = run_fixture.scope.model_copy(update={"allowed_ports": [port]})
    tool = build_catalog(profile="production").get("http.request")
    result = tool.execute(
        {
            "method": "POST",
            "url": f"{url}/upload",
            "multipart": {"file": {"value": "a", "content_base64": "YQ=="}},
        },
        _context(board, run_fixture, scope=scope),
    )
    assert result.status == ToolResultStatus.TOOL_ERROR
    assert result.error_code == "invalid_arguments"


# ---------------------------------------------------------------------------
# Raw TCP / Redis
# ---------------------------------------------------------------------------


def _tcp_server(handler):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(8)
    server.settimeout(0.2)
    port = server.getsockname()[1]
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                conn, _ = server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handler, args=(conn,), daemon=True).start()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        stop.set()
        server.close()


def _banner_handler(conn):
    try:
        conn.sendall(b"HELLO\r\n")
        conn.settimeout(1.0)
        try:
            data = conn.recv(1024)
        except socket.timeout:
            data = b""
        if data:
            conn.sendall(b"ECHO:" + data)
    except OSError:
        pass
    finally:
        conn.close()


@pytest.fixture()
def tcp_banner_target():
    yield from _tcp_server(_banner_handler)


def _tcp_scope(run_fixture, port: int, *, allow: bool = True) -> Scope:
    return run_fixture.scope.model_copy(
        update={"allow_raw_tcp": allow, "allowed_ports": [port]}
    )


def test_tcp_exchange_banner_and_send(board, run_fixture, tcp_banner_target):
    port = tcp_banner_target
    scope = _tcp_scope(run_fixture, port)
    tool = build_catalog(profile="production").get("tcp.exchange")
    result = tool.execute(
        {"host": "127.0.0.1", "port": port, "read_timeout_seconds": 1},
        _context(board, run_fixture, scope=scope),
    )
    assert result.status == ToolResultStatus.OK
    raw = board.artifacts.read(
        result.artifact_refs[0].artifact_id, run_id=run_fixture.run_id
    )
    assert b"HELLO" in raw
    assert result.metadata["connected_ip"] == "127.0.0.1"

    result = tool.execute(
        {
            "host": "127.0.0.1",
            "port": port,
            "send": "PING\r\n",
            "read_until": "ECHO:",
            "read_timeout_seconds": 1,
        },
        _context(board, run_fixture, scope=scope),
    )
    assert result.status == ToolResultStatus.OK
    assert result.metadata["read_until_matched"] is True
    raw = board.artifacts.read(
        result.artifact_refs[0].artifact_id, run_id=run_fixture.run_id
    )
    assert b"ECHO:PING" in raw
    assert result.metadata["sent_bytes"] == 6
    assert "PING" not in json.dumps(result.metadata)


def test_tcp_exchange_requires_raw_tcp_authorization(board, run_fixture, tcp_banner_target):
    port = tcp_banner_target
    scope = _tcp_scope(run_fixture, port, allow=False)
    tool = build_catalog(profile="production").get("tcp.exchange")
    result = tool.execute(
        {"host": "127.0.0.1", "port": port},
        _context(board, run_fixture, scope=scope),
    )
    assert result.status == ToolResultStatus.TOOL_ERROR
    assert result.error_code == "scope_rejected"


def test_tcp_exchange_truncates_at_max_bytes(board, run_fixture):
    def handler(conn):
        try:
            conn.sendall(b"C" * 10000)
        except OSError:
            pass
        finally:
            conn.close()

    for port in _tcp_server(handler):
        scope = _tcp_scope(run_fixture, port)
        tool = build_catalog(profile="production").get("tcp.exchange")
        result = tool.execute(
            {
                "host": "127.0.0.1",
                "port": port,
                "max_bytes": 100,
                "read_timeout_seconds": 1,
            },
            _context(board, run_fixture, scope=scope),
        )
        assert result.status == ToolResultStatus.OK
        assert result.metadata["truncated"] is True
        assert result.raw_complete is False
        assert result.artifact_refs[0].size_bytes == 100


def test_tcp_exchange_connection_refused(board, run_fixture):
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    scope = run_fixture.scope.model_copy(
        update={"allow_raw_tcp": True, "allowed_ports": [port]}
    )
    tool = build_catalog(profile="production").get("tcp.exchange")
    result = tool.execute(
        {"host": "127.0.0.1", "port": port, "connect_timeout_seconds": 1},
        _context(board, run_fixture, scope=scope),
    )
    assert result.status in {
        ToolResultStatus.TOOL_ERROR,
        ToolResultStatus.TIMEOUT,
    }
    assert result.error_code in {"connection_failed", "connect_timeout"}
    assert result.artifact_refs == []


def test_tcp_port_scan_classifies_open_and_closed(board, run_fixture, tcp_banner_target):
    port = tcp_banner_target
    closed_probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    closed_probe.bind(("127.0.0.1", 0))
    closed_port = closed_probe.getsockname()[1]
    closed_probe.close()
    scope = run_fixture.scope.model_copy(
        update={"allow_raw_tcp": True, "allowed_ports": [port, closed_port]}
    )
    tool = build_catalog(profile="production").get("tcp.port_scan")
    result = tool.execute(
        {
            "host": "127.0.0.1",
            "ports": [port, closed_port],
            "connect_timeout_seconds": 1,
        },
        _context(board, run_fixture, scope=scope),
    )
    assert result.status == ToolResultStatus.OK
    states = {item["port"]: item["state"] for item in result.metadata["results"]}
    assert states[port] == "open"
    assert states[closed_port] == "closed"
    assert result.metadata["open_ports"] == [port]
    assert result.raw_complete is True
    raw = board.artifacts.read(
        result.artifact_refs[0].artifact_id, run_id=run_fixture.run_id
    )
    assert b'"open_ports"' in raw


def test_tcp_port_scan_requires_raw_tcp_authorization(board, run_fixture, tcp_banner_target):
    port = tcp_banner_target
    scope = run_fixture.scope.model_copy(
        update={"allow_raw_tcp": False, "allowed_ports": [port]}
    )
    tool = build_catalog(profile="production").get("tcp.port_scan")
    result = tool.execute(
        {"host": "127.0.0.1", "ports": [port]},
        _context(board, run_fixture, scope=scope),
    )
    assert result.status == ToolResultStatus.TOOL_ERROR
    assert result.error_code == "scope_rejected"


def test_tcp_port_scan_preset_is_bounded(board, run_fixture, tcp_banner_target):
    port = tcp_banner_target
    from ctf_agent.ports import COMMON_TCP_PORTS, MAX_SCAN_PORTS

    assert len(COMMON_TCP_PORTS) <= MAX_SCAN_PORTS
    scope = run_fixture.scope.model_copy(
        update={
            "allow_raw_tcp": True,
            "allowed_ports": sorted(set(COMMON_TCP_PORTS) | {port}),
        }
    )
    tool = build_catalog(profile="production").get("tcp.port_scan")
    result = tool.execute(
        {"host": "127.0.0.1", "ports": [port], "ports_preset": "common"},
        _context(board, run_fixture, scope=scope),
    )
    assert result.status == ToolResultStatus.OK
    assert port in result.metadata["open_ports"]
    assert result.metadata["scanned"] == len(set(COMMON_TCP_PORTS) | {port})


def test_redis_command_zero_byte_timeout(board, run_fixture):
    def handler(conn):
        try:
            time.sleep(3)
        finally:
            conn.close()

    for port in _tcp_server(handler):
        scope = _tcp_scope(run_fixture, port)
        tool = build_catalog(profile="production").get("redis.command")
        result = tool.execute(
            {
                "host": "127.0.0.1",
                "port": port,
                "commands": [["PING"]],
                "timeout_seconds": 1,
            },
            _context(board, run_fixture, scope=scope),
        )
        assert result.status == ToolResultStatus.TIMEOUT
        assert result.metadata["outcome_unknown"] is True
        assert result.raw_complete is False


def test_tcp_exchange_zero_byte_read_timeout(board, run_fixture):
    def handler(conn):
        try:
            time.sleep(3)
        finally:
            conn.close()

    for port in _tcp_server(handler):
        scope = _tcp_scope(run_fixture, port)
        tool = build_catalog(profile="production").get("tcp.exchange")
        result = tool.execute(
            {"host": "127.0.0.1", "port": port, "read_timeout_seconds": 1},
            _context(board, run_fixture, scope=scope),
        )
        assert result.status == ToolResultStatus.TIMEOUT
        assert result.error_code == "read_timeout"


def _parse_resp_commands(buffer: bytes):
    commands = []
    pos = 0
    while pos < len(buffer) and buffer[pos : pos + 1] == b"*":
        end = buffer.find(b"\r\n", pos)
        if end < 0:
            break
        count = int(buffer[pos + 1 : end])
        pos = end + 2
        args = []
        complete = True
        for _ in range(count):
            end = buffer.find(b"\r\n", pos)
            if end < 0:
                complete = False
                break
            size = int(buffer[pos + 1 : end])
            pos = end + 2
            if len(buffer) < pos + size + 2:
                complete = False
                break
            args.append(buffer[pos : pos + size])
            pos += size + 2
        if not complete:
            break
        commands.append(args)
    return commands, buffer[pos:]


def _redis_handler(conn):
    buffer = b""
    try:
        while True:
            data = conn.recv(65536)
            if not data:
                return
            buffer += data
            commands, buffer = _parse_resp_commands(buffer)
            for args in commands:
                name = args[0].upper() if args else b""
                if name == b"PING":
                    conn.sendall(b"+PONG\r\n")
                elif name == b"AUTH":
                    conn.sendall(b"+OK\r\n")
                elif name == b"SET":
                    conn.sendall(b"+OK\r\n")
                elif name == b"GET":
                    conn.sendall(b"$3\r\nval\r\n")
                else:
                    conn.sendall(b"-ERR unknown\r\n")
    except OSError:
        pass
    finally:
        conn.close()


@pytest.fixture()
def redis_target():
    yield from _tcp_server(_redis_handler)


def test_redis_command_parses_replies(board, run_fixture, redis_target):
    port = redis_target
    scope = _tcp_scope(run_fixture, port)
    tool = build_catalog(profile="production").get("redis.command")
    result = tool.execute(
        {
            "host": "127.0.0.1",
            "port": port,
            "commands": [["PING"], ["SET", "k", "v"], ["GET", "k"]],
        },
        _context(board, run_fixture, scope=scope),
    )
    assert result.status == ToolResultStatus.OK
    assert result.raw_complete is True
    assert result.metadata["replies"] == ["PONG", "OK", "val"]
    raw = board.artifacts.read(
        result.artifact_refs[0].artifact_id, run_id=run_fixture.run_id
    )
    assert b"PONG" in raw


def test_redis_command_does_not_leak_password(board, run_fixture, redis_target):
    port = redis_target
    scope = _tcp_scope(run_fixture, port)
    tool = build_catalog(profile="production").get("redis.command")
    result = tool.execute(
        {
            "host": "127.0.0.1",
            "port": port,
            "password": "super-secret-password",
            "commands": [["PING"]],
        },
        _context(board, run_fixture, scope=scope),
    )
    assert result.status == ToolResultStatus.OK
    assert result.metadata["preflight"] == ["AUTH"]
    assert "super-secret-password" not in json.dumps(result.metadata)


def test_redis_command_parse_error_is_an_observation(board, run_fixture):
    def handler(conn):
        try:
            conn.recv(65536)
            conn.sendall(b"garbage\r\n")
        except OSError:
            pass
        finally:
            conn.close()

    for port in _tcp_server(handler):
        scope = _tcp_scope(run_fixture, port)
        tool = build_catalog(profile="production").get("redis.command")
        result = tool.execute(
            {
                "host": "127.0.0.1",
                "port": port,
                "commands": [["PING"]],
                "timeout_seconds": 2,
            },
            _context(board, run_fixture, scope=scope),
        )
        assert result.status == ToolResultStatus.OK
        assert result.metadata["parse_error"]
        raw = board.artifacts.read(
            result.artifact_refs[0].artifact_id, run_id=run_fixture.run_id
        )
        assert b"garbage" in raw


# ---------------------------------------------------------------------------
# local.python
# ---------------------------------------------------------------------------


def test_local_python_disabled(board, run_fixture):
    tool = LocalPythonTool()
    result = tool.execute(
        {"code": "print(1)"},
        _context(board, run_fixture, options={"enable_local_python": False}),
    )
    assert result.status == ToolResultStatus.TOOL_ERROR
    assert result.error_code == "disabled"


def test_local_python_fails_closed_without_sandbox(board, run_fixture, monkeypatch):
    tool = LocalPythonTool()

    def fake_run(self, argv, workspace, sandbox_root, timeout, stdin, ctx):
        return _RunResult(
            stdout=b"",
            stderr=b"",
            returncode=None,
            timed_out=False,
            truncated=False,
            setup_failed=True,
            duration_ms=0,
        )

    monkeypatch.setattr(LocalPythonTool, "_run", fake_run)
    result = tool.execute(
        {"code": "print(1)"},
        _context(board, run_fixture, options={"enable_local_python": True}),
    )
    assert result.status == ToolResultStatus.TOOL_ERROR
    assert result.error_code == "sandbox_unavailable"


def test_local_python_script_and_artifacts(board, run_fixture, monkeypatch):
    tool = LocalPythonTool()
    seen: dict[str, object] = {}

    def fake_run(self, argv, workspace, sandbox_root, timeout, stdin, ctx):
        seen["argv"] = argv
        seen["stdin"] = stdin
        return _RunResult(
            stdout=b"decoded-output",
            stderr=b"a warning",
            returncode=0,
            timed_out=False,
            truncated=False,
            setup_failed=False,
            duration_ms=3,
        )

    monkeypatch.setattr(LocalPythonTool, "_run", fake_run)
    result = tool.execute(
        {"code": "print('hi')", "stdin": "input-data"},
        _context(board, run_fixture, options={"enable_local_python": True}),
    )
    assert result.status == ToolResultStatus.OK
    assert result.raw_complete is True
    assert seen["stdin"] == b"input-data"
    assert Path(str(seen["argv"][0])).name.startswith("python3")
    assert seen["argv"][1:3] == ["-I", "-S"]
    assert "-B" in seen["argv"]
    assert result.metadata["stdin_source"] == "text"
    assert result.metadata["code_sha256"]
    stdout_ref, stderr_ref = result.artifact_refs
    assert (
        board.artifacts.read(stdout_ref.artifact_id, run_id=run_fixture.run_id)
        == b"decoded-output"
    )
    assert (
        board.artifacts.read(stderr_ref.artifact_id, run_id=run_fixture.run_id)
        == b"a warning"
    )
    script = (
        Path(board.state_dir)
        / "runs"
        / run_fixture.run_id
        / "workspace"
        / "_local_python"
    )
    scripts = list(script.rglob("script.py"))
    assert scripts
    text = scripts[0].read_text(encoding="utf-8")
    assert "sys.addaudithook" in text
    assert "print('hi')" in text


def test_local_python_stdin_artifact(board, run_fixture, monkeypatch):
    artifact = board.artifacts.put_bytes(
        b"artifact-input",
        run_id=run_fixture.run_id,
        instance_id=run_fixture.instance_id,
        media_type="text/plain",
        source_tool="http.download",
        source_action_id=None,
        observation_source=ObservationSource.TARGET_DIRECT,
        max_bytes=65536,
    )
    tool = LocalPythonTool()

    def fake_run(self, argv, workspace, sandbox_root, timeout, stdin, ctx):
        return _RunResult(
            stdout=stdin,
            stderr=b"",
            returncode=0,
            timed_out=False,
            truncated=False,
            setup_failed=False,
            duration_ms=1,
        )

    monkeypatch.setattr(LocalPythonTool, "_run", fake_run)
    result = tool.execute(
        {"code": "print(1)", "stdin_artifact_id": artifact.artifact_id},
        _context(board, run_fixture, options={"enable_local_python": True}),
    )
    assert result.status == ToolResultStatus.OK
    assert result.metadata["stdin_source"] == "artifact"
    assert result.metadata["stdin_artifact_id"] == artifact.artifact_id
    assert (
        board.artifacts.read(
            result.artifact_refs[0].artifact_id, run_id=run_fixture.run_id
        )
        == b"artifact-input"
    )


def test_local_python_real_sandbox_flags_and_audit_hook(board, run_fixture):
    tool = LocalPythonTool()
    code = "\n".join(
        [
            "import sys",
            "print(sys.flags.isolated, sys.flags.no_site, sys.dont_write_bytecode)",
            "import socket",
            "try:",
            "    socket.create_connection(('127.0.0.1', 1), timeout=1)",
            "    print('network-allowed')",
            "except PermissionError:",
            "    print('blocked')",
            "except Exception as exc:",
            "    print('other', type(exc).__name__)",
        ]
    )
    result = tool.execute(
        {"code": code, "timeout_seconds": 10},
        _context(board, run_fixture, options={"enable_local_python": True}),
    )
    if result.error_code == "sandbox_unavailable":
        pytest.skip("unprivileged namespace/chroot unavailable in this environment")
    assert result.status == ToolResultStatus.OK
    stdout = board.artifacts.read(
        result.artifact_refs[0].artifact_id, run_id=run_fixture.run_id
    )
    assert b"1 1 True" in stdout
    assert b"blocked" in stdout


def test_pivot_tools_are_opt_in():
    from ctf_agent.tools.pivot import PivotHttpTool, TargetExecTool

    default = build_catalog(profile="production")
    assert "target.exec" not in default.tool_ids()
    assert "pivot.http" not in default.tool_ids()
    enabled = build_catalog(profile="production", enable_pivot=True)
    assert {"target.exec", "pivot.http"} <= set(enabled.tool_ids())
    for tool_id in ("target.exec", "pivot.http"):
        spec = enabled.get(tool_id).spec()
        assert spec.requires_authorization
        assert spec.risk_level.value == "high"


def test_target_exec_and_pivot_http(http_target, board: Blackboard, run_fixture):
    from ctf_agent.tools.pivot import PivotHttpTool, TargetExecTool

    base, _port = http_target
    scope = run_fixture.scope.model_copy(
        update={"allowed_pivot_cidrs": ["10.20.0.0/16"]}
    )
    ctx = _context(
        board, run_fixture, scope=scope, options={"enable_pivot": True}
    )

    exec_result = TargetExecTool().execute(
        {
            "url": f"{base}/exec?cmd={{cmd}}",
            "command": "id; uname -a",
            "encoding": "url",
            "expect_contains": "cmd=",
        },
        ctx,
    )
    assert exec_result.status == ToolResultStatus.OK
    assert "cmd=id" in exec_result.preview
    assert exec_result.artifact_refs
    assert exec_result.metadata["target_side_execution"] is True
    assert exec_result.metadata["execution_confirmed"] is True
    unconfirmed = TargetExecTool().execute(
        {
            "url": f"{base}/exec?cmd={{cmd}}",
            "command": "id",
            "encoding": "url",
            "expect_contains": "not-present-marker",
        },
        ctx,
    )
    assert unconfirmed.metadata["execution_confirmed"] is False

    pivot_result = PivotHttpTool().execute(
        {
            "via_url": f"{base}/tunnel?url={{target}}",
            "target_url": "http://10.20.0.5:8080/login",
        },
        ctx,
    )
    assert pivot_result.status == ToolResultStatus.OK
    assert "target=http://10.20.0.5:8080/login" in pivot_result.preview
    assert pivot_result.metadata["pivot"] is True

    denied = PivotHttpTool().execute(
        {
            "via_url": f"{base}/tunnel?url={{target}}",
            "target_url": "http://10.99.0.5:8080/login",
        },
        ctx,
    )
    assert denied.status == ToolResultStatus.TOOL_ERROR
    assert denied.error_code == "scope_rejected"
