"""Contract tests for every tool plugin.

These tests are intentionally black-box: they use the same registry and
ToolContext a live run uses.  They cover schema validation, scope checks,
redirect scoping, timeouts, output caps, artifact provenance and idempotency.
"""
from __future__ import annotations

import hashlib
import http.server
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
        if self.path.startswith("/ok"):
            self._send(200, b"hello world flag{contract-direct-flag}")
        elif self.path.startswith("/big"):
            self._send(200, b"A" * 5000)
        elif self.path.startswith("/slow"):
            time.sleep(1.5)
            self._send(200, b"slow")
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
    for tool_id in ("http.probe_paths", "js.extract_endpoints", "wordlist.read"):
        assert tool_id in production.tool_ids()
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
    assert "flag{<redacted>}" in result.preview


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
    assert result.artifact_refs == []
    results = result.metadata["results"]
    assert [item["status"] for item in results] == [200, 404, 302]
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

