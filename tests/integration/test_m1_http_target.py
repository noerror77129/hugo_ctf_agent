"""M1 controlled loopback target: real HTTP bytes, full-response scanning."""
from __future__ import annotations

import http.server
import threading
from pathlib import Path

import pytest

from ctf_agent.blackboard.store import Blackboard
from ctf_agent.bootstrap import build_offline_runner
from ctf_agent.contracts import RunStatus
from helpers import make_agent, make_platform, make_run, make_scope, make_script


pytestmark = pytest.mark.integration


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        return

    def do_GET(self):
        if self.path.startswith("/tail-flag"):
            body = b"A" * 85000 + b" flag{http-full-scan} flag{decoy-after-success}"
        elif self.path.startswith("/echo"):
            body = b"echo"
        else:
            body = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture()
def target():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.handle_error = lambda *args: None
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    yield f"http://127.0.0.1:{port}", port
    server.shutdown()
    server.server_close()


def _script(url: str):
    script = make_script()
    script.add(
        "prime_minister",
        {
            "kind": "act",
            "hypothesis": "the HTTP response contains a flag beyond the preview",
            "objective": "request the target and scan the complete response",
            "expected_observation": "complete raw response with a flag",
            "allowed_capabilities": ["http.request"],
            "max_tool_calls": 2,
            "max_seconds": 30,
            "stop_on": ["hypothesis_confirmed"],
        },
    )
    script.add(
        "executor",
        {
            "kind": "tool_call",
            "tool_id": "http.request",
            "arguments": {"method": "GET", "url": url},
            "rationale": "read the complete response",
        },
    )
    script.add("prime_minister", {"kind": "finish", "reason": "done", "proposed_outcome": "completed"})
    return script


def test_full_response_is_scanned_even_when_preview_truncates(tmp_path: Path, target):
    url, port = target
    state = tmp_path / "state"
    seed = Blackboard(state)
    scope = make_scope(allowed_hosts=["127.0.0.1"], allowed_ports=[port])
    run = make_run(seed, scope=scope, target=url)
    seed.close()
    platform = make_platform()
    script = _script(f"{url}/tail-flag")
    runner, board = build_offline_runner(
        state_dir=state,
        run=run,
        script=script,
        fixture_responses={},
        platform=platform,
        config=make_agent(),
    )
    try:
        outcome = runner.run()
        assert outcome.status == "completed"
        assert len(platform.submissions) == 1
        assert platform.submissions[0]["flag"] == "flag{http-full-scan}"
        executor_prompts = [
            item for item in script.prompts if item["role"] == "executor"
        ]
        assert executor_prompts
        assert "flag{http-full-scan}" not in str(executor_prompts[0]["messages"])
        final = board.get_run(run.run_id)
        assert final.status == RunStatus.COMPLETED
        assert final.official_correct_flag_count == 1
    finally:
        board.close()
