"""Full CLI run against loopback model, target and TSecBench-shaped servers."""
from __future__ import annotations

import http.server
import json
import threading
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from ctf_agent.cli import main


pytestmark = pytest.mark.integration


class _ApiHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        return

    def _send(self, status: int, payload: dict):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/openapi/v1/challenges":
            self._send(
                200,
                [
                    {
                        "unique_code": "c01",
                        "description": "loopback demo",
                        "difficulty": "easy",
                        "level": 1,
                        "total_score": 100,
                        "flag_count": 1,
                        "correct_flag_count": 0,
                        "is_completed": False,
                        "container_status": "stopped",
                        "container_addr": [],
                    }
                ],
            )
            return
        self._send(404, {"code": "not_found"})

    def do_POST(self):
        path = urlsplit(self.path).path
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        if path == "/v1/chat/completions":
            messages = body.get("messages", [])
            joined = "\n".join(str(item.get("content", "")) for item in messages)
            if "兵部执行器" in joined:
                content = json.dumps(
                    {
                        "kind": "tool_call",
                        "tool_id": "http.request",
                        "arguments": {
                            "method": "GET",
                            "url": self.server.target_url,
                        },
                        "rationale": "read the target",
                    }
                )
            else:
                content = json.dumps(
                    {
                        "kind": "act",
                        "hypothesis": "the target page contains a flag",
                        "objective": "request the target and inspect the full response",
                        "expected_observation": "complete raw response with a flag",
                        "allowed_capabilities": ["http.request"],
                        "max_tool_calls": 2,
                        "max_seconds": 30,
                        "stop_on": ["hypothesis_confirmed"],
                    }
                )
            self._send(
                200,
                {
                    "id": "chat-1",
                    "choices": [{"message": {"content": content}}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 10},
                },
            )
            return
        if path == "/openapi/v1/challenges/start":
            self._send(
                200,
                {"unique_code": "c01", "container_addr": [self.server.target_addr]},
            )
            return
        if path == "/openapi/v1/challenges/submit":
            self.server.submits.append(body)
            self._send(
                200,
                {
                    "correct": True,
                    "awarded": 100,
                    "cumulative_score": 100,
                    "correct_flag_count": 1,
                    "total_flag_count": 1,
                    "matched_flag_index": 0,
                },
            )
            return
        if path == "/openapi/v1/challenges/close":
            self.server.closes += 1
            self._send(200, {"unique_code": "c01", "closed": True})
            return
        self._send(404, {"code": "not_found"})


class _TargetHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        return

    def do_GET(self):
        body = b"hello flag{cli-live-stack}"
        self.server.requests += 1
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _server(handler):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.handle_error = lambda *args: None
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def test_cli_run_loopback_full_stack(tmp_path: Path, monkeypatch, capsys):
    target_server = _server(_TargetHandler)
    target_server.requests = 0
    target_port = target_server.server_address[1]
    target_url = f"http://127.0.0.1:{target_port}/target"

    api_server = _server(_ApiHandler)
    api_server.submits = []
    api_server.closes = 0
    api_server.target_url = target_url
    api_server.target_addr = f"127.0.0.1:{target_port}"
    api_port = api_server.server_address[1]

    try:
        monkeypatch.setenv("CTF_TEST_KEY", "test-key")
        monkeypatch.setenv("BENCHMARK_BASE_URL", f"http://127.0.0.1:{api_port}")
        monkeypatch.setenv("BENCHMARK_TOKEN", "token")

        (tmp_path / "models.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "models": {
                        "m": {
                            "provider": "openai_compatible",
                            "model_name": "m",
                            "base_url": f"http://127.0.0.1:{api_port}/v1",
                            "api_key_envs": ["CTF_TEST_KEY"],
                            "context_window": 100000,
                            "max_output_tokens": 4096,
                            "supports_structured_output": False,
                            "max_retries": 0,
                            "timeout_seconds": 10,
                        }
                    },
                    "roles": {
                        "prime_minister": {"chain": ["m"]},
                        "executor": {"chain": ["m"]},
                    },
                }
            ),
            encoding="utf-8",
        )
        (tmp_path / "platform.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "kind": "tsec",
                    "base_url_env": "BENCHMARK_BASE_URL",
                    "token_env": "BENCHMARK_TOKEN",
                    "manage_instances": True,
                    "submit_idempotent": True,
                }
            ),
            encoding="utf-8",
        )
        (tmp_path / "agent.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "state_dir": "state",
                    "models": "models.json",
                    "platform": "platform.json",
                    "tool_profile": "production",
                    "log_level": "WARNING",
                }
            ),
            encoding="utf-8",
        )
        (tmp_path / "scope.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "scope_id": "scope-cli",
                    "authorized": True,
                    "allowed_hosts": ["127.0.0.1"],
                    "allowed_ports": [target_port, api_port],
                    "allowed_schemes": ["http"],
                }
            ),
            encoding="utf-8",
        )
        (tmp_path / "budget.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "max_wall_seconds": 60,
                    "max_model_tokens": 100000,
                    "max_model_calls": 20,
                    "max_tool_calls": 10,
                    "max_tool_calls_per_task": 3,
                    "max_submissions": 5,
                    "max_inspect_decisions": 2,
                    "max_decisions": 10,
                }
            ),
            encoding="utf-8",
        )

        code = main(
            [
                "run",
                "--config",
                str(tmp_path / "agent.json"),
                "--challenge",
                "c01",
                "--scope",
                str(tmp_path / "scope.json"),
                "--budget",
                str(tmp_path / "budget.json"),
                "--goal",
                "find the flag",
            ]
        )
        assert code == 0
        assert target_server.requests == 1
        assert len(api_server.submits) == 1
        assert api_server.submits[0]["flag"] == "flag{cli-live-stack}"
        assert api_server.closes == 1
        # Target data is preserved in this lab-only project; the flag may
        # appear in logs/exports.  The official submission is asserted above.
        capsys.readouterr()
    finally:
        api_server.shutdown()
        api_server.server_close()
        target_server.shutdown()
        target_server.server_close()
