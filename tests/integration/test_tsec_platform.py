"""TSecBench adapter against httpx MockTransport."""
from __future__ import annotations

import json

import httpx
import pytest

from ctf_agent.contracts import SubmissionStatus
from ctf_agent.platform.tsec import TsecClient


pytestmark = pytest.mark.integration


def _client(handler) -> TsecClient:
    return TsecClient(
        "https://benchmark.test",
        "token-123",
        transport=httpx.MockTransport(handler),
    )


def test_list_start_hint_close_shapes():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["benchmark_token"] == "token-123"
        if request.url.path == "/openapi/v1/challenges":
            return httpx.Response(
                200,
                json=[
                    {
                        "unique_code": "c01",
                        "description": "demo",
                        "difficulty": "easy",
                        "level": 1,
                        "total_score": 100,
                        "flag_count": 2,
                        "correct_flag_count": 1,
                        "is_completed": False,
                        "container_status": "available",
                        "container_addr": ["10.0.1.5:8080"],
                    }
                ],
            )
        if request.url.path == "/openapi/v1/challenges/start":
            assert request.url.params["unique_code"] == "c01"
            return httpx.Response(200, json={"unique_code": "c01", "container_addr": ["10.0.1.5:8080"]})
        if request.url.path == "/openapi/v1/challenges/hint":
            return httpx.Response(200, json={"unique_code": "c01", "hint": "check robots"})
        if request.url.path == "/openapi/v1/challenges/close":
            return httpx.Response(200, json={"unique_code": "c01", "closed": True})
        raise AssertionError(request.url.path)

    client = _client(handler)
    challenges = client.list_challenges()
    assert challenges[0].challenge_id == "c01"
    assert challenges[0].flag_count == 2
    assert challenges[0].container_addr == ["http://10.0.1.5:8080"]
    info = client.start("c01")
    assert info.instance_id.startswith("inst-")
    assert info.container_addr == ["http://10.0.1.5:8080"]
    assert client.hint("c01") == "check robots"
    assert client.close("c01") is True


def test_submit_accepted_rejected_duplicate_and_transient():
    def accepted(request):
        body = json.loads(request.content)
        assert body == {"unique_code": "c01", "flag": "flag{ok}"}
        return httpx.Response(
            200,
            json={
                "correct": True,
                "awarded": 50,
                "cumulative_score": 50,
                "correct_flag_count": 1,
                "total_flag_count": 2,
                "matched_flag_index": 0,
            },
        )

    response = _client(accepted).submit("c01", "flag{ok}")
    assert response.status == SubmissionStatus.ACCEPTED
    assert response.awarded == 50
    assert response.correct_flag_count == 1

    def rejected(request):
        return httpx.Response(
            200,
            json={"correct": False, "awarded": 0, "correct_flag_count": 0, "total_flag_count": 2},
        )

    assert _client(rejected).submit("c01", "flag{bad}").status == SubmissionStatus.REJECTED

    def duplicate(request):
        return httpx.Response(
            409,
            json={
                "code": "duplicate",
                "message": "already accepted",
                "detail": {"correct_flag_count": 2, "total_flag_count": 2, "matched_flag_index": 1},
            },
        )

    duplicate_response = _client(duplicate).submit("c01", "flag{ok}")
    assert duplicate_response.status == SubmissionStatus.DUPLICATE
    assert duplicate_response.correct is True
    assert duplicate_response.correct_flag_count == 2

    def unavailable(request):
        return httpx.Response(503, json={"code": "resource_unavailable", "message": "busy"})

    transient = _client(unavailable).submit("c01", "flag{ok}")
    assert transient.status == SubmissionStatus.TRANSIENT_ERROR
    assert transient.transient is True


def test_submit_validation_and_context_errors():
    def validation(request):
        return httpx.Response(422, json={"detail": [{"loc": ["body", "flag"], "msg": "bad"}]})

    response = _client(validation).submit("c01", "flag{x}")
    assert response.status == SubmissionStatus.REJECTED
    assert response.error_code

    def missing(request):
        return httpx.Response(404, json={"code": "challenge_not_found", "message": "missing"})

    response = _client(missing).submit("c01", "flag{x}")
    assert response.status == SubmissionStatus.UNKNOWN
    assert response.error_code == "challenge_not_found"

    def invalid_state(request):
        return httpx.Response(409, json={"code": "invalid_state", "message": "task ended"})

    response = _client(invalid_state).submit("c01", "flag{x}")
    assert response.status == SubmissionStatus.UNKNOWN
    assert response.error_code == "invalid_state"
