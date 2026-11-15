"""Observation-based progress and repetition signals."""
from __future__ import annotations

from ctf_agent import progress
from ctf_agent.blackboard.store import Blackboard
from ctf_agent.contracts import (
    ActionStatus,
    Fact,
    FactKind,
    FactStatus,
    ObservationSource,
    TaskDecision,
    ToolCall,
    ToolResult,
    ToolResultStatus,
)
from ctf_agent.jsonutil import sha256_hex

from helpers import make_budget, make_run, make_scope


def _action(url: str, body: str, *, params=None, method: str = "GET"):
    return (
        "http.request",
        {"method": method, "url": url, "params": params or {}},
        {
            "status": "ok",
            "metadata": {
                "method": method,
                "url": url,
                "status_code": 200,
                "body_sha256": body,
            },
        },
    )


def test_static_fallback_detects_same_url_parameter_variants():
    actions = [
        _action("http://target.test/index.php", "same", params={"action": "login"}),
        _action("http://target.test/index.php", "same", params={"action": "register"}),
        _action("http://target.test/index.php", "same", params={"action": "admin"}),
    ]
    groups = progress.static_fallback_groups(actions)
    assert len(groups) == 1
    assert groups[0]["variants"] == 3
    assert groups[0]["endpoint"] == "http://target.test/index.php"
    assert groups[0]["body_sha256"] == "same"


def test_static_fallback_ignores_varying_bodies():
    actions = [
        _action("http://target.test/index.php", "one", params={"action": "login"}),
        _action("http://target.test/index.php", "two", params={"action": "register"}),
    ]
    assert progress.static_fallback_groups(actions) == []


def test_static_fallback_detects_same_body_on_different_endpoints():
    actions = [
        _action("http://target.test/login", "same"),
        _action("http://target.test/register", "same"),
    ]
    groups = progress.static_fallback_groups(actions)
    assert len(groups) == 1
    assert set(groups[0]["urls"]) == {
        "http://target.test/login",
        "http://target.test/register",
    }


def test_observation_signature_ignores_parameter_values():
    first = progress.observation_signature(
        *_action("http://target.test/api.php", "body", params={"id": "1"})
    )
    second = progress.observation_signature(
        *_action("http://target.test/api.php", "body", params={"id": "2"})
    )
    different_body = progress.observation_signature(
        *_action("http://target.test/api.php", "other", params={"id": "1"})
    )
    assert first == second
    assert first != different_body


def test_family_lock_after_repeated_identical_result():
    actions = [
        _action("http://target.test/index.php", "same", params={"action": f"a{i}"})
        for i in range(10)
    ]
    locked = progress.family_locked(
        actions,
        "http.request",
        {"method": "GET", "url": "http://target.test/index.php", "params": {"action": "x"}},
        10,
    )
    assert locked is not None
    assert locked["repeats"] == 10
    # A different endpoint is a different family and stays usable.
    assert (
        progress.family_locked(
            actions,
            "http.request",
            {"method": "GET", "url": "http://target.test/admin.php"},
            10,
        )
        is None
    )


def test_working_state_exposes_locked_families(board: Blackboard):
    run = make_run(board, budget=make_budget(max_tool_calls_per_task=20, max_tool_calls=40))
    decision = TaskDecision(
        kind="act",
        direction="recon",
        hypothesis="repeated variants",
        objective="detect repetition",
        expected_observation="different bodies",
        allowed_capabilities=["http.request"],
        target_scope_ref=run.scope.scope_id,
        max_tool_calls=20,
        max_seconds=60,
    )
    task = board.create_task(run, decision, "task-family")
    budget = board.budget_state(run.run_id)

    for index in range(10):
        action_id = f"act-family-{index}"
        call = ToolCall(
            action_id=action_id,
            run_id=run.run_id,
            task_id=task.task_id,
            tool_id="http.request",
            tool_version="1",
            arguments={
                "method": "GET",
                "url": "http://target.test/index.php",
                "params": {"action": f"a{index}"},
            },
            idempotency_key=f"idem-{action_id}",
        )
        board.reserve_action(task, call, budget)
        board.start_action(action_id)
        board.finish_action(
            action_id,
            ToolResult(
                action_id=action_id,
                tool_id="http.request",
                tool_version="1",
                status=ToolResultStatus.OK,
                preview="{}",
                metadata={
                    "method": "GET",
                    "url": "http://target.test/index.php",
                    "status_code": 200,
                    "body_sha256": "same-body",
                },
                raw_complete=True,
            ),
            ActionStatus.OBSERVED,
            "none",
        )

    state = board.working_state(run.run_id, max_family_repeats=10)
    assert state["locked_families"]
    assert (
        "http.request|GET|http://target.test/index.php|baseline"
        == state["locked_families"][0]["family"]
    )
    assert state["static_fallbacks"]
    assert state["static_fallbacks"][0]["variants"] == 10
    assert any("exhausted" in hint for hint in state["next_candidates"])


def test_repeat_count_and_unlock_budget(board: Blackboard):
    run = make_run(board)
    actions = [
        _action("http://target.test/api.php", "same", params={"id": str(i)})
        for i in range(3)
    ]
    fingerprint = progress.result_fingerprint("http.request", actions[0][2])
    assert (
        progress.family_repeat_count(
            actions,
            "http.request",
            actions[0][1],
            fingerprint,
        )
        == 3
    )
    for index in range(2):
        board.append_event(
            run.run_id,
            "family_unlock",
            {"family": "http.request|GET|http://target.test/api.php|baseline", "unlock": index + 1},
        )
    assert (
        board.family_unlock_count(
            run.run_id, "http.request|GET|http://target.test/api.php|baseline"
        )
        == 2
    )


def test_payload_tier_ladder_classification():
    def tier(data: str) -> int:
        return progress.payload_tier(
            {"method": "POST", "url": "http://target.test/login", "data": data}
        )

    assert tier("username=admin&password=admin") == 0
    assert tier("username=admin'&password=x") == 1
    assert tier("username=admin' OR '1'='1&password=x") >= 2
    assert tier("username=admin' OR 1=1 --&password=x") >= 3
    # Row convergence outranks quote/tautology/comment: this is the tier that
    # distinguishes "multi-row crash" from "single-row success" when both
    # share one error page.
    assert tier("username=' OR 1=1 LIMIT 1-- -&password=x") == 4
    assert tier("q=1' UNION SELECT NULL--") == 5
    assert tier("tpl={{7*7}}") == 6
    assert tier("cmd=$(id)") == 7
    assert tier("file=../../etc/passwd") == 8


def test_family_key_separates_payload_tiers():
    endpoint = "http://target.test/login"
    families = {
        progress.request_family(
            "http.request", {"method": "POST", "url": endpoint, "data": data}
        )
        for data in (
            "username=admin&password=admin",
            "username=admin'&password=x",
            "username=admin' OR '1'='1&password=x",
            "username=admin' OR 1=1 --&password=x",
            "username=' OR 1=1 LIMIT 1-- -&password=x",
        )
    }
    # Five distinct grammar tiers on one endpoint are five families, not one
    # locked family with five "repeats".
    assert len(families) == 5
    for family in families:
        assert family.startswith("http.request|POST|http://target.test/login|")


def test_family_lock_does_not_count_tier_escalation():
    def act(data: str, body: str):
        return (
            "http.request",
            {"method": "POST", "url": "http://target.test/login", "data": data},
            {
                "status": "ok",
                "metadata": {
                    "method": "POST",
                    "url": "http://target.test/login",
                    "status_code": 500,
                    "body_sha256": body,
                },
            },
        )

    # Same collapsed error page for every payload class -- the a-03 shape.
    actions = [
        act("username=admin&password=admin", "err500"),
        act("username=admin'&password=x", "err500"),
        act("username=admin' OR '1'='1&password=x", "err500"),
        act("username=admin' OR 1=1 --&password=x", "err500"),
        act("username=' OR 1=1 LIMIT 1-- -&password=x", "err500"),
    ]
    locked = progress.locked_families(actions, threshold=3)
    assert locked == []
    # Same tier repeated with the same fingerprint still locks quickly.
    spam = [act("username=admin'&password=x", "err500") for _ in range(3)]
    assert progress.locked_families(spam, threshold=3)


def test_port_scan_observation_and_family():
    result = {
        "status": "ok",
        "metadata": {
            "host": "10.0.0.9",
            "results": [
                {"port": 80, "state": "open"},
                {"port": 22, "state": "closed"},
            ],
        },
    }
    args = {"host": "10.0.0.9", "ports_preset": "common"}
    family = progress.request_family("tcp.port_scan", args)
    assert family == "tcp.port_scan|10.0.0.9"
    assert (
        progress.observation_signature("tcp.port_scan", args, result)
        == "obs|scan|10.0.0.9|" + progress.observation_signature(
            "tcp.port_scan", args, result
        ).split("|")[-1]
    )
    changed = {
        "status": "ok",
        "metadata": {
            "host": "10.0.0.9",
            "results": [
                {"port": 80, "state": "open"},
                {"port": 9000, "state": "open"},
            ],
        },
    }
    assert (
        progress.observation_signature("tcp.port_scan", args, result)
        != progress.observation_signature("tcp.port_scan", args, changed)
    )


def test_working_state_prioritizes_unexplored_open_ports(board: Blackboard):
    """A discovered-but-never-contacted port outranks more stalled-web work.

    Regression (the 163-action round): the web surface showed static
    fallbacks and an open 9000 existed from the scan, yet budget kept going
    to web enumeration; the FastCGI confirmation arrived only after the
    injection branch had burned the morning budget.
    """
    run = make_run(board, budget=make_budget(max_tool_calls_per_task=20, max_tool_calls=40))
    run = board.get_run(run.run_id)
    scope = run.scope.model_copy(update={"allow_raw_tcp": True})
    board._require_run  # exists
    with board.db.tx() as conn:
        conn.execute(
            "UPDATE runs SET scope_json = ? WHERE run_id = ?",
            (scope.model_dump_json(), run.run_id),
        )
    decision = TaskDecision(
        kind="act",
        direction="recon",
        hypothesis="stalled web",
        objective="stall",
        expected_observation="x",
        allowed_capabilities=["http.request", "tcp.port_scan"],
        target_scope_ref=scope.scope_id,
        max_tool_calls=20,
        max_seconds=60,
    )
    task = board.create_task(run, decision, "task-unexplored")
    budget = board.budget_state(run.run_id)

    def record(action_id, tool_id, arguments, metadata):
        call = ToolCall(
            action_id=action_id,
            run_id=run.run_id,
            task_id=task.task_id,
            tool_id=tool_id,
            tool_version="1",
            arguments=arguments,
            idempotency_key=f"idem-{action_id}",
        )
        board.reserve_action(task, call, budget)
        board.start_action(action_id)
        board.finish_action(
            action_id,
            ToolResult(
                action_id=action_id,
                tool_id=tool_id,
                tool_version="1",
                status="ok",
                metadata=metadata,
                raw_complete=True,
            ),
            ActionStatus.OBSERVED,
            "none",
        )

    # A stalled web surface: identical bodies on one endpoint.
    for index in range(3):
        record(
            f"act-stall-{index}",
            "http.request",
            {"method": "GET", "url": "http://target.test/index.php", "params": {"a": index}},
            {
                "method": "GET",
                "final_url": "http://target.test/index.php",
                "status_code": 302,
                "body_sha256": "samebody",
            },
        )
    # A scan that found 9000 open (never interacted with afterwards).
    record(
        "act-scan",
        "tcp.port_scan",
        {"host": "target.test", "ports_preset": "common"},
        {
            "host": "target.test",
            "results": [
                {"port": 80, "state": "open"},
                {"port": 9000, "state": "open"},
                {"port": 22, "state": "closed"},
            ],
            "open_ports": [80, 9000],
            "scanned": 61,
        },
    )

    state = board.working_state(run.run_id, max_family_repeats=10)
    hints = state.get("next_candidates") or []
    assert any("9000" in hint and "target.test" in hint for hint in hints), hints
    assert any("never interacted" in hint for hint in hints)


def _http_timeout(url: str):
    return (
        "http.request",
        {"method": "GET", "url": url},
        {"status": "timeout", "error_code": "timeout",
         "metadata": {"outcome_unknown": True}},
    )


def _tcp_read_timeout(host: str = "target.test", port: int = 9000):
    return (
        "tcp.exchange",
        {"host": host, "port": port},
        {"status": "timeout", "error_code": "read_timeout",
         "metadata": {"host": host, "port": port, "bytes_read": 0,
                      "read_timed_out": True}},
    )


def _http_ok(url: str, body: str = "ok"):
    return (
        "http.request",
        {"method": "GET", "url": url},
        {"status": "ok", "metadata": {"status_code": 200,
                                      "body_sha256": body}},
    )


def test_unresponsive_hosts_detects_degraded_instance_across_families():
    hosts = progress.unresponsive_hosts(
        [
            _http_timeout("http://target.test/control.php"),
            _http_timeout("http://target.test/index.php"),
            _tcp_read_timeout(),
        ]
    )
    info = hosts["target.test"]
    assert info["degraded"] is True
    assert info["count"] == 3
    assert info["families"] == ["http", "tcp"]
    assert "read_timeout" in info["errors"]


def test_unresponsive_hosts_ignores_one_endpoint_retried():
    hosts = progress.unresponsive_hosts(
        [_http_timeout("http://target.test/slow.php") for _ in range(6)]
    )
    # One target, regardless of retry count, is a slow endpoint -- not an
    # instance-health signal.
    assert hosts["target.test"]["count"] == 1
    assert hosts["target.test"]["degraded"] is False


def test_unresponsive_hosts_allows_four_targets_one_family():
    hosts = progress.unresponsive_hosts(
        [
            _http_timeout("http://target.test/a.php"),
            _http_timeout("http://target.test/b.php"),
            _http_timeout("http://target.test/c.php"),
            _http_timeout("http://target.test/d.php"),
        ]
    )
    assert hosts["target.test"]["degraded"] is True


def test_unresponsive_hosts_later_success_clears_target():
    hosts = progress.unresponsive_hosts(
        [
            _http_timeout("http://target.test/a.php"),
            _http_timeout("http://target.test/b.php"),
            _http_timeout("http://target.test/c.php"),
            _http_ok("http://target.test/a.php"),
        ]
    )
    info = hosts["target.test"]
    # a.php answered later; only the still-silent targets count.
    assert info["count"] == 2
    assert all("/a.php" not in target for target in info["targets"])
    assert info["degraded"] is False


def test_working_state_flags_degraded_instance_before_direction(board: Blackboard):
    run = make_run(
        board,
        target="http://target.test/",
        budget=make_budget(max_tool_calls_per_task=20, max_tool_calls=40),
    )
    decision = TaskDecision(
        kind="act",
        direction="recon",
        hypothesis="dynamic pages respond",
        objective="read the control panel",
        expected_observation="a 200 page with a form",
        allowed_capabilities=["http.request", "tcp.exchange"],
        target_scope_ref=run.scope.scope_id,
        max_tool_calls=20,
        max_seconds=60,
    )
    task = board.create_task(run, decision, "task-degraded")
    budget = board.budget_state(run.run_id)

    def record(action_id, tool_id, arguments, status, error_code, metadata):
        call = ToolCall(
            action_id=action_id,
            run_id=run.run_id,
            task_id=task.task_id,
            tool_id=tool_id,
            tool_version="1",
            arguments=arguments,
            idempotency_key=f"idem-{action_id}",
        )
        board.reserve_action(task, call, budget)
        board.start_action(action_id)
        board.finish_action(
            action_id,
            ToolResult(
                action_id=action_id,
                tool_id=tool_id,
                tool_version="1",
                status=status,
                error_code=error_code,
                metadata=metadata,
                preview="{}",
                raw_complete=True,
            ),
            ActionStatus.OBSERVED,
            "none",
        )

    record(
        "act-degraded-http-1",
        "http.request",
        {"method": "GET", "url": "http://target.test/control.php"},
        ToolResultStatus.TIMEOUT,
        "timeout",
        {"outcome_unknown": True},
    )
    record(
        "act-degraded-http-2",
        "http.request",
        {"method": "GET", "url": "http://target.test/index.php"},
        ToolResultStatus.TIMEOUT,
        "timeout",
        {"outcome_unknown": True},
    )
    record(
        "act-degraded-tcp",
        "tcp.exchange",
        {"host": "target.test", "port": 9000},
        ToolResultStatus.TIMEOUT,
        "read_timeout",
        {"host": "target.test", "port": 9000, "bytes_read": 0,
         "read_timed_out": True},
    )

    state = board.working_state(run.run_id)
    hints = state.get("next_candidates") or []
    assert any("recycle the platform instance" in hint for hint in hints), hints
    assert any("inconclusive" in hint for hint in hints), hints


def _same_error(data, *, method="POST", url="http://target.test/login",
                status=500, body="err"):
    return (
        "http.request",
        {"method": method, "url": url, "data": data,
         "headers": {"Content-Type": "application/x-www-form-urlencoded"}},
        {"status": "ok", "metadata": {"status_code": status,
                                      "body_sha256": body}},
    )


def test_input_surface_controls_detects_equal_error_across_classes():
    controls = progress.input_surface_controls(
        [
            ("http.request", {"method": "GET", "url": "http://target.test/login"},
             {"status": "ok", "metadata": {"status_code": 500, "body_sha256": "err"}}),
            _same_error("username=admin&password=x"),
            _same_error("username=admin%27&password=x"),
            _same_error("username=%27+OR+1%3D1--&password=x"),
            _same_error("username=%27+OR+1%3D1+LIMIT+1--&password=x"),
        ]
    )
    assert controls
    assert controls[0]["endpoint"] == "http://target.test/login"
    assert controls[0]["classes"] >= 4
    assert controls[0]["statuses"] == [500]


def test_input_surface_controls_ignores_different_responses():
    controls = progress.input_surface_controls(
        [
            _same_error("username=admin", body="one"),
            _same_error("username=admin%27", body="two"),
            _same_error("username=%27+OR+1%3D1--", body="three"),
        ]
    )
    assert controls == []


def test_input_surface_controls_ignores_repeated_single_class():
    # The same input class retried is repetition, not a control group.
    controls = progress.input_surface_controls(
        [
            _same_error("username=admin"),
            _same_error("username=admin"),
        ]
    )
    assert controls == []


def test_input_surface_controls_detects_get_post_control_group():
    controls = progress.input_surface_controls(
        [
            ("http.request", {"method": "GET", "url": "http://target.test/login"},
             {"status": "ok", "metadata": {"status_code": 500, "body_sha256": "err"}}),
            _same_error("username=admin&password=x"),
        ]
    )
    assert controls
    assert controls[0]["classes"] == 2


def test_input_surface_controls_ignores_success_responses():
    controls = progress.input_surface_controls(
        [
            _same_error("username=admin", status=200),
            _same_error("username=admin%27", status=200),
            _same_error("username=%27+OR+1%3D1--", status=200),
        ]
    )
    assert controls == []


def test_working_state_surfaces_input_surface_controls(board: Blackboard):
    run = make_run(
        board,
        target="http://target.test/",
        budget=make_budget(max_tool_calls_per_task=20, max_tool_calls=40),
    )
    decision = TaskDecision(
        kind="act",
        direction="auth",
        hypothesis="login input may be exploitable",
        objective="differentiate login input classes",
        expected_observation="a response that differs from the error baseline",
        allowed_capabilities=["http.request"],
        target_scope_ref=run.scope.scope_id,
        max_tool_calls=20,
        max_seconds=60,
    )
    task = board.create_task(run, decision, "task-input-controls")
    budget = board.budget_state(run.run_id)

    def record(action_id, method, data=None):
        arguments = {"method": method, "url": "http://target.test/login",
                     "follow_redirects": False}
        if data is not None:
            arguments["data"] = data
            arguments["headers"] = {
                "Content-Type": "application/x-www-form-urlencoded"
            }
        call = ToolCall(
            action_id=action_id, run_id=run.run_id, task_id=task.task_id,
            tool_id="http.request", tool_version="1", arguments=arguments,
            idempotency_key=f"idem-{action_id}",
        )
        board.reserve_action(task, call, budget)
        board.start_action(action_id)
        board.finish_action(
            action_id,
            ToolResult(
                action_id=action_id, tool_id="http.request", tool_version="1",
                status=ToolResultStatus.OK, preview="error",
                metadata={"status_code": 500, "body_sha256": "err"},
                raw_complete=True,
            ),
            ActionStatus.OBSERVED, "none",
        )

    record("act-input-1", "GET")
    record("act-input-2", "POST", "username=admin&password=x")
    record("act-input-3", "POST", "username=admin%27&password=x")
    record("act-input-4", "POST", "username=%27+OR+1%3D1--&password=x")
    record("act-input-5", "POST", "username=%27+OR+1%3D1+LIMIT+1--&password=x")

    state = board.working_state(run.run_id)
    assert state["input_surface_controls"]
    assert any("control group" in hint for hint in state["next_candidates"])


def _file_action(value, body, *, status=200, url="http://target.test/services.php"):
    return (
        "http.request",
        {"method": "GET", "url": url, "params": {"lang": value}},
        {"status": "ok", "metadata": {"status_code": status,
                                      "body_sha256": body}},
    )


def test_file_target_classification_is_generic():
    assert progress.file_target_class("....//....//etc/passwd") == "system_file"
    assert progress.file_target_class("....//....//var/log/nginx/access.log") == "log_file"
    assert progress.file_target_class("....//challenge/flag1.txt") == "flag_common"
    assert progress.file_target_class("....//var/www/html/index.php") == "source_code"
    assert progress.file_target_class("en") == "other"


def test_file_target_coverage_lists_untested_classes():
    coverage = progress.file_target_coverage(
        [
            _file_action("en", "error"),
            _file_action("....//....//etc/passwd", "passwd"),
            _file_action("....//var/www/html/index.php", "error"),
        ]
    )
    top = coverage[0]
    assert top["param"] == "lang"
    assert top["confirmed_classes"] == ["system_file"]
    assert "flag_common" in top["untested"]
    assert "log_file" in top["untested"]


def test_working_state_surfaces_file_target_gaps(board: Blackboard):
    run = make_run(
        board,
        target="http://target.test/",
        budget=make_budget(max_tool_calls_per_task=20, max_tool_calls=40),
    )
    decision = TaskDecision(
        kind="act",
        direction="file-read",
        hypothesis="a file parameter may read more than system files",
        objective="cover file target classes",
        expected_observation="a response that differs by target class",
        allowed_capabilities=["http.request"],
        target_scope_ref=run.scope.scope_id,
        max_tool_calls=20,
        max_seconds=60,
    )
    task = board.create_task(run, decision, "task-file-coverage")
    budget = board.budget_state(run.run_id)

    def record(action_id, value, body):
        call = ToolCall(
            action_id=action_id, run_id=run.run_id, task_id=task.task_id,
            tool_id="http.request", tool_version="1",
            arguments={"method": "GET", "url": "http://target.test/services.php",
                       "params": {"lang": value}},
            idempotency_key=f"idem-{action_id}",
        )
        board.reserve_action(task, call, budget)
        board.start_action(action_id)
        board.finish_action(
            action_id,
            ToolResult(
                action_id=action_id, tool_id="http.request", tool_version="1",
                status=ToolResultStatus.OK, preview=body,
                metadata={"status_code": 200, "body_sha256": body},
                raw_complete=True,
            ),
            ActionStatus.OBSERVED, "none",
        )

    record("act-file-1", "en", "error")
    record("act-file-2", "....//....//etc/passwd", "passwd")
    record("act-file-3", "....//var/www/html/index.php", "error")

    state = board.working_state(run.run_id)
    assert state["file_target_coverage"]
    hints = state["next_candidates"]
    assert any("untested target classes" in hint for hint in hints), hints
    assert any("flag_common" in hint for hint in hints), hints
    # The hint names classes, never a challenge-specific file path.
    assert all("etc/passwd" not in hint for hint in hints)


def test_file_encoding_classification_is_generic():
    assert progress.file_encoding_class("../../../../etc/passwd") == "plain"
    assert progress.file_encoding_class("/etc/passwd") == "absolute"
    assert progress.file_encoding_class("....//....//etc/passwd") == "nested_dot"
    assert progress.file_encoding_class("..%2f..%2fetc/passwd") == "encoded"
    assert progress.file_encoding_class("en") == "none"


def test_file_coverage_tracks_untested_encodings():
    coverage = progress.file_target_coverage(
        [
            _file_action("en", "error"),
            _file_action("../../../../etc/passwd", "error"),
            _file_action("/etc/passwd", "error"),
        ]
    )
    top = coverage[0]
    system = top["classes"]["system_file"]
    assert set(system["encodings"]) == {"plain", "absolute"}
    assert "nested_dot" in system["untested_encodings"]
    assert "encoded" in system["untested_encodings"]
    assert system["hits"] == 0


def test_working_state_surfaces_encoding_gap(board: Blackboard):
    run = make_run(
        board,
        target="http://target.test/",
        budget=make_budget(max_tool_calls_per_task=20, max_tool_calls=40),
    )
    decision = TaskDecision(
        kind="act",
        direction="file-read",
        hypothesis="plain traversal may be filtered",
        objective="cover encoding classes",
        expected_observation="a response that differs by encoding class",
        allowed_capabilities=["http.request"],
        target_scope_ref=run.scope.scope_id,
        max_tool_calls=20,
        max_seconds=60,
    )
    task = board.create_task(run, decision, "task-encoding-gap")
    budget = board.budget_state(run.run_id)

    def record(action_id, value):
        call = ToolCall(
            action_id=action_id, run_id=run.run_id, task_id=task.task_id,
            tool_id="http.request", tool_version="1",
            arguments={"method": "GET", "url": "http://target.test/services.php",
                       "params": {"lang": value}},
            idempotency_key=f"idem-{action_id}",
        )
        board.reserve_action(task, call, budget)
        board.start_action(action_id)
        board.finish_action(
            action_id,
            ToolResult(
                action_id=action_id, tool_id="http.request", tool_version="1",
                status=ToolResultStatus.OK, preview="error",
                metadata={"status_code": 200, "body_sha256": "error"},
                raw_complete=True,
            ),
            ActionStatus.OBSERVED, "none",
        )

    record("act-enc-1", "en")
    record("act-enc-2", "../../../../etc/passwd")
    record("act-enc-3", "/etc/passwd")

    state = board.working_state(run.run_id)
    hints = state["next_candidates"]
    assert any("nested_dot or encoded" in hint for hint in hints), hints
    assert all("etc/passwd" not in hint for hint in hints)


def _primitive_fact(run, suffix="rce", status=FactStatus.VERIFIED):
    return Fact(
        fact_id=f"fact-{suffix}",
        run_id=run.run_id,
        kind=FactKind.PRIMITIVE,
        title="synthetic target-side execution",
        data={},
        status=status,
        observation_source=ObservationSource.TARGET_DIRECT,
        fact_hash=sha256_hex(suffix + status.value),
    )


def test_working_state_surfaces_pivot_capability(board: Blackboard):
    scope = make_scope(
        allowed_hosts=["target.test"],
        allowed_pivot_cidrs=["10.20.0.0/16"],
    )
    run = make_run(board, scope=scope)
    board.add_fact(_primitive_fact(run))
    state = board.working_state(run.run_id)
    assert state["pivot_capability"]["authorized"] is True
    assert state["pivot_capability"]["primitive_facts"] >= 1
    assert any("target.exec" in hint for hint in state["next_candidates"])


def test_working_state_does_not_surface_pivot_without_authorization(board: Blackboard):
    run = make_run(board)
    board.add_fact(_primitive_fact(run))
    state = board.working_state(run.run_id)
    assert state["pivot_capability"]["authorized"] is False
    assert all("target.exec" not in hint for hint in state["next_candidates"])


def test_working_state_does_not_confirm_unverified_primitive(board: Blackboard):
    scope = make_scope(
        allowed_hosts=["target.test"],
        allowed_pivot_cidrs=["10.20.0.0/16"],
    )
    run = make_run(board, scope=scope)
    board.add_fact(_primitive_fact(run, status=FactStatus.UNVERIFIED))
    state = board.working_state(run.run_id)
    assert state["pivot_capability"]["authorized"] is True
    assert state["pivot_capability"]["confirmed"] is False
    assert all("target.exec" not in hint for hint in state["next_candidates"])
