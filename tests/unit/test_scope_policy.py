"""Scope, DNS and precheck contract tests."""
from __future__ import annotations

import socket

import pytest

from ctf_agent.bootstrap import build_catalog
from ctf_agent.blackboard.store import Blackboard
from ctf_agent.contracts import TaskDecision, TaskRecord, ToolCall
from ctf_agent.policy.precheck import Prechecker
from ctf_agent.policy.scope import ScopeChecker
from helpers import make_budget, make_run, make_scope


def test_scope_requires_authorization_and_targets():
    with pytest.raises(Exception):
        make_scope(authorized=False)
    with pytest.raises(Exception):
        make_scope(allowed_hosts=[], allowed_cidrs=[])
    with pytest.raises(Exception):
        make_scope(allowed_cidrs=["0.0.0.0/0"])


def test_scope_checks_host_port_scheme_and_deny_list():
    checker = ScopeChecker()
    scope = make_scope(allowed_hosts=["127.0.0.1"], allowed_ports=[8080])
    assert checker.check_url("http://127.0.0.1:8080/x", scope)[0]
    assert not checker.check_url("http://127.0.0.1:9090/x", scope)[0]
    assert not checker.check_url("ftp://127.0.0.1:8080/x", scope)[0]
    assert not checker.check_url("http://169.254.169.254/latest", scope)[0]
    denied = make_scope(allowed_hosts=["127.0.0.1"], deny_hosts=["127.0.0.1"])
    assert not checker.check_url("http://127.0.0.1/", denied)[0]


def test_reserved_platform_host_is_denied():
    checker = ScopeChecker({"platform.example:443", "127.0.0.1"})
    scope = make_scope(allowed_hosts=["platform.example", "127.0.0.1"])
    assert not checker.check_url("https://platform.example/", scope)[0]
    assert not checker.check_url("http://127.0.0.1:8080/", scope)[0]


def test_reserved_platform_addresses_catch_aliases_and_mapped_ipv6():
    checker = ScopeChecker({"127.0.0.1:8080"})
    scope = make_scope(
        allowed_hosts=["127.0.0.1", "localhost"],
        allowed_ports=[8080, 9090],
    )
    assert not checker.check_url("http://localhost:8080/", scope)[0]
    assert not checker.check_url("http://[::ffff:127.0.0.1]:8080/", scope)[0]
    assert checker.check_url("http://127.0.0.1:9090/", scope)[0]


def test_dns_resolution_all_must_be_in_scope(monkeypatch):
    checker = ScopeChecker()
    scope = make_scope(allowed_hosts=[], allowed_cidrs=["10.0.0.0/24"])

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", port))
        ],
    )
    assert checker.check_url("http://internal.test/", scope)[0]

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.99", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", port)),
        ],
    )
    assert not checker.check_url("http://internal.test/", scope)[0]

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))
        ],
    )
    named = make_scope(allowed_hosts=["metadata.internal"])
    assert not checker.check_url("http://metadata.internal/", named)[0]


def test_dns_failure_fails_closed(monkeypatch):
    checker = ScopeChecker()
    scope = make_scope(allowed_cidrs=["10.0.0.0/24"])

    def fail(*args, **kwargs):
        raise socket.gaierror("no such host")

    monkeypatch.setattr(socket, "getaddrinfo", fail)
    allowed, reason = checker.check_url("http://missing.test/", scope)
    assert not allowed and "DNS" in reason


def test_command_scope_denies_network_tools():
    checker = ScopeChecker()
    assert not checker.check_command(["curl", "http://x"])[0]
    assert checker.check_command(["python3", "-c", "print(1)"])[0]


def test_check_tcp_requires_raw_tcp_authorization():
    checker = ScopeChecker()
    scope = make_scope(allowed_hosts=["127.0.0.1"])
    allowed, reason, addresses = checker.check_tcp("127.0.0.1", 8080, scope)
    assert not allowed
    assert "raw TCP" in reason
    assert addresses == []


def test_check_tcp_checks_port_and_deny_list():
    checker = ScopeChecker()
    scope = make_scope(
        allowed_hosts=["127.0.0.1"], allowed_ports=[6379], allow_raw_tcp=True
    )
    allowed, reason, addresses = checker.check_tcp("127.0.0.1", 6379, scope)
    assert allowed
    assert addresses == [(socket.AF_INET, ("127.0.0.1", 6379))]
    assert not checker.check_tcp("127.0.0.1", 6380, scope)[0]

    denied = make_scope(
        allowed_hosts=["127.0.0.1"],
        allow_raw_tcp=True,
        deny_hosts=["127.0.0.1"],
    )
    assert not checker.check_tcp("127.0.0.1", 6379, denied)[0]


def test_check_tcp_resolves_once_and_checks_all_addresses(monkeypatch):
    checker = ScopeChecker()
    scope = make_scope(allowed_cidrs=["10.0.0.0/24"], allow_raw_tcp=True)

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", port))
        ],
    )
    allowed, reason, addresses = checker.check_tcp("internal.test", 6379, scope)
    assert allowed
    assert addresses == [(socket.AF_INET, ("10.0.0.5", 6379))]

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", port)),
        ],
    )
    assert not checker.check_tcp("internal.test", 6379, scope)[0]


def test_check_tcp_reserved_endpoint_and_dns_failure(monkeypatch):
    checker = ScopeChecker({"127.0.0.1:6379"})
    scope = make_scope(allowed_hosts=["127.0.0.1"], allow_raw_tcp=True)
    assert not checker.check_tcp("127.0.0.1", 6379, scope)[0]

    def fail(*args, **kwargs):
        raise socket.gaierror("no such host")

    monkeypatch.setattr(socket, "getaddrinfo", fail)
    allowed, reason, addresses = checker.check_tcp("missing.test", 6379, scope)
    assert not allowed
    assert "DNS" in reason
    assert addresses == []


def test_precheck_decision_and_call(board: Blackboard):
    run = make_run(board)
    catalog = build_catalog(profile="production", enable_local_command=True)
    checker = ScopeChecker()
    prechecker = Prechecker(
        checker,
        known_artifact=lambda artifact_id: artifact_id == "art-known",
        allowed_high_risk_tools={"local.command"},
        local_command_allowlist={"python3"},
    )
    budget = board.budget_state(run.run_id)

    bad_scope = TaskDecision(
        kind="act",
        hypothesis="h",
        objective="o",
        expected_observation="e",
        allowed_capabilities=["http.request"],
        target_scope_ref="different-scope",
        max_tool_calls=1,
        max_seconds=10,
    )
    assert not prechecker.precheck_decision(bad_scope, run, budget, catalog).allowed

    unknown = TaskDecision(
        kind="act",
        hypothesis="h",
        objective="o",
        expected_observation="e",
        allowed_capabilities=["missing.tool"],
        target_scope_ref=run.scope.scope_id,
        max_tool_calls=1,
        max_seconds=10,
    )
    assert not prechecker.precheck_decision(unknown, run, budget, catalog).allowed

    high_risk = TaskDecision(
        kind="act",
        hypothesis="h",
        objective="o",
        expected_observation="e",
        allowed_capabilities=["local.command"],
        target_scope_ref=run.scope.scope_id,
        max_tool_calls=1,
        max_seconds=10,
    )
    assert prechecker.precheck_decision(high_risk, run, budget, catalog).allowed

    task = board.create_task(run, high_risk, "task-precheck")
    spec = catalog.get("http.request").spec()
    from ctf_agent.contracts import ToolCall

    out_of_scope = ToolCall(
        action_id="act-out",
        run_id=run.run_id,
        task_id=task.task_id,
        tool_id="http.request",
        tool_version="1",
        arguments={"method": "GET", "url": "http://192.0.2.10/"},
        idempotency_key="idem-out",
    )
    decision = prechecker.precheck_call(out_of_scope, spec, task, run, budget)
    assert not decision.allowed and decision.reason_code == "capability"

    task2 = board.create_task(
        run,
        TaskDecision(
            kind="act",
            hypothesis="h2",
            objective="o",
            expected_observation="e",
            allowed_capabilities=["http.request"],
            target_scope_ref=run.scope.scope_id,
            max_tool_calls=1,
            max_seconds=10,
        ),
        "task-precheck-2",
    )
    decision = prechecker.precheck_call(out_of_scope, spec, task2, run, budget)
    assert not decision.allowed and decision.reason_code == "scope"

    local_spec = catalog.get("local.command").spec()
    task3 = board.create_task(
        run,
        TaskDecision(
            kind="act",
            hypothesis="h3",
            objective="o",
            expected_observation="e",
            allowed_capabilities=["local.command"],
            target_scope_ref=run.scope.scope_id,
            max_tool_calls=1,
            max_seconds=10,
        ),
        "task-precheck-3",
    )
    denied_cmd = ToolCall(
        action_id="act-cmd",
        run_id=run.run_id,
        task_id=task3.task_id,
        tool_id="local.command",
        tool_version="1",
        arguments={"argv": ["curl", "http://x"]},
        idempotency_key="idem-cmd",
    )
    decision = prechecker.precheck_call(denied_cmd, local_spec, task3, run, budget)
    assert not decision.allowed and decision.reason_code == "scope"


def test_precheck_tcp_and_local_python(board: Blackboard):
    run = make_run(
        board,
        scope=make_scope(
            allowed_hosts=["127.0.0.1"],
            allowed_ports=[6379],
            allow_raw_tcp=True,
        ),
    )
    catalog = build_catalog(profile="production", enable_local_python=True)
    checker = ScopeChecker()
    prechecker = Prechecker(
        checker,
        known_artifact=lambda artifact_id: artifact_id == "art-known",
        allowed_high_risk_tools={"local.python"},
    )
    budget = board.budget_state(run.run_id)

    tcp_decision = TaskDecision(
        kind="act",
        hypothesis="redis",
        objective="query redis",
        expected_observation="reply",
        allowed_capabilities=["tcp.exchange"],
        target_scope_ref=run.scope.scope_id,
        max_tool_calls=1,
        max_seconds=10,
    )
    tcp_task = board.create_task(run, tcp_decision, "task-tcp")
    tcp_spec = catalog.get("tcp.exchange").spec()
    tcp_call = ToolCall(
        action_id="act-tcp",
        run_id=run.run_id,
        task_id=tcp_task.task_id,
        tool_id="tcp.exchange",
        tool_version="1",
        arguments={"host": "127.0.0.1", "port": 6379},
        idempotency_key="idem-tcp",
    )
    assert prechecker.precheck_call(tcp_call, tcp_spec, tcp_task, run, budget).allowed
    bad_port = tcp_call.model_copy(
        update={"arguments": {"host": "127.0.0.1", "port": 6380}}
    )
    assert not prechecker.precheck_call(bad_port, tcp_spec, tcp_task, run, budget).allowed

    py_decision = TaskDecision(
        kind="act",
        hypothesis="decode",
        objective="decode data",
        expected_observation="stdout",
        allowed_capabilities=["local.python"],
        target_scope_ref=run.scope.scope_id,
        max_tool_calls=1,
        max_seconds=10,
    )
    py_task = board.create_task(run, py_decision, "task-py")
    py_spec = catalog.get("local.python").spec()
    py_call = ToolCall(
        action_id="act-py",
        run_id=run.run_id,
        task_id=py_task.task_id,
        tool_id="local.python",
        tool_version="1",
        arguments={"code": "print(1)"},
        idempotency_key="idem-py",
    )
    assert prechecker.precheck_call(py_call, py_spec, py_task, run, budget).allowed
    bad_artifact = py_call.model_copy(
        update={"arguments": {"code": "print(1)", "stdin_artifact_id": "art-missing"}}
    )
    decision = prechecker.precheck_call(bad_artifact, py_spec, py_task, run, budget)
    assert not decision.allowed and decision.reason_code == "artifact"

    no_raw_tcp = make_scope(allowed_hosts=["127.0.0.1"], allowed_ports=[6379])
    run2 = make_run(board, scope=no_raw_tcp, instance_id="inst-no-tcp")
    task2 = board.create_task(run2, tcp_decision, "task-tcp-2")
    decision = prechecker.precheck_call(tcp_call, tcp_spec, task2, run2, budget)
    assert not decision.allowed and decision.reason_code == "scope"


def test_precheck_rejects_host_header_to_reserved_platform(board: Blackboard):
    scope = make_scope(
        allowed_hosts=["127.0.0.1"], allowed_ports=[8080, 9090]
    )
    run = make_run(board, scope=scope)
    catalog = build_catalog(profile="production")
    prechecker = Prechecker(ScopeChecker({"127.0.0.1:8080"}))
    from ctf_agent.contracts import TaskDecision, ToolCall

    decision = TaskDecision(
        kind="act",
        hypothesis="h",
        objective="o",
        expected_observation="e",
        allowed_capabilities=["http.request"],
        target_scope_ref=run.scope.scope_id,
        max_tool_calls=1,
        max_seconds=10,
    )
    task = board.create_task(run, decision, "task-host-header")
    call = ToolCall(
        action_id="act-host",
        run_id=run.run_id,
        task_id=task.task_id,
        tool_id="http.request",
        tool_version="1",
        arguments={
            "method": "GET",
            "url": "http://127.0.0.1:9090/",
            "headers": {"Host": "127.0.0.1:8080"},
        },
        idempotency_key="idem-host",
    )
    result = prechecker.precheck_call(
        call, catalog.get("http.request").spec(), task, run, board.budget_state(run.run_id)
    )
    assert not result.allowed
    assert result.reason_code == "scope"

def test_precheck_probe_paths_checks_every_path(board: Blackboard):
    scope = make_scope(allowed_hosts=["127.0.0.1"], allowed_ports=[8080])
    run = make_run(board, scope=scope)
    catalog = build_catalog(profile="production")
    prechecker = Prechecker(ScopeChecker())
    from ctf_agent.contracts import TaskDecision, ToolCall

    decision = TaskDecision(
        kind="act",
        hypothesis="h",
        objective="o",
        expected_observation="e",
        allowed_capabilities=["http.probe_paths"],
        target_scope_ref=run.scope.scope_id,
        max_tool_calls=1,
        max_seconds=10,
    )
    task = board.create_task(run, decision, "task-probe")
    call = ToolCall(
        action_id="act-probe",
        run_id=run.run_id,
        task_id=task.task_id,
        tool_id="http.probe_paths",
        tool_version="1",
        arguments={
            "base_url": "http://127.0.0.1:8080",
            "paths": ["/ok", "http://192.0.2.10/"],
        },
        idempotency_key="idem-probe",
    )
    result = prechecker.precheck_call(
        call,
        catalog.get("http.probe_paths").spec(),
        task,
        run,
        board.budget_state(run.run_id),
    )
    assert not result.allowed
    assert result.reason_code == "scope"



def test_check_pivot_url_and_precheck(board: Blackboard):
    checker = ScopeChecker()
    scope = make_scope(
        allowed_hosts=["127.0.0.1"],
        allowed_pivot_cidrs=["10.20.0.0/16"],
        allowed_pivot_hosts=["internal.test"],
    )
    assert checker.check_pivot_url("http://10.20.0.5:8080/login", scope)[0]
    assert not checker.check_pivot_url("http://10.99.0.5/", scope)[0]
    assert checker.check_pivot_url("http://internal.test/", scope)[0]
    assert not checker.check_pivot_url("http://other.test/", scope)[0]
    assert not checker.check_pivot_url("http://169.254.169.254/latest", scope)[0]

    run = make_run(board, scope=scope)
    catalog = build_catalog(profile="production", enable_pivot=True)
    prechecker = Prechecker(
        checker,
        allowed_high_risk_tools={"target.exec", "pivot.http"},
    )
    budget = board.budget_state(run.run_id)
    decision = TaskDecision(
        kind="act",
        hypothesis="relay through the target",
        objective="reach the internal panel",
        expected_observation="a panel response",
        allowed_capabilities=["pivot.http"],
        target_scope_ref=scope.scope_id,
        max_tool_calls=1,
        max_seconds=10,
    )
    task = board.create_task(run, decision, "task-pivot")
    spec = catalog.get("pivot.http").spec()

    allowed_call = ToolCall(
        action_id="act-pivot-ok",
        run_id=run.run_id,
        task_id=task.task_id,
        tool_id="pivot.http",
        tool_version="1",
        arguments={
            "via_url": "http://127.0.0.1/tunnel?url={target}",
            "target_url": "http://10.20.0.5:8080/login",
        },
        idempotency_key="idem-pivot-ok",
    )
    assert prechecker.precheck_call(allowed_call, spec, task, run, budget).allowed

    denied_call = ToolCall(
        action_id="act-pivot-deny",
        run_id=run.run_id,
        task_id=task.task_id,
        tool_id="pivot.http",
        tool_version="1",
        arguments={
            "via_url": "http://127.0.0.1/tunnel?url={target}",
            "target_url": "http://10.99.0.5:8080/login",
        },
        idempotency_key="idem-pivot-deny",
    )
    denied = prechecker.precheck_call(denied_call, spec, task, run, budget)
    assert not denied.allowed and denied.reason_code == "scope"
