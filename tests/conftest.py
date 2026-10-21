"""Shared test fixtures.

Tests are offline by default: a socket guard blocks any non-loopback
connection, and platform/model HTTP is exercised through httpx MockTransport
or a loopback HTTP server.
"""
from __future__ import annotations

import socket
from pathlib import Path

import pytest

from ctf_agent.blackboard.store import Blackboard


@pytest.fixture(autouse=True)
def _network_guard(monkeypatch):
    real_connect = socket.socket.connect
    real_connect_ex = socket.socket.connect_ex

    def _allowed(sock, address) -> bool:
        if sock.family == socket.AF_UNIX:
            return True
        if isinstance(address, tuple) and address:
            return address[0] in {"127.0.0.1", "::1", "localhost"}
        return False

    def connect(self, address):
        if not _allowed(self, address):
            raise RuntimeError(f"test network guard blocked connect to {address!r}")
        return real_connect(self, address)

    def connect_ex(self, address):
        if not _allowed(self, address):
            raise RuntimeError(f"test network guard blocked connect to {address!r}")
        return real_connect_ex(self, address)

    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "connect_ex", connect_ex)


@pytest.fixture()
def state_dir(tmp_path: Path) -> Path:
    return tmp_path / "state"


@pytest.fixture()
def board(state_dir: Path):
    board = Blackboard(state_dir)
    yield board
    board.close()
