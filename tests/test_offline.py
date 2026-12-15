"""The guard in conftest.py that keeps every test offline actually blocks the network."""

from __future__ import annotations

import socket
import urllib.request

import pytest

from tests.conftest import NetworkBlocked


def test_name_lookup_is_blocked():
    with pytest.raises(NetworkBlocked):
        socket.getaddrinfo("example.com", 443)


def test_connecting_by_address_is_blocked():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s, pytest.raises(NetworkBlocked):
        s.connect(("192.0.2.1", 443))  # a documentation-only address


def test_a_high_level_http_request_is_blocked():
    with pytest.raises(NetworkBlocked):
        urllib.request.urlopen("https://example.com", timeout=1)  # noqa: S310


def test_local_socket_pairs_still_work():
    a, b = socket.socketpair()
    with a, b:
        a.sendall(b"ok")
        assert b.recv(2) == b"ok"
