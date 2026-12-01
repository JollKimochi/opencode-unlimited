"""Tor lane: the SOCKS handshake has to match what Tor actually accepts."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import tor_manager


class _FakeSocks:
    """Records what the client sent and replays a scripted server reply."""

    def __init__(self, replies: list[bytes]) -> None:
        self.sent: list[bytes] = []
        self._replies = list(replies)

    def sendall(self, data: bytes) -> None:
        self.sent.append(data)

    def recv(self, size: int) -> bytes:
        return self._replies.pop(0)[:size] if self._replies else b""

    def settimeout(self, _value) -> None:
        pass

    def close(self) -> None:
        pass


class CircuitRotationTests(unittest.TestCase):
    def rotate(self, exits: list[str], avoid: set[str] | None = None):
        """Run one rotation against a scripted sequence of measured exits."""
        sequence = list(exits)

        def egress() -> str:
            return sequence.pop(0) if sequence else exits[-1]

        with mock.patch.object(
            tor_manager, "_tor_egress_ip", side_effect=egress
        ), mock.patch.object(
            tor_manager, "signal_tor_newnym", return_value=True
        ) as newnym, mock.patch.object(
            tor_manager.time, "sleep"
        ):
            ok, msg = tor_manager.rotate_tor_circuit(avoid=avoid)

        return ok, msg, newnym

    def test_an_exit_that_just_walled_is_skipped(self) -> None:
        # The allowance belongs to the exit, and a new circuit can land back on
        # the one that was just spent. Ask again instead of accepting it.
        ok, msg, newnym = self.rotate(
            ["185.220.100.243", "185.220.100.243", "185.34.33.2"],
            avoid={"185.220.100.243"},
        )

        self.assertTrue(ok)
        self.assertIn("185.34.33.2", msg)
        self.assertEqual(newnym.call_count, 2)

    def test_a_fresh_exit_is_accepted_immediately(self) -> None:
        ok, msg, newnym = self.rotate(["192.42.116.15", "185.34.33.2"])

        self.assertTrue(ok)
        self.assertIn("185.34.33.2", msg)
        self.assertEqual(newnym.call_count, 1)

    def test_a_changed_exit_is_better_than_no_rotation_at_all(self) -> None:
        # Every candidate was on the recently limited list; the circuit still
        # moved, so the lane keeps the new one rather than refusing to rotate.
        ok, msg, _ = self.rotate(
            ["192.42.116.15", "185.220.100.243", "185.220.100.243", "185.220.100.243"],
            avoid={"185.220.100.243"},
        )

        self.assertTrue(ok)
        self.assertIn("recently limited", msg)

    def test_an_exit_that_never_moves_is_reported_as_a_failure(self) -> None:
        ok, msg, _ = self.rotate(["192.42.116.15"])

        self.assertFalse(ok)
        self.assertIn("stayed at", msg)


class SocksGreetingTests(unittest.TestCase):
    def test_tor_is_not_offered_credentials_that_were_never_supplied(self) -> None:
        # Tor prefers method 2 whenever it is offered, so advertising it
        # without credentials makes every tunnel fail while the proxy itself
        # is perfectly healthy.
        server = _FakeSocks([b"\x05\x00"])

        with mock.patch.object(
            tor_manager.socket, "create_connection", return_value=server
        ):
            try:
                tor_manager.open_socks5_tunnel("example.com", 443, timeout=1.0)
            except Exception:
                pass

        self.assertEqual(server.sent[0], b"\x05\x01\x00")

    def test_credentials_are_offered_only_when_present(self) -> None:
        server = _FakeSocks([b"\x05\x02"])

        with mock.patch.object(
            tor_manager.socket, "create_connection", return_value=server
        ):
            try:
                tor_manager.open_socks5_tunnel(
                    "example.com", 443, timeout=1.0, username="u", password="p"
                )
            except Exception:
                pass

        self.assertEqual(server.sent[0], b"\x05\x02\x00\x02")
