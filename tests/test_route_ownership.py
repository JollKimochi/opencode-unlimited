"""Route ownership: a selected route never spends another route's address."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "relay"))

import proxy_chain
import tor_manager
import zen_proxy


class RouteOwnershipTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self._saved = (
            proxy_chain.EGRESS_CONFIG_FILE,
            proxy_chain.PROXY_INDEX_FILE,
            proxy_chain.ensure_dirs,
        )
        proxy_chain.EGRESS_CONFIG_FILE = self.dir / "egress_mode.json"
        proxy_chain.PROXY_INDEX_FILE = self.dir / "custom_proxy_index.txt"
        proxy_chain.ensure_dirs = lambda: None
        proxy_chain.EGRESS_CONFIG_FILE.write_text(
            json.dumps(
                {
                    "mode": "tor",
                    "warp_scope": "tun",
                    "custom_proxy": "127.0.0.1:10808",
                    "custom_type": "socks5",
                }
            ),
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        (
            proxy_chain.EGRESS_CONFIG_FILE,
            proxy_chain.PROXY_INDEX_FILE,
            proxy_chain.ensure_dirs,
        ) = self._saved
        self.tmp.cleanup()

    def set_mode(self, mode: str, pool: str = "127.0.0.1:10808") -> None:
        proxy_chain.EGRESS_CONFIG_FILE.write_text(
            json.dumps(
                {
                    "mode": mode,
                    "warp_scope": "tun",
                    "custom_proxy": pool,
                    "custom_type": "socks5",
                }
            ),
            encoding="utf-8",
        )

    def test_tor_mode_never_borrows_the_warp_address(self) -> None:
        # A Tor failure used to fall through to the WARP path, which sent the
        # request from an address the lane was not rotating. The wall that came
        # back was then charged to the new exit that never carried it.
        borrowed = mock.Mock(name="warp_fallback")

        with mock.patch.object(
            proxy_chain, "get_active_tor_target", return_value=("127.0.0.1", 9050)
        ), mock.patch.object(
            proxy_chain, "open_socks5_tunnel", side_effect=OSError("circuit dead")
        ), mock.patch.object(
            tor_manager, "signal_tor_newnym", return_value=False
        ), mock.patch.object(
            proxy_chain.time, "sleep"
        ):
            with self.assertRaises(ConnectionError):
                proxy_chain.open_multi_egress_upstream("opencode.ai", 443, borrowed)

        borrowed.assert_not_called()

    def test_a_dead_circuit_is_reopened_before_giving_up(self) -> None:
        first, second = object(), object()

        with mock.patch.object(
            proxy_chain, "get_active_tor_target", return_value=("127.0.0.1", 9050)
        ), mock.patch.object(
            proxy_chain, "open_socks5_tunnel", side_effect=[OSError("dead"), second]
        ), mock.patch.object(
            tor_manager, "signal_tor_newnym", return_value=True
        ) as newnym, mock.patch.object(
            proxy_chain.time, "sleep"
        ):
            sock = proxy_chain.open_multi_egress_upstream("opencode.ai", 443, None)

        self.assertIs(sock, second)
        newnym.assert_called_once()
        self.assertIsNot(first, sock)

    def test_a_tor_daemon_that_will_not_start_is_not_papered_over(self) -> None:
        borrowed = mock.Mock(name="warp_fallback")

        with mock.patch.object(
            proxy_chain, "get_active_tor_target", return_value=None
        ), mock.patch.object(
            proxy_chain, "start_portable_tor", return_value=(False, "no binary")
        ), mock.patch.object(proxy_chain, "open_socks5_tunnel") as tunnel:
            with self.assertRaises(ConnectionError):
                proxy_chain.open_multi_egress_upstream("opencode.ai", 443, borrowed)

        tunnel.assert_not_called()
        borrowed.assert_not_called()

    def test_a_custom_pool_never_borrows_the_warp_address(self) -> None:
        self.set_mode("custom", "10.0.0.1:1080")
        borrowed = mock.Mock(name="warp_fallback")

        with mock.patch.object(
            proxy_chain, "open_socks5_tunnel", side_effect=OSError("node down")
        ), mock.patch.object(
            proxy_chain, "open_http_proxy_tunnel", side_effect=OSError("node down")
        ):
            with self.assertRaises(ConnectionError):
                proxy_chain.open_multi_egress_upstream("opencode.ai", 443, borrowed)

        borrowed.assert_not_called()

    def test_warp_mode_still_uses_the_warp_route(self) -> None:
        self.set_mode("warp")
        opener = mock.Mock(name="warp_open", return_value="warp socket")

        sock = proxy_chain.open_multi_egress_upstream("opencode.ai", 443, opener)

        self.assertEqual(sock, "warp socket")
        opener.assert_called_once_with("opencode.ai", 443)


class DirectFallbackTests(unittest.TestCase):
    """Direct dialling must not quietly replace a route the user selected."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self._saved_cfg = proxy_chain.EGRESS_CONFIG_FILE
        self._saved_lane = zen_proxy.LANE_DIR
        proxy_chain.EGRESS_CONFIG_FILE = self.dir / "egress_mode.json"
        zen_proxy.LANE_DIR = self.dir
        self._env = mock.patch.dict(os.environ, {"OUC_STRICT_PROXY": "0"})
        self._env.start()

    def tearDown(self) -> None:
        self._env.stop()
        proxy_chain.EGRESS_CONFIG_FILE = self._saved_cfg
        zen_proxy.LANE_DIR = self._saved_lane
        self.tmp.cleanup()

    def set_mode(self, mode: str) -> None:
        proxy_chain.EGRESS_CONFIG_FILE.write_text(
            json.dumps({"mode": mode}), encoding="utf-8"
        )

    def test_tor_mode_never_dials_the_host_directly(self) -> None:
        self.set_mode("tor")

        self.assertFalse(zen_proxy._direct_fallback_allowed())

    def test_custom_mode_never_dials_the_host_directly(self) -> None:
        self.set_mode("custom")

        self.assertFalse(zen_proxy._direct_fallback_allowed())

    def test_warp_mode_keeps_the_last_resort_route(self) -> None:
        self.set_mode("warp")

        self.assertTrue(zen_proxy._direct_fallback_allowed())

    def test_a_strict_proxy_turns_the_last_resort_off(self) -> None:
        self.set_mode("warp")
        (self.dir / "strict_proxy.flag").write_text("1", encoding="utf-8")

        self.assertFalse(zen_proxy._direct_fallback_allowed())
