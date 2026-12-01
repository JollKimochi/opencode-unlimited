"""Keeper hand-over: a dead WARP tunnel must not leave the lane rotating nothing."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import proxy_chain
import warp_keeper


class HandOverTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.lane = Path(self._tmp.name)
        self.log = self.lane / "keeper.log"
        self._patches = [
            mock.patch.object(warp_keeper, "LANE_DIR", self.lane),
            mock.patch.object(warp_keeper, "KEEPER_LOG_FILE", self.log),
            mock.patch.object(proxy_chain, "LANE_DIR", self.lane),
            mock.patch.dict(os.environ, {"OUC_STRICT_PROXY": "0"}),
        ]
        for p in self._patches:
            p.start()

    def tearDown(self) -> None:
        for p in self._patches:
            p.stop()
        self._tmp.cleanup()

    def warp_config(self) -> dict:
        return {
            "mode": "warp",
            "warp_scope": "tun",
            "custom_proxy": "127.0.0.1:10808",
            "custom_type": "socks5",
        }

    def test_a_dead_warp_tunnel_moves_the_lane_to_tor(self) -> None:
        with mock.patch.object(
            proxy_chain, "get_active_tor_target", return_value=("127.0.0.1", 9050)
        ), mock.patch.object(
            proxy_chain, "get_egress_config", return_value=self.warp_config()
        ), mock.patch.object(proxy_chain, "set_egress_config") as save:
            self.assertTrue(warp_keeper._hand_over_to_tor("warp"))

        self.assertEqual(save.call_args.args[0], "tor")
        self.assertIn("switched to Tor", self.log.read_text(encoding="utf-8"))

    def test_a_strict_proxy_is_never_switched_behind_the_users_back(self) -> None:
        (self.lane / "strict_proxy.flag").write_text("1", encoding="utf-8")

        with mock.patch.object(
            proxy_chain, "get_active_tor_target", return_value=("127.0.0.1", 9050)
        ), mock.patch.object(proxy_chain, "set_egress_config") as save:
            self.assertFalse(warp_keeper._hand_over_to_tor("warp"))

        save.assert_not_called()

    def test_the_lane_is_left_alone_when_it_already_runs_on_tor(self) -> None:
        with mock.patch.object(proxy_chain, "set_egress_config") as save:
            self.assertFalse(warp_keeper._hand_over_to_tor("tor"))

        save.assert_not_called()

    def test_no_hand_over_when_tor_cannot_start(self) -> None:
        with mock.patch.object(
            proxy_chain, "get_active_tor_target", return_value=None
        ), mock.patch.object(
            proxy_chain, "start_portable_tor", return_value=(False, "no binary")
        ), mock.patch.object(proxy_chain, "set_egress_config") as save:
            self.assertFalse(warp_keeper._hand_over_to_tor("warp"))

        save.assert_not_called()


class MoveToTorTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.lane = Path(self._tmp.name)
        self._patches = [
            mock.patch.object(proxy_chain, "LANE_DIR", self.lane),
            mock.patch.dict(os.environ, {"OUC_STRICT_PROXY": "0"}),
        ]
        for p in self._patches:
            p.start()

    def tearDown(self) -> None:
        for p in self._patches:
            p.stop()
        self._tmp.cleanup()

    def test_a_running_tor_client_is_reused_and_the_rest_of_the_config_kept(self) -> None:
        cfg = {
            "mode": "warp",
            "warp_scope": "tun",
            "custom_proxy": "10.0.0.5:1080",
            "custom_type": "socks4",
        }
        with mock.patch.object(
            proxy_chain, "get_active_tor_target", return_value=("127.0.0.1", 9050)
        ), mock.patch.object(
            proxy_chain, "start_portable_tor"
        ) as start, mock.patch.object(
            proxy_chain, "get_egress_config", return_value=cfg
        ), mock.patch.object(proxy_chain, "set_egress_config") as save:
            self.assertTrue(proxy_chain.move_to_tor_if_ready())

        start.assert_not_called()
        self.assertEqual(
            save.call_args.kwargs,
            {
                "custom_proxy": "10.0.0.5:1080",
                "custom_type": "socks4",
                "warp_scope": "tun",
            },
        )

    def test_a_stopped_tor_client_is_started_before_the_switch(self) -> None:
        with mock.patch.object(
            proxy_chain, "get_active_tor_target", return_value=None
        ), mock.patch.object(
            proxy_chain, "start_portable_tor", return_value=(True, "")
        ) as start, mock.patch.object(
            proxy_chain, "get_egress_config", return_value={"mode": "warp"}
        ), mock.patch.object(proxy_chain, "set_egress_config"):
            self.assertTrue(proxy_chain.move_to_tor_if_ready())

        start.assert_called_once_with()

    def test_the_lane_is_untouched_when_it_already_runs_on_tor(self) -> None:
        with mock.patch.object(
            proxy_chain, "get_egress_config", return_value={"mode": "tor"}
        ), mock.patch.object(proxy_chain, "set_egress_config") as save:
            self.assertFalse(proxy_chain.move_to_tor_if_ready())

        save.assert_not_called()

    def test_a_strict_proxy_keeps_the_route_where_the_user_put_it(self) -> None:
        (self.lane / "strict_proxy.flag").write_text("1", encoding="utf-8")

        with mock.patch.object(proxy_chain, "set_egress_config") as save:
            self.assertFalse(proxy_chain.move_to_tor_if_ready())

        save.assert_not_called()
