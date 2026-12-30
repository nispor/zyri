#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regression tests for binary-layout policy."""

import unittest

from check_binary_layout import (
    ROOT,
    check_metadata,
    check_service_unit,
    check_wait_online_unit,
)


def package(name, target_name=None, source=None):
    targets = []
    if target_name is not None:
        targets.append(
            {
                "kind": ["bin"],
                "name": target_name,
                "src_path": str(source),
            }
        )
    return {"name": name, "targets": targets}


def valid_metadata():
    return {
        "packages": [
            package(
                "zyri-cli",
                "zyri",
                ROOT / "src" / "cli" / "main.rs",
            ),
            package(
                "zyri-daemon",
                "zyrid",
                ROOT / "src" / "daemon" / "main.rs",
            ),
        ]
    }


class BinaryLayoutTests(unittest.TestCase):
    def test_expected_binary_layout_is_accepted(self):
        check_metadata(valid_metadata())

    def test_unexpected_helper_binary_is_rejected(self):
        data = valid_metadata()
        data["packages"].append(
            package(
                "zyri-helper",
                "zyri-helper",
                ROOT / "src" / "zyri-helper" / "main.rs",
            )
        )

        with self.assertRaises(SystemExit):
            check_metadata(data)

    def test_unexpected_mismatched_binary_is_rejected(self):
        data = valid_metadata()
        data["packages"][0] = package(
            "wrong-package",
            "zyri",
            ROOT / "src" / "cli" / "main.rs",
        )

        with self.assertRaises(SystemExit):
            check_metadata(data)


class ServiceUnitTests(unittest.TestCase):
    def test_hardened_notify_unit_is_accepted(self):
        settings = check_service_unit()
        self.assertEqual(settings["Type"], "notify")

    def test_udev_settle_dependency_is_rejected(self):
        text = (
            ROOT / "package" / "zyri.service"
        ).read_text() + "After=systemd-udev-settle.service\n"
        with self.assertRaises(SystemExit):
            check_service_unit(text)

    def test_wait_online_oneshot_unit_is_accepted(self):
        settings = check_wait_online_unit()
        self.assertEqual(settings["ExecStart"], "/usr/bin/zyri wait-online")

    def test_wait_online_unit_must_order_after_zyri(self):
        text = (
            ROOT / "package" / "zyri-wait-online.service"
        ).read_text().replace("After=zyri.service\n", "")
        with self.assertRaises(SystemExit):
            check_wait_online_unit(text)

    def test_wait_online_unit_exec_must_use_installed_zyri(self):
        text = (
            ROOT / "package" / "zyri-wait-online.service"
        ).read_text().replace(
            "ExecStart=/usr/bin/zyri wait-online",
            "ExecStart=/usr/bin/npt wait-online",
        )
        with self.assertRaises(SystemExit):
            check_wait_online_unit(text)

    def test_helper_executable_is_rejected(self):
        text = (
            ROOT / "package" / "zyri.service"
        ).read_text() + "ExecStart=/usr/bin/zyri-helper\n"
        with self.assertRaises(SystemExit):
            check_service_unit(text)


if __name__ == "__main__":
    unittest.main()
