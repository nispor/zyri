#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regression tests for dependency policy helpers."""

import unittest
from unittest.mock import patch

from check_dependencies import (
    DAEMON_REQUIRED_PACKAGES,
    check_architecture,
    check_duplicate_majors,
    forbidden_cli_packages,
    production_packages,
    unexpected_cli_packages,
)


class DuplicateMajorTests(unittest.TestCase):
    def test_single_version_is_allowed(self):
        packages = {("example", "1.2.3")}

        check_duplicate_majors(packages)

    def test_cross_major_versions_are_rejected(self):
        packages = {
            ("example", "1.2.3"),
            ("example", "2.0.0"),
        }

        with self.assertRaises(SystemExit):
            check_duplicate_majors(packages)

    def test_same_major_versions_are_allowed(self):
        packages = {
            ("example", "1.2.3"),
            ("example", "1.3.0"),
        }

        check_duplicate_majors(packages)

    def test_documented_syn_transition_is_allowed(self):
        packages = {
            ("syn", "2.0.119"),
            ("syn", "3.0.10"),
        }

        check_duplicate_majors(packages)


class ArchitecturePolicyTests(unittest.TestCase):
    @staticmethod
    def packages(names):
        return {(name, "1.0.0") for name in names}

    def daemon_packages(self):
        return self.packages(DAEMON_REQUIRED_PACKAGES)

    def test_forbidden_cli_transitives_are_rejected(self):
        packages = self.packages(
            {
                "zyri-ipc",
                "zyri-netconf",
                "rtnetlink",
                "shuli-wifi",
                "tokio",
            }
        )

        self.assertEqual(
            forbidden_cli_packages(packages),
            ["rtnetlink", "shuli-wifi", "tokio", "zyri-netconf"],
        )
        with self.assertRaises(SystemExit):
            check_architecture(packages, self.daemon_packages())

    def test_missing_daemon_dependency_is_rejected(self):
        daemon = self.daemon_packages() - {("zyri-netconf", "1.0.0")}

        with self.assertRaises(SystemExit):
            check_architecture(self.packages({"zyri"}), daemon)

    def test_unexpected_cli_dependency_is_rejected(self):
        packages = self.packages({"zyri", "unreviewed-crate"})

        self.assertEqual(unexpected_cli_packages(packages), ["unreviewed-crate"])
        with self.assertRaises(SystemExit):
            check_architecture(packages, self.daemon_packages())

    def test_m02_json_runtime_stack_is_allowlisted(self):
        packages = self.packages(
            {
                "itoa",
                "memchr",
                "serde_json",
                "zmij",
                "zyri",
                "zyri-ipc",
            }
        )

        self.assertEqual(unexpected_cli_packages(packages), [])
        check_architecture(packages, self.daemon_packages())

    def test_production_graph_includes_build_dependencies(self):
        with patch(
            "check_dependencies.subprocess.check_output",
            return_value="",
        ) as check_output:
            production_packages("zyri-cli")

        command = check_output.call_args.args[0]
        edge_index = command.index("--edges")
        self.assertEqual(command[edge_index + 1], "normal,build")


if __name__ == "__main__":
    unittest.main()
