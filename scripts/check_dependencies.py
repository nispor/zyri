#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Enforce duplicate-major and CLI dependency architecture policy."""

from collections import defaultdict
import json
import os
from pathlib import Path
import re
import subprocess


ROOT = Path(__file__).resolve().parent.parent
CARGO = os.environ.get("CARGO", "cargo")
PACKAGE_LINE = re.compile(r"^(?P<name>\S+) v(?P<version>\S+)(?:\s|$)")
CLI_FORBIDDEN_PACKAGES = {
    "aws-lc-rs",
    "ethtool",
    "genetlink",
    "mudz",
    "openssl",
    "openssl-sys",
    "ring",
    "rtnetlink",
    "rustls",
    "tokio",
    "zyri-daemon",
    "zyri-netconf",
}
CLI_FORBIDDEN_PREFIXES = ("ethtool", "genetlink", "netlink-", "shuli-")
CLI_ALLOWED_PACKAGES = {
    "anstyle",
    "clap",
    "clap_builder",
    "clap_lex",
    "env_filter",
    "env_logger",
    "equivalent",
    "hashbrown",
    "indexmap",
    "itoa",
    "log",
    "memchr",
    "proc-macro2",
    "quote",
    "rmsd_yaml",
    "serde",
    "serde_core",
    "serde_derive",
    "serde_json",
    "syn",
    "unicode-ident",
    "zmij",
    "zyri",
    "zyri-derive",
    "zyri-ipc",
}
DAEMON_REQUIRED_PACKAGES = {
    "zyri",
    "zyri-ipc",
    "zyri-netconf",
}
# `syn` 3 is required by current serde/tokio/futures macros, while
# `zerocopy-derive` still requires `syn` 2. Both are proc-macro build
# dependencies and never enter either installed binary.
DOCUMENTED_DUPLICATE_MAJORS = {"syn"}


def check_duplicate_majors(packages):
    versions = defaultdict(set)
    for name, version in packages:
        versions[name].add(version)

    duplicate_majors = {}
    for name, package_versions in versions.items():
        if name in DOCUMENTED_DUPLICATE_MAJORS:
            continue
        majors = defaultdict(set)
        for version in package_versions:
            majors[version.split(".", 1)[0]].add(version)
        if len(majors) > 1:
            duplicate_majors[name] = {
                major: sorted(found) for major, found in majors.items()
            }

    if duplicate_majors:
        raise SystemExit(
            "duplicate major versions in dependency graph: "
            + json.dumps(duplicate_majors, sort_keys=True)
        )


def production_packages(package, args=()):
    output = subprocess.check_output(
        [
            CARGO,
            "tree",
            "--package",
            package,
            "--edges",
            "normal,build",
            "--no-dedupe",
            "--prefix",
            "none",
            *args,
        ],
        cwd=ROOT,
        text=True,
    )
    found = set()
    for line in output.splitlines():
        match = PACKAGE_LINE.match(line.strip())
        if match and match["name"] != package:
            found.add((match["name"], match["version"]))
    return found


def forbidden_cli_packages(cli_packages):
    names = {name for name, _ in cli_packages}
    forbidden = names & CLI_FORBIDDEN_PACKAGES
    forbidden.update(
        name
        for name in names
        for prefix in CLI_FORBIDDEN_PREFIXES
        if name.startswith(prefix)
    )
    return sorted(forbidden)


def unexpected_cli_packages(cli_packages):
    names = {name for name, _ in cli_packages}
    return sorted(names - CLI_ALLOWED_PACKAGES - set(forbidden_cli_packages(cli_packages)))


def check_architecture(cli_packages, daemon_packages):
    forbidden = forbidden_cli_packages(cli_packages)
    if forbidden:
        raise SystemExit(f"zyri production graph contains forbidden packages: {forbidden}")
    unexpected = unexpected_cli_packages(cli_packages)
    if unexpected:
        raise SystemExit(
            "zyri production graph contains undocumented packages: "
            f"{unexpected}"
        )

    daemon_names = {name for name, _ in daemon_packages}
    missing = sorted(DAEMON_REQUIRED_PACKAGES - daemon_names)
    if missing:
        raise SystemExit(
            f"zyrid graph is missing required packages: {missing}"
        )
    if "zyri-integ-tests" in daemon_names:
        raise SystemExit(
            "zyri-integ-tests must not enter the production daemon graph"
        )


def main():
    cli_packages = production_packages("zyri-cli")
    daemon_packages = production_packages("zyri-daemon")

    check_duplicate_majors(cli_packages | daemon_packages)
    check_architecture(cli_packages, daemon_packages)
    print("dependency architecture checks passed")


if __name__ == "__main__":
    main()
