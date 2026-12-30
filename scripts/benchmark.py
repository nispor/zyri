#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Measure cold start, query latency, idle resources, and clean shutdown."""

import json
import os
from pathlib import Path
import statistics
import subprocess
import tempfile
import time


ROOT = Path(__file__).resolve().parent.parent
CARGO = os.environ.get("CARGO", "cargo")
SHOW_ALL_SAMPLES = 20


def run(*args):
    subprocess.run(args, cwd=ROOT, check=True)


def wait_ready(cli, socket, daemon, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if daemon.poll() is not None:
            raise SystemExit("zyrid exited during startup")
        try:
            output = subprocess.check_output(
                [str(cli), "--socket", str(socket), "ping"],
                cwd=ROOT,
                text=True,
                stderr=subprocess.DEVNULL,
            )
            if json.loads(output)["kind"] == "pong":
                return
        except (subprocess.SubprocessError, json.JSONDecodeError):
            pass
        time.sleep(0.01)
    raise SystemExit("timed out waiting for daemon readiness")


def proc_metrics(pid):
    status = Path(f"/proc/{pid}/status").read_text()
    values = {}
    for line in status.splitlines():
        key, separator, value = line.partition(":")
        if separator:
            values[key] = value.strip()
    return {
        "rss_kb": int(values.get("VmRSS", "0 kB").split()[0]),
        "threads": int(values.get("Threads", "0")),
    }


def daemon_apply_prefix():
    """The daemon must itself run as root to authorize mutations."""
    return [] if os.geteuid() == 0 else None


def target_directory():
    configured = os.environ.get("CARGO_TARGET_DIR")
    if configured:
        path = Path(configured)
        return path if path.is_absolute() else ROOT / path
    output = subprocess.check_output(
        [CARGO, "metadata", "--format-version", "1", "--no-deps"],
        cwd=ROOT,
        text=True,
    )
    return Path(json.loads(output)["target_directory"])


def daemon_command(daemon_binary, temporary):
    return [
        str(daemon_binary),
        "--socket",
        str(temporary / "control.sock"),
        "--state-dir",
        str(temporary / "state"),
        "--config-dir",
        str(temporary / "config"),
        "--resolver-path",
        str(temporary / "resolv.conf"),
    ]


def stop_daemon(daemon):
    if daemon.poll() is not None:
        return
    daemon.terminate()
    try:
        daemon.wait(timeout=5)
    except subprocess.TimeoutExpired:
        daemon.kill()
        daemon.wait(timeout=5)


def main():
    run(
        CARGO,
        "build",
        "--release",
        "--quiet",
        "--package",
        "zyri-daemon",
        "--package",
        "zyri-cli",
    )
    target = target_directory() / "release"
    daemon_binary = target / "zyrid"
    cli_binary = target / "zyri"
    with tempfile.TemporaryDirectory(prefix="zyri-benchmark-") as temporary:
        temporary = Path(temporary)
        socket = temporary / "control.sock"
        daemon = subprocess.Popen(
            daemon_command(daemon_binary, temporary),
            cwd=ROOT,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        try:
            started = time.monotonic()
            wait_ready(cli_binary, socket, daemon)
            cold_start_ms = (time.monotonic() - started) * 1000

            latencies = []
            for _ in range(SHOW_ALL_SAMPLES):
                sample_started = time.monotonic()
                subprocess.check_output(
                    [
                        str(cli_binary),
                        "--socket",
                        str(socket),
                        "show",
                        "--all",
                    ],
                    cwd=ROOT,
                    text=True,
                    stderr=subprocess.DEVNULL,
                )
                latencies.append((time.monotonic() - sample_started) * 1000)

            idle = proc_metrics(daemon.pid)
            apply_sample = None
            wrapper = daemon_apply_prefix()
            if wrapper is not None:
                config = temporary / "empty.yml"
                config.write_text("version: 1\ninterfaces: []\n")
                apply_started = time.monotonic()
                subprocess.run(
                    [
                        *wrapper,
                        str(cli_binary),
                        "--socket",
                        str(socket),
                        "apply",
                        "--file",
                        str(config),
                    ],
                    cwd=ROOT,
                    check=True,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                apply_sample = (time.monotonic() - apply_started) * 1000

            stopped = time.monotonic()
            stop_daemon(daemon)
            shutdown_ms = (time.monotonic() - stopped) * 1000
            result = {
                "cold_start_ms": round(cold_start_ms, 2),
                "show_all_ms": {
                    "min": round(min(latencies), 2),
                    "mean": round(statistics.mean(latencies), 2),
                    "p95": round(
                        sorted(latencies)[
                            max(0, int(len(latencies) * 0.95) - 1)
                        ],
                        2,
                    ),
                    "max": round(max(latencies), 2),
                },
                "idle": idle,
                "apply_empty_ms": (
                    round(apply_sample, 2)
                    if apply_sample is not None
                    else None
                ),
                "shutdown_ms": round(shutdown_ms, 2),
            }
            print(json.dumps(result, indent=2, sort_keys=True))
        finally:
            stop_daemon(daemon)


if __name__ == "__main__":
    main()
