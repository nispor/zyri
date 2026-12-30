#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run a bounded daemon soak test with show queries and optional apply churn."""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from benchmark import (  # noqa: E402
    CARGO,
    ROOT,
    daemon_apply_prefix,
    proc_metrics,
    run,
    wait_ready,
)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--duration", type=int, default=60)
    parser.add_argument("--interval", type=float, default=1.0)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    if args.duration <= 0 or args.interval <= 0:
        raise SystemExit("duration and interval must be positive")

    run(CARGO, "build", "--release", "--quiet", "--package", "zyri-daemon")
    daemon_binary = ROOT / "target" / "release" / "zyrid"
    cli_binary = ROOT / "target" / "release" / "zyri"
    wrapper = daemon_apply_prefix() if args.apply else None
    if args.apply and wrapper is None:
        raise SystemExit("--apply requires the soak daemon to run as root")

    with tempfile.TemporaryDirectory(prefix="zyri-soak-") as temporary:
        temporary = Path(temporary)
        socket = temporary / "control.sock"
        state = temporary / "state"
        config = temporary / "empty.yml"
        config.write_text("version: 1\ninterfaces: []\n")
        daemon = subprocess.Popen(
            [
                str(daemon_binary),
                "--socket",
                str(socket),
                "--state-dir",
                str(state),
            ],
            cwd=ROOT,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            wait_ready(cli_binary, socket, daemon)
            started = time.monotonic()
            iterations = 0
            max_rss_kb = 0
            max_threads = 0
            while time.monotonic() - started < args.duration:
                if daemon.poll() is not None:
                    raise SystemExit("zyrid exited during soak")
                subprocess.run(
                    [
                        str(cli_binary),
                        "--socket",
                        str(socket),
                        "show",
                        "--all",
                    ],
                    cwd=ROOT,
                    check=True,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                if args.apply:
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
                metrics = proc_metrics(daemon.pid)
                max_rss_kb = max(max_rss_kb, metrics["rss_kb"])
                max_threads = max(max_threads, metrics["threads"])
                iterations += 1
                time.sleep(args.interval)
            print(
                json.dumps(
                    {
                        "duration_s": args.duration,
                        "iterations": iterations,
                        "max_rss_kb": max_rss_kb,
                        "max_threads": max_threads,
                        "apply_churn": args.apply,
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
        finally:
            if daemon.poll() is None:
                daemon.terminate()
                daemon.wait(timeout=5)


if __name__ == "__main__":
    main()
