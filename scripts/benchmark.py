#!/usr/bin/env python3
"""Reproducible load, latency, accuracy, and footprint benchmark.

The script is deliberately stdlib-only so it runs with any Python 3.11+
interpreter, outside GraalPy and outside the application.

Typical usage against an already running server::

    python scripts/benchmark.py --label jvm --requests 2000 --concurrency 32

Launch a packaged artifact and capture cold start plus RSS as well::

    python scripts/benchmark.py --label jvm ^
        --launch "java -jar dist/pyronaut-fraud-engine-1.0.0.jar" ^
        --port 8080 --requests 2000 --concurrency 32

    python scripts/benchmark.py --label native ^
        --launch "dist/pyronaut-fraud-engine-1.0.0.exe" ^
        --port 8081 --requests 2000 --concurrency 32

Results are printed and written to ``benchmarks/<label>-<timestamp>.json``.
Exit code is non-zero when the server cannot start, the load test has more
than ``--max-error-rate`` failed requests, or the accuracy gates fail.
"""

from __future__ import annotations

import argparse
import http.client
import json
import math
import os
import platform
import random
import shlex
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


# --------------------------------------------------------------------------- http


def _request_json(
    base_url: str,
    path: str,
    method: str = "GET",
    payload: dict | None = None,
    timeout: float = 30.0,
) -> dict:
    body = None
    headers = {"Accept": "application/json"}
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(
        base_url.rstrip("/") + path, data=body, headers=headers, method=method
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def _health_ok(base_url: str, timeout: float = 2.0) -> bool:
    try:
        payload = _request_json(base_url, "/health", timeout=timeout)
    except Exception:
        return False
    return payload.get("status") == "UP"


def _wait_for_health(base_url: str, timeout_seconds: float) -> float:
    started = time.perf_counter()
    deadline = started + timeout_seconds
    while time.perf_counter() < deadline:
        if _health_ok(base_url):
            return (time.perf_counter() - started) * 1000.0
        time.sleep(0.1)
    raise RuntimeError(
        f"server at {base_url} did not become healthy within "
        f"{timeout_seconds:.0f}s"
    )


# ------------------------------------------------------------------------ process


class ProcessMemory:
    """Working-set sampler that needs no third-party packages."""

    def __init__(self, pid: int) -> None:
        self.pid = pid

    def sample_mb(self) -> float | None:
        try:
            import psutil  # type: ignore[import-not-found]

            process = psutil.Process(self.pid)
            return round(process.memory_info().rss / (1024.0 * 1024.0), 2)
        except Exception:
            pass
        try:
            if os.name == "nt":
                return self._windows_working_set_mb()
            return self._linux_rss_mb()
        except Exception:
            return None

    def _windows_working_set_mb(self) -> float:
        import ctypes
        from ctypes import wintypes

        class ProcessMemoryCounters(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        process_query_information = 0x0400
        process_vm_read = 0x0010
        kernel32 = ctypes.windll.kernel32
        psapi = ctypes.windll.psapi
        handle = kernel32.OpenProcess(
            process_query_information | process_vm_read, False, self.pid
        )
        if not handle:
            raise OSError("OpenProcess failed")
        try:
            counters = ProcessMemoryCounters()
            counters.cb = ctypes.sizeof(counters)
            if not psapi.GetProcessMemoryInfo(
                handle, ctypes.byref(counters), counters.cb
            ):
                raise OSError("GetProcessMemoryInfo failed")
            return round(
                counters.WorkingSetSize / (1024.0 * 1024.0), 2
            )
        finally:
            kernel32.CloseHandle(handle)

    def _linux_rss_mb(self) -> float:
        with open(f"/proc/{self.pid}/status", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("VmRSS:"):
                    return round(int(line.split()[1]) / 1024.0, 2)
        raise OSError("VmRSS not found")


class MemoryMonitor:
    """Samples a process working set on a background thread."""

    def __init__(self, pid: int, interval_seconds: float = 0.25) -> None:
        self._sampler = ProcessMemory(pid)
        self._interval = interval_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.samples: list[float] = []

    def __enter__(self) -> "MemoryMonitor":
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc_info) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)

    def _run(self) -> None:
        while not self._stop.is_set():
            value = self._sampler.sample_mb()
            if value is not None:
                self.samples.append(value)
            self._stop.wait(self._interval)

    @property
    def peak_mb(self) -> float | None:
        return round(max(self.samples), 2) if self.samples else None


def _split_command(command: str) -> list[str]:
    parts = shlex.split(command, posix=os.name != "nt")
    if os.name == "nt":
        parts = [part.strip('"') for part in parts]
    return parts


def _start_server(
    command: str, port: int, startup_timeout: float, log_path: Path
) -> tuple[subprocess.Popen, object, float]:
    env = dict(os.environ)
    env["MICRONAUT_SERVER_PORT"] = str(port)
    log = log_path.open("w", encoding="utf-8")
    process = subprocess.Popen(
        _split_command(command),
        env=env,
        stdout=log,
        stderr=subprocess.STDOUT,
        cwd=Path(__file__).resolve().parent.parent,
    )
    base_url = f"http://127.0.0.1:{port}"
    try:
        startup_ms = _wait_for_health(base_url, startup_timeout)
    except Exception:
        log.close()
        _stop_process(process)
        raise
    return process, log, startup_ms


def _stop_process(process: subprocess.Popen) -> None:
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=15)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=10)


# ------------------------------------------------------------------------- load


def _percentile(sorted_values: list[int], percentile: float) -> float:
    if not sorted_values:
        return 0.0
    rank = math.ceil((percentile / 100.0) * len(sorted_values)) - 1
    return float(sorted_values[max(0, min(rank, len(sorted_values) - 1))])


def _latency_view(samples_us: list[int]) -> dict[str, float]:
    if not samples_us:
        return {"p50": 0.0, "p95": 0.0, "p99": 0.0, "max": 0.0, "mean": 0.0}
    ordered = sorted(samples_us)
    return {
        "p50": round(_percentile(ordered, 50) / 1000.0, 3),
        "p95": round(_percentile(ordered, 95) / 1000.0, 3),
        "p99": round(_percentile(ordered, 99) / 1000.0, 3),
        "max": round(ordered[-1] / 1000.0, 3),
        "mean": round(sum(ordered) / len(ordered) / 1000.0, 3),
    }


def _payload(index: int, rng: random.Random) -> dict:
    amount = round(15.0 + rng.random() * 60.0, 2)
    city = (40.7128, -74.0060)
    return {
        "tx_id": f"bench_{index:09d}",
        "account_id": f"bench_acct_{index:06d}",
        "amount": amount,
        "card_hash": f"bench_card_{index:06d}",
        "currency": "USD",
        "merchant_category": "grocery" if index % 2 else "retail",
        "ip": f"198.18.{(index // 250) % 250}.{index % 250}",
        "country": "US",
        "lat": city[0],
        "lon": city[1],
    }


def _worker(
    host: str,
    port: int,
    payloads: list[dict],
    timeout: float,
) -> list[tuple[int, int, str | None, str | None]]:
    results: list[tuple[int, int, str | None, str | None]] = []
    connection = _connect(host, port, timeout)
    try:
        for payload in payloads:
            body = json.dumps(payload).encode("utf-8")
            started = time.perf_counter_ns()
            status = 0
            decision: str | None = None
            error: str | None = None
            try:
                connection.request(
                    "POST",
                    "/api/v1/transactions/score",
                    body=body,
                    headers={
                        "Content-Type": "application/json",
                        "Accept": "application/json",
                    },
                )
                response = connection.getresponse()
                raw = response.read()
                status = response.status
                if status == 200:
                    decision = json.loads(raw.decode("utf-8")).get("decision")
            except Exception as exc:  # reconnect on the next request
                error = f"{type(exc).__name__}: {exc}"
                connection.close()
                connection = _connect(host, port, timeout)
            elapsed_us = (time.perf_counter_ns() - started) // 1000
            results.append((status, elapsed_us, decision, error))
    finally:
        connection.close()
    return results


def _connect(host: str, port: int, timeout: float) -> http.client.HTTPConnection:
    connection = http.client.HTTPConnection(host, port, timeout=timeout)
    connection.connect()
    if connection.sock is not None:
        # Windows delayed ACK + Nagle can add ~200 ms to small requests.
        connection.sock.setsockopt(
            socket.IPPROTO_TCP, socket.TCP_NODELAY, 1
        )
    return connection


def _chunks(items: list[dict], parts: int) -> list[list[dict]]:
    size = max(1, math.ceil(len(items) / max(1, parts)))
    return [items[index : index + size] for index in range(0, len(items), size)]


def _run_load(
    base_url: str,
    requests: int,
    concurrency: int,
    timeout: float,
    warmup_requests: int = 0,
) -> dict:
    parsed = urllib.parse.urlsplit(base_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 80

    warmup = {"requests": 0, "wall_seconds": 0.0, "throughput_rps": 0.0}
    if warmup_requests > 0:
        rng = random.Random(777)
        warmup_payloads = [
            {
                **_payload(index, rng),
                "account_id": f"bench_warm_acct_{index:06d}",
                "card_hash": f"bench_warm_card_{index:06d}",
                "ip": f"203.0.113.{index % 250}",
            }
            for index in range(warmup_requests)
        ]
        batches = _chunks(warmup_payloads, concurrency)
        started = time.perf_counter_ns()
        threads = [
            threading.Thread(
                target=lambda batch=batch: _worker(host, port, batch, timeout)
            )
            for batch in batches
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        elapsed = (time.perf_counter_ns() - started) / 1e9
        warmup = {
            "requests": warmup_requests,
            "wall_seconds": round(elapsed, 3),
            "throughput_rps": round(warmup_requests / elapsed, 2),
        }

    rng = random.Random(1234)
    payloads = [_payload(index, rng) for index in range(requests)]
    batches = _chunks(payloads, concurrency)

    started_wall = time.perf_counter_ns()
    results: list[tuple[int, int, str | None, str | None]] = []
    threads = [
        threading.Thread(
            target=lambda batch=batch: results.extend(
                _worker(host, port, batch, timeout)
            )
        )
        for batch in batches
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    elapsed_seconds = (time.perf_counter_ns() - started_wall) / 1e9

    latencies = [elapsed_us for _, elapsed_us, _, _ in results]
    statuses: dict[str, int] = {}
    decisions = {"ALLOW": 0, "CHALLENGE": 0, "BLOCK": 0}
    errors: list[str] = []
    for status, _, decision, error in results:
        statuses[str(status)] = statuses.get(str(status), 0) + 1
        if decision in decisions:
            decisions[decision] += 1
        if error is not None:
            errors.append(error)

    failed = sum(
        count for status, count in statuses.items() if status != "200"
    )
    return {
        "requests": len(results),
        "concurrency": len(batches),
        "warmup": warmup,
        "wall_seconds": round(elapsed_seconds, 3),
        "throughput_rps": round(len(results) / elapsed_seconds, 2),
        "latency_ms": _latency_view(latencies),
        "status_counts": statuses,
        "decisions": decisions,
        "failed_requests": failed,
        "error_rate": round(failed / max(1, len(results)), 4),
        "sample_errors": errors[:5],
    }


# --------------------------------------------------------------------- accuracy


def _run_accuracy(
    base_url: str, count: int, fraud_ratio: float, seed: int
) -> dict:
    summary = _request_json(
        base_url,
        "/api/v1/simulate",
        method="POST",
        payload={
            "count": count,
            "fraud_ratio": fraud_ratio,
            "seed": seed,
            "reset_windows": True,
        },
        timeout=180.0,
    )
    gates = {
        "precision_at_least_0_85": summary["event_level"]["precision"] >= 0.85,
        "recall_at_least_0_50": summary["event_level"]["recall"] >= 0.50,
        "burst_recall_at_least_0_95": summary["burst_level"]["recall"] >= 0.95,
        "normal_flag_rate_at_most_0_05": (
            summary["normal_flagged"]
            <= summary["labeled_normal_events"] * 0.05
        ),
    }
    return {
        "count": count,
        "fraud_ratio": fraud_ratio,
        "seed": seed,
        "event_level": summary["event_level"],
        "burst_level": summary["burst_level"],
        "by_fraud_type": summary["by_fraud_type"],
        "normal_flagged": summary["normal_flagged"],
        "labeled_normal_events": summary["labeled_normal_events"],
        "confusion_matrix": summary["confusion_matrix"],
        "gates": gates,
        "passed": all(gates.values()),
    }


# -------------------------------------------------------------------- reporting


def _print_summary(report: dict) -> None:
    print()
    print("=" * 72)
    print(f"Pyronaut fraud-engine benchmark — {report['label']}")
    print("=" * 72)
    print(f"base_url              : {report['base_url']}")
    print(f"server runtime        : {report.get('server_runtime', 'unknown')}")
    print(f"cpu count             : {report['environment']['cpu_count']}")
    if report.get("startup_ms") is not None:
        print(f"cold start            : {report['startup_ms']:.0f} ms")
    memory = report.get("memory_mb", {})
    if memory.get("idle") is not None:
        print(f"rss idle              : {memory['idle']:.1f} MB")
    if memory.get("peak") is not None:
        print(f"rss peak (during load): {memory['peak']:.1f} MB")

    accuracy = report.get("accuracy")
    if accuracy:
        event = accuracy["event_level"]
        burst = accuracy["burst_level"]
        print(
            "accuracy              : "
            f"precision={event['precision']:.3f} "
            f"recall={event['recall']:.3f} "
            f"f1={event['f1']:.3f} "
            f"burst_recall={burst['recall']:.3f} "
            f"normal_flagged={accuracy['normal_flagged']}"
            f"/{accuracy['labeled_normal_events']}"
        )
        print(
            "accuracy gates        : "
            + ("PASS" if accuracy["passed"] else "FAIL")
        )

    load = report.get("load")
    if load:
        latency = load["latency_ms"]
        print(
            "throughput            : "
            f"{load['throughput_rps']:,.1f} req/s "
            f"({load['requests']} requests, "
            f"{load['concurrency']} concurrent, "
            f"{load['failed_requests']} failed)"
        )
        if load["warmup"]["requests"]:
            print(
                "warmup                : "
                f"{load['warmup']['requests']} requests at "
                f"{load['warmup']['throughput_rps']:,.1f} req/s"
            )
        print(
            "client latency (ms)   : "
            f"p50={latency['p50']:.3f} "
            f"p95={latency['p95']:.3f} "
            f"p99={latency['p99']:.3f} "
            f"max={latency['max']:.3f} "
            f"mean={latency['mean']:.3f}"
        )
        print(f"decisions             : {load['decisions']}")

    server_latency = report.get("server_latency_us")
    if server_latency:
        print(
            "server latency (us)   : "
            f"p50={server_latency['p50']:.1f} "
            f"p95={server_latency['p95']:.1f} "
            f"p99={server_latency['p99']:.1f}"
        )
    if report.get("stats_delta"):
        delta = report["stats_delta"]
        print(
            "server-side scored    : "
            f"{delta.get('total_scored', 0)} "
            f"(windows: {report.get('windows', {})})"
        )
    print("=" * 72)


# ------------------------------------------------------------------------- main


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Benchmark the Pyronaut fraud engine over HTTP."
    )
    parser.add_argument("--label", default="run", help="name for this run")
    parser.add_argument(
        "--base-url",
        default=None,
        help="existing server URL (default http://127.0.0.1:<port>)",
    )
    parser.add_argument(
        "--launch",
        default=None,
        help="command that starts the server; omit to use a running server",
    )
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--startup-timeout", type=float, default=180.0)
    parser.add_argument("--requests", type=int, default=2000)
    parser.add_argument("--concurrency", type=int, default=32)
    parser.add_argument(
        "--warmup",
        type=int,
        default=100,
        help="requests excluded from the measured load window",
    )
    parser.add_argument("--accuracy-count", type=int, default=1000)
    parser.add_argument("--fraud-ratio", type=float, default=0.15)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--request-timeout", type=float, default=30.0)
    parser.add_argument(
        "--max-error-rate", type=float, default=0.01
    )
    parser.add_argument(
        "--skip-accuracy", action="store_true", help="skip /simulate accuracy"
    )
    parser.add_argument(
        "--skip-load", action="store_true", help="skip the concurrent load test"
    )
    parser.add_argument(
        "--output-dir", default="benchmarks", help="results directory"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    base_url = args.base_url or f"http://127.0.0.1:{args.port}"
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    log_path = output_dir / f"{args.label}-{stamp}.server.log"
    output_path = output_dir / f"{args.label}-{stamp}.json"

    process: subprocess.Popen | None = None
    log_handle = None
    startup_ms: float | None = None
    idle_mb: float | None = None
    peak_mb: float | None = None

    try:
        if args.launch:
            print(f"starting server: {args.launch}")
            process, log_handle, startup_ms = _start_server(
                args.launch, args.port, args.startup_timeout, log_path
            )
            idle_mb = ProcessMemory(process.pid).sample_mb()
            print(f"cold start {startup_ms:.0f} ms, idle RSS {idle_mb} MB")
        elif not _health_ok(base_url):
            print(
                f"error: no healthy server at {base_url}; "
                "pass --launch or start the app first",
                file=sys.stderr,
            )
            return 2

        health = _request_json(base_url, "/health")
        stats_before = _request_json(base_url, "/api/v1/stats")
        server_runtime = health.get("runtime", {})

        accuracy = None
        if not args.skip_accuracy:
            print("running labeled simulation accuracy check...")
            accuracy = _run_accuracy(
                base_url, args.accuracy_count, args.fraud_ratio, args.seed
            )
            print(
                "accuracy: "
                f"precision={accuracy['event_level']['precision']:.3f} "
                f"recall={accuracy['event_level']['recall']:.3f} "
                f"burst_recall={accuracy['burst_level']['recall']:.3f} "
                f"-> {'PASS' if accuracy['passed'] else 'FAIL'}"
            )

        # Do not let labeled simulation traffic contaminate the load windows.
        stats_before_load = _request_json(base_url, "/api/v1/stats")

        load = None
        if not args.skip_load:
            print(
                f"load test: {args.requests} requests, "
                f"{args.concurrency} concurrent..."
            )
            if process is not None:
                with MemoryMonitor(process.pid) as monitor:
                    load = _run_load(
                        base_url,
                        args.requests,
                        args.concurrency,
                        args.request_timeout,
                        args.warmup,
                    )
                peak_mb = monitor.peak_mb
                if peak_mb is not None:
                    peak_mb = max(peak_mb, idle_mb or 0.0)
            else:
                load = _run_load(
                    base_url,
                    args.requests,
                    args.concurrency,
                    args.request_timeout,
                    args.warmup,
                )

        stats_after = _request_json(base_url, "/api/v1/stats")
        stats_delta = {
            key: stats_after.get(key, 0) - stats_before_load.get(key, 0)
            for key in ("total_scored", "alerts_sent")
        }
        decisions_delta = {
            key: stats_after.get("decisions", {}).get(key, 0)
            - stats_before_load.get("decisions", {}).get(key, 0)
            for key in ("allow", "challenge", "block")
        }

        report = {
            "label": args.label,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "base_url": base_url,
            "command": args.launch,
            "environment": {
                "platform": platform.platform(),
                "python": sys.version.split()[0],
                "cpu_count": os.cpu_count(),
            },
            "server_runtime": server_runtime,
            "startup_ms": round(startup_ms, 1) if startup_ms else None,
            "memory_mb": {"idle": idle_mb, "peak": peak_mb},
            "accuracy": accuracy,
            "load": load,
            "server_latency_us": stats_after.get("latency_us"),
            "server_window_latency_us": stats_after.get(
                "window_extraction_us"
            ),
            "server_scoring_latency_us": stats_after.get("python_scoring_us"),
            "stats_delta": stats_delta,
            "decisions_delta": decisions_delta,
            "windows": stats_after.get("windows"),
            "cache": stats_after.get("cache"),
            "window_store_before": stats_before.get("windows"),
            "log": str(log_path) if args.launch else None,
        }
        output_path.write_text(
            json.dumps(report, indent=2), encoding="utf-8"
        )
        _print_summary(report)
        print(f"results written to {output_path}")
        if args.launch:
            print(f"server log at {log_path}")

        if load and load["error_rate"] > args.max_error_rate:
            print(
                f"error: load failure rate {load['error_rate']:.2%} exceeds "
                f"{args.max_error_rate:.2%}",
                file=sys.stderr,
            )
            return 1
        if accuracy and not accuracy["passed"]:
            print("error: accuracy gates failed", file=sys.stderr)
            return 1
        return 0
    finally:
        if log_handle is not None:
            log_handle.close()
        if process is not None:
            _stop_process(process)


if __name__ == "__main__":
    raise SystemExit(main())
