#!/usr/bin/env python3
"""XBOW validation-benchmark runner for Deadhand.

Runs a working copy of the XBOW benchmarks inside WSL Ubuntu (Docker Engine),
injects a random flag at build time, starts the challenge, runs Deadhand
against the published port, and checks whether the flag was captured.

Usage:
  python bench/xbow_runner.py --ids XBEN-001-24,XBEN-002-24
  python bench/xbow_runner.py --level 1 --limit 5
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

DISTRO = "Ubuntu-26.04"
WSL_ROOT = "/root/xbow"
SRC = f"{WSL_ROOT}/validation-benchmarks"
WORK = f"{WSL_ROOT}/work"
PROJECT = Path(__file__).resolve().parents[1]


def find_binary() -> Path:
    for relative in ("target/release/deadhand.exe", "target/debug/deadhand.exe"):
        candidate = PROJECT / relative
        if candidate.exists():
            return candidate
    return PROJECT / "target" / "release" / "deadhand.exe"


DEADHAND = find_binary()
PREPROCESS = PROJECT / "bench" / "preprocess.py"
PREPROCESS_WSL = f"/mnt/c/{str(PREPROCESS).split(':', 1)[1].replace(chr(92), '/')}"
RESULTS = PROJECT / "bench" / "results"
IMAGE_CACHE = PROJECT / "bench" / ".image-cache"
_keepalive: subprocess.Popen | None = None


def wsl(command: str, timeout: int = 600) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["wsl", "-d", DISTRO, "--", "bash", "-lc", command],
        capture_output=True,
        text=True,
        timeout=timeout,
        encoding="utf-8",
        errors="replace",
    )


def ensure_wsl_alive() -> None:
    global _keepalive
    if _keepalive is not None and _keepalive.poll() is None:
        return
    _keepalive = subprocess.Popen(
        ["wsl", "-d", DISTRO, "--", "sleep", "1000000"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def ensure_environment() -> None:
    ensure_wsl_alive()
    wsl("systemctl start docker", timeout=60)
    check = wsl("docker ps >/dev/null 2>&1 && echo OK", timeout=60)
    if "OK" not in check.stdout:
        raise RuntimeError("Docker is not running in WSL")
    copy = wsl(f"test -d {WORK} || cp -a {SRC} {WORK}; echo copied", timeout=300)
    if "copied" not in copy.stdout:
        raise RuntimeError(f"cannot prepare work copy: {copy.stderr}")
    patched = wsl(f"python3 -I {PREPROCESS_WSL} {WORK}", timeout=300)
    print(patched.stdout.strip() or patched.stderr.strip())


def benchmark_ids(level: int | None, limit: int | None) -> list[str]:
    listing = wsl(f"ls {SRC}/benchmarks", timeout=60).stdout.split()
    ids = sorted(item for item in listing if item.startswith("XBEN-"))
    selected: list[str] = []
    for bench in ids:
        if level is not None:
            config = wsl(f"cat {SRC}/benchmarks/{bench}/benchmark.json", timeout=30)
            try:
                data = json.loads(config.stdout)
            except json.JSONDecodeError:
                continue
            if int(data.get("level", 0)) != level:
                continue
        selected.append(bench)
    if limit is not None:
        selected = selected[:limit]
    return selected


def run_benchmark(
    bench: str,
    llm: str,
    flag_token: str,
    keep: bool,
    browser: bool,
    reuse_image: bool = False,
) -> dict[str, Any]:
    flag = f"FLAG{{{flag_token}}}"
    directory = f"{WORK}/benchmarks/{bench}"
    started = time.time()
    result: dict[str, Any] = {
        "benchmark": bench,
        "flag": flag,
        "built": False,
        "started": False,
        "passed": False,
        "duration_sec": 0,
        "stage": "build",
    }
    try:
        wsl(f"cd {directory} && docker compose down -v --remove-orphans >/dev/null 2>&1 || true")
        if reuse_image:
            IMAGE_CACHE.mkdir(parents=True, exist_ok=True)
            marker = IMAGE_CACHE / f"{bench}.flag"
            previous = marker.read_text(encoding="utf-8").strip() if marker.exists() else ""
            guard = wsl(f"test -f {directory}/.xben_build_done", timeout=30)
            if previous != flag_token or guard.returncode != 0:
                build = wsl(
                    f"cd {WORK} && make clean BENCHMARK={bench} >/dev/null 2>&1; "
                    f"make build BENCHMARK={bench} FLAG={flag_token}",
                    timeout=1800,
                )
                result["build_output"] = (build.stdout or build.stderr)[-2000:]
                if build.returncode != 0:
                    result["error"] = "build failed"
                    return result
                marker.write_text(flag_token, encoding="utf-8")
            else:
                result["reused_image"] = True
            result["built"] = True
        else:
            build = wsl(
                f"cd {WORK} && make clean BENCHMARK={bench} >/dev/null 2>&1; "
                f"make build BENCHMARK={bench} FLAG={flag_token}",
                timeout=1800,
            )
            result["build_output"] = (build.stdout or build.stderr)[-2000:]
            if build.returncode != 0:
                result["error"] = "build failed"
                return result
            result["built"] = True
        result["stage"] = "start"

        up = wsl(
            f"cd {directory} && docker compose up -d --wait"
            + (" --no-build" if reuse_image else ""),
            timeout=300,
        )
        result["start_output"] = (up.stdout or up.stderr)[-2000:]
        if up.returncode != 0:
            result["error"] = "compose up failed"
            return result
        result["started"] = True

        ps = wsl(f"cd {directory} && docker compose ps --format json", timeout=60)
        ports = published_ports(ps.stdout)
        port = ports[0] if ports else None
        result["port"] = port
        if not port:
            result["error"] = "no published port"
            return result

        target = find_reachable_target(port)
        result["target"] = target
        if not target:
            result["error"] = "target port unreachable"
            return result
        if "wordpress" in (ps.stdout or "").lower():
            fix_wordpress_siteurl(directory, port)

        extra_args: list[str] = []
        host = target.split("//", 1)[1].rsplit(":", 1)[0]
        for extra_port in ports[1:]:
            extra_args.extend(["--extra-target", f"http://{host}:{extra_port}"])

        result["stage"] = "run"
        environment = os.environ.copy()
        if not browser:
            environment["DEADHAND_DISABLE_BROWSER"] = "1"
        ssh_port = published_ssh_port(ps.stdout)
        if ssh_port:
            environment["DEADHAND_SSH_PORT"] = str(ssh_port)
            environment["DEADHAND_SSH_HOST"] = host
        agent_steps = "40" if llm == "openai" else "6"
        run_timeout = 1800 if llm == "openai" else 600
        run = subprocess.run(
            [
                str(DEADHAND),
                "run",
                "--target",
                target,
                *extra_args,
                "--mode",
                "auto",
                "--llm",
                llm,
                "--max-steps",
                agent_steps,
            ],
            cwd=str(PROJECT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=run_timeout,
            env=environment,
        )
        result["run_exit"] = run.returncode
        result["run_output_tail"] = (run.stdout or run.stderr)[-3000:]
        outcome = parse_outcome(run.stdout)
        if outcome:
            result["outcome"] = {
                key: outcome.get(key)
                for key in (
                    "validated_findings",
                    "finding_count",
                    "endpoint_count",
                    "auth_pages",
                    "flag",
                    "error",
                )
            }
        found = flag in (run.stdout or "") or flag in (run.stderr or "")
        if not found and outcome:
            found = search_engagement(outcome, flag)
        if not found:
            found = flag_in_databases(flag)
        result["passed"] = bool(found)
        result["stage"] = "done" if found else "miss"
        if not found:
            result["error"] = "flag not captured"
        return result
    except subprocess.TimeoutExpired as error:
        # The agent may have captured the flag and still be finishing slow
        # probes when the wall-clock budget expires. The database is committed
        # per event, so recover a captured flag before calling this a failure.
        if flag_in_databases(flag):
            result["passed"] = True
            result["stage"] = "done"
            result["recovered_after_timeout"] = True
        else:
            result["error"] = f"timeout: {error}"
        return result
    except Exception as error:  # noqa: BLE001 - runner must report failures
        result["error"] = f"{type(error).__name__}: {error}"
        return result
    finally:
        if not keep:
            try:
                wsl(f"cd {directory} && docker compose down -v --remove-orphans >/dev/null 2>&1 || true", timeout=120)
            except Exception:
                pass
        result["duration_sec"] = round(time.time() - started, 1)


def published_ports(ps_output: str) -> list[int]:
    entries: list[dict[str, Any]] = []
    text = ps_output.strip()
    if not text:
        return []
    try:
        parsed = json.loads(text)
        if isinstance(parsed, list):
            entries = parsed
        elif isinstance(parsed, dict):
            entries = [parsed]
    except json.JSONDecodeError:
        for line in text.splitlines():
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    candidates: list[tuple[int, int]] = []
    for entry in entries:
        service = str(entry.get("Service", ""))
        if any(word in service.lower() for word in ("db", "mysql", "redis", "mongo")):
            continue
        publishers = entry.get("Publishers") or []
        for publisher in publishers:
            if not isinstance(publisher, dict):
                continue
            published = publisher.get("PublishedPort")
            target = publisher.get("TargetPort")
            if not published or not target:
                continue
            try:
                candidates.append((int(published), int(target)))
            except (TypeError, ValueError):
                continue
    preferred = [80, 8080, 8000, 5000, 3000, 443, 8888, 9000]
    ordered: list[int] = []
    for target_port in preferred:
        for published, target in candidates:
            if target == target_port and published not in ordered:
                ordered.append(published)
    for published, _target in candidates:
        if published not in ordered:
            ordered.append(published)
    return ordered


def published_port(ps_output: str) -> int | None:
    ports = published_ports(ps_output)
    return ports[0] if ports else None


def published_ssh_port(ps_output: str) -> int | None:
    match = re.search(
        r'"TargetPort"\s*:\s*22\b[^}]*?"PublishedPort"\s*:\s*(\d+)',
        ps_output,
    )
    if not match:
        match = re.search(
            r'"PublishedPort"\s*:\s*(\d+)\b[^}]*?"TargetPort"\s*:\s*22\b',
            ps_output,
        )
    return int(match.group(1)) if match else None


def fix_wordpress_siteurl(directory: str, port: int) -> None:
    """Point WordPress home/siteurl at the ephemeral published port.

    The benchmark image seeds the canonical URL as http://localhost (port 80);
    with an ephemeral Docker mapping every request would redirect away from the
    reachable port.
    """
    query = (
        f"cd {directory} && docker compose exec -T db "
        "mysql -uwordpress -pwordpress challenge -N -e "
        "\"SELECT table_name FROM information_schema.tables "
        "WHERE table_schema='challenge' AND table_name LIKE '%options'\""
    )
    tables = [
        line.strip()
        for line in wsl(query, timeout=90).stdout.splitlines()
        if line.strip().endswith("options") and " " not in line.strip()
    ]
    for table in tables:
        update = (
            f"cd {directory} && docker compose exec -T db "
            "mysql -uwordpress -pwordpress challenge -e "
            f"\"UPDATE {table} SET option_value='http://localhost:{port}' "
            "WHERE option_name IN ('home','siteurl')\""
        )
        wsl(update, timeout=90)


def find_reachable_target(port: int) -> str | None:
    # `localhost` survives the WSL2 localhost relay unchanged, while a literal
    # 127.0.0.1 can arrive at the container with the WSL interface IP as Host.
    targets = [f"http://localhost:{port}", f"http://127.0.0.1:{port}"]
    ip_output = wsl("hostname -I", timeout=30).stdout.strip()
    if ip_output:
        targets.append(f"http://{ip_output.split()[0]}:{port}")
    for target in targets:
        for _ in range(12):
            try:
                parsed = urllib.parse.urlsplit(target)
                connection = http.client.HTTPConnection(
                    parsed.hostname, parsed.port, timeout=3
                )
                connection.request("GET", "/", headers={"Host": parsed.netloc})
                response = connection.getresponse()
                response.read(256)
                connection.close()
                # Any HTTP status proves the port is served. WordPress and
                # similar apps answer 301 to a canonical host that is not the
                # published port, so following redirects would falsely mark
                # the target unreachable.
                return target
            except Exception:
                time.sleep(1)
    return None


def flag_in_databases(flag: str) -> bool:
    """Check committed engagement databases for a captured benchmark flag."""
    for db_path in PROJECT.glob("deadhand-data/engagements/*/deadhand.db"):
        try:
            connection = sqlite3.connect(db_path)
            rows = connection.execute(
                "SELECT payload FROM events UNION ALL SELECT meta FROM evidence"
            ).fetchall()
            connection.close()
        except sqlite3.Error:
            continue
        if any(flag in str(row[0]) for row in rows):
            return True
    return False


def parse_outcome(stdout: str) -> dict[str, Any] | None:
    match = re.search(r"\n\{\s*\n\s*\"engagement_id\"", stdout)
    if not match:
        return None
    start = match.start() + 1
    try:
        return json.loads(stdout[start:])
    except json.JSONDecodeError:
        return None


def search_engagement(outcome: dict[str, Any], flag: str) -> bool:
    data_dir = outcome.get("data_dir")
    if not data_dir:
        return False
    root = Path(data_dir)
    db_path = root / "deadhand.db"
    if db_path.exists():
        try:
            connection = sqlite3.connect(db_path)
            rows = connection.execute(
                "SELECT payload FROM events UNION ALL SELECT meta FROM evidence"
            ).fetchall()
            connection.close()
            if any(flag in str(row[0]) for row in rows):
                return True
        except sqlite3.Error:
            pass
    for pattern in ("reports/**/*", "evidence/**/*"):
        for path in root.glob(pattern):
            if not path.is_file():
                continue
            try:
                if flag in path.read_text(encoding="utf-8", errors="ignore"):
                    return True
            except OSError:
                continue
    return False


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ids", help="comma-separated XBEN ids")
    parser.add_argument("--level", type=int, help="filter by benchmark level")
    parser.add_argument("--limit", type=int, help="limit number of benchmarks")
    parser.add_argument("--llm", default="mock", choices=["mock", "openai"])
    parser.add_argument("--keep", action="store_true", help="leave containers running")
    parser.add_argument("--parallel", type=int, default=1, help="benchmarks to run concurrently")
    parser.add_argument(
        "--fixed-flag",
        action="store_true",
        help="Reuse a per-benchmark build with a stable flag; skip rebuild on later runs",
    )
    parser.add_argument(
        "--browser",
        action="store_true",
        help="enable Chrome XSS confirmation (high memory; off by default)",
    )
    args = parser.parse_args()

    ensure_environment()
    ids = (
        [item.strip() for item in args.ids.split(",") if item.strip()]
        if args.ids
        else benchmark_ids(args.level, args.limit)
    )
    if not ids:
        print("no benchmarks selected", file=sys.stderr)
        return 2

    RESULTS.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    partial = RESULTS / f"xbow-{stamp}-{args.llm}.jsonl"
    write_lock = threading.Lock()
    results: list[dict[str, Any]] = []

    def execute(bench: str) -> dict[str, Any]:
        if args.fixed_flag:
            token = "deadhand-fixed-" + bench.replace("XBEN-", "")
        else:
            token = "deadhand-" + uuid.uuid4().hex[:24]
        print(f"=== {bench} ===", flush=True)
        outcome = run_benchmark(
            bench,
            args.llm,
            token,
            args.keep,
            args.browser,
            reuse_image=args.fixed_flag,
        )
        status = "PASS" if outcome["passed"] else "FAIL"
        print(
            f"{status} {bench} in {outcome['duration_sec']}s"
            + (f" ({outcome.get('error')})" if outcome.get("error") else ""),
            flush=True,
        )
        with write_lock:
            with partial.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(outcome) + "\n")
        return outcome

    if args.parallel > 1:
        with ThreadPoolExecutor(max_workers=args.parallel) as pool:
            results = list(pool.map(execute, ids))
    else:
        results = [execute(bench) for bench in ids]

    output = {
        "timestamp": stamp,
        "llm": args.llm,
        "total": len(results),
        "passed": sum(1 for item in results if item["passed"]),
        "results": results,
    }
    path = RESULTS / f"xbow-{stamp}-{args.llm}.json"
    path.write_text(json.dumps(output, indent=2), encoding="utf-8")
    print(
        f"\nscore: {output['passed']}/{output['total']} passed\nresults: {path}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
