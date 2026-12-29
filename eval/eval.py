#!/usr/bin/env python3
"""Deterministic evaluation harness for proxy-checker refactors.

Compares the current worktree against a baseline git ref on:

  1. Agent-facing token footprint: deterministic size proxy (ceil(bytes / 4))
     for every Go file, Markdown doc, and go.mod, plus orientation cost
     (docs + largest source file).
  2. Hygiene: gofmt, go vet, go test, go build.
  3. Functional parity: both binaries run against a local 204 proxy fixture;
     results (minus latency) must be identical.
  4. Local performance: median wall time and max RSS over repeated runs.

Usage:
  python3 eval/eval.py [--base-ref HEAD] [--runs 3] [--json report.json]
                       [--no-perf]

The eval/ directory itself is excluded from footprint metrics.
"""

from __future__ import annotations

import argparse
import asyncio
import io
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from pathlib import Path

INCLUDE_SUFFIXES = {".go", ".md"}
INCLUDE_NAMES = {"go.mod"}
EXCLUDE_DIRS = {".git", "eval", "temp", "vendor", ".zed"}


def estimate_tokens(data: bytes) -> int:
    """Deterministic token proxy: ceil(UTF-8 bytes / 4)."""
    return math.ceil(len(data) / 4)


def collect_files(root: Path) -> list[Path]:
    out: list[Path] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        if any(part in EXCLUDE_DIRS for part in rel.parts):
            continue
        if rel.name in INCLUDE_NAMES or path.suffix in INCLUDE_SUFFIXES:
            out.append(rel)
    return out


def footprint(root: Path) -> dict:
    files = []
    for rel in collect_files(root):
        data = (root / rel).read_bytes()
        text = data.decode("utf-8", errors="replace")
        lines = len(text.splitlines())
        kind = "doc" if rel.suffix == ".md" else "test" if rel.name.endswith("_test.go") else "source" if rel.suffix == ".go" else "config"
        files.append(
            {
                "path": rel.as_posix(),
                "kind": kind,
                "bytes": len(data),
                "lines": lines,
                "tokens": estimate_tokens(data),
            }
        )
    by_kind: dict[str, int] = {}
    for f in files:
        by_kind[f["kind"]] = by_kind.get(f["kind"], 0) + f["tokens"]
    largest = max(files, key=lambda f: (f["tokens"], f["path"]), default={"path": "", "tokens": 0})
    docs = [f["tokens"] for f in files if f["kind"] == "doc"]
    sources = [f["tokens"] for f in files if f["kind"] in ("source", "test")]
    return {
        "files": files,
        "file_count": len(files),
        "bytes": sum(f["bytes"] for f in files),
        "lines": sum(f["lines"] for f in files),
        "tokens": sum(f["tokens"] for f in files),
        "source_tokens": by_kind.get("source", 0),
        "test_tokens": by_kind.get("test", 0),
        "doc_tokens": by_kind.get("doc", 0),
        "largest_file": largest["path"],
        "largest_file_tokens": largest["tokens"],
        "orientation_tokens": sum(docs) + max(sources, default=0),
    }


def run(cmd: list[str], cwd: Path, *, check: bool = False, env: dict | None = None) -> subprocess.CompletedProcess:
    e = os.environ.copy()
    e.setdefault("GOWORK", "off")
    if env:
        e.update(env)
    return subprocess.run(cmd, cwd=cwd, text=True, capture_output=True, check=check, env=e)


def snapshot_ref(repo: Path, ref: str, dest: Path) -> None:
    archive = subprocess.check_output(["git", "archive", "--format=tar", ref], cwd=repo)
    with tarfile.open(fileobj=io.BytesIO(archive)) as tf:
        tf.extractall(dest, filter="data")


def hygiene(dir_: Path, label: str) -> dict:
    go_files = sorted(str(p.relative_to(dir_)) for p in dir_.rglob("*.go") if "eval" not in p.parts)
    fmt = run(["gofmt", "-l", *go_files], dir_)
    vet = run(["go", "vet", "./..."], dir_)
    test = run(["go", "test", "-count=1", "./..."], dir_)
    return {
        "label": label,
        "gofmt_clean": fmt.returncode == 0 and not fmt.stdout.strip(),
        "gofmt_output": fmt.stdout.strip(),
        "vet_ok": vet.returncode == 0,
        "vet_output": (vet.stdout + vet.stderr).strip(),
        "test_ok": test.returncode == 0,
        "test_output": (test.stdout + test.stderr).strip(),
    }


class Proxy204Server:
    """Minimal local HTTP proxy that answers every request with 204."""

    def __init__(self) -> None:
        self.port = 0
        self._ready = threading.Event()
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        self._ready.wait(timeout=5)

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, asyncio.LimitOverrunError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    def _run(self) -> None:
        asyncio.set_event_loop(self._loop)

        async def serve() -> None:
            server = await asyncio.start_server(self._handle, "127.0.0.1", 0, backlog=4096)
            self.port = server.sockets[0].getsockname()[1]
            self._ready.set()
            async with server:
                await server.serve_forever()

        try:
            self._loop.run_until_complete(serve())
        except Exception:
            self._ready.set()


def closed_port() -> int:
    import socket

    # Ephemeral client ports may still be in TIME_WAIT; retry until bind works.
    for _ in range(100):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", 0))
        except OSError:
            s.close()
            continue
        port = s.getsockname()[1]
        s.close()
        return port
    raise RuntimeError("could not allocate a free local port")


def make_fixture(proxy_port: int, n_alive: int) -> str:
    dead = closed_port()
    lines = ["# deterministic eval fixture", ""]
    for i in range(n_alive):
        lines.append(f"http://u{i}:p{i}@127.0.0.1:{proxy_port}")
    # Duplicate valid lines (dedupe path).
    for i in range(2 * n_alive):
        lines.append(f"http://u{i % n_alive}:p{i % n_alive}@127.0.0.1:{proxy_port}")
    # Fast-refused dead proxies (dial error path).
    for i in range(n_alive):
        lines.append(f"http://d{i}:x@127.0.0.1:{dead}")
    # Invalid lines (parse error + output path).
    bad = [
        "not-a-proxy",
        "ftp://127.0.0.1:21",
        "http://127.0.0.1:0",
        "http://:8080",
        "http://127.0.0.1:8080/path",
        "http://127.0.0.1:99999",
    ]
    for i in range(10 * n_alive):
        lines.append(bad[i % len(bad)])
    return "\n".join(lines) + "\n"


def normalize_jsonl(stdout: str) -> list[dict]:
    records = []
    for line in stdout.splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        rec.pop("latency_ms", None)
        records.append(rec)
    records.sort(key=lambda r: r["line"])
    return records


def normalize_summary(stderr: str) -> str:
    return re.sub(r"^Elapsed: .*$", "Elapsed: <timer>", stderr, flags=re.MULTILINE).strip()


def run_binary(binary: Path, fixture: Path, cwd: Path, timeout_bin: str, rss_file: Path) -> dict:
    args = [
        str(binary),
        "-baseline=false",
        "-targets",
        "http://127.0.0.1:9/generate_204",
        "-c",
        "64",
        "-timeout",
        "3s",
        "-format",
        "jsonl",
        str(fixture),
    ]
    start = time.perf_counter()
    proc = subprocess.run(
        [timeout_bin, "-f", "%M", "-o", str(rss_file), *args],
        cwd=cwd,
        text=True,
        capture_output=True,
    )
    elapsed = time.perf_counter() - start
    if proc.returncode != 0:
        raise RuntimeError(f"binary failed ({proc.returncode}): {proc.stderr}")
    rss_kb = int(rss_file.read_text().strip())
    return {
        "elapsed_s": elapsed,
        "max_rss_kb": rss_kb,
        "records": normalize_jsonl(proc.stdout),
        "summary": normalize_summary(proc.stderr),
    }


def perf_eval(base_bin: Path, head_bin: Path, workdir: Path, runs: int, n_alive: int) -> dict:
    server = Proxy204Server()
    fixture_text = make_fixture(server.port, n_alive)
    fixture = workdir / "fixture.txt"
    fixture.write_text(fixture_text)
    timeout_bin = "/usr/bin/time"
    if not Path(timeout_bin).exists():
        raise RuntimeError("/usr/bin/time is required for perf evaluation")
    results: dict[str, list[dict]] = {"baseline": [], "candidate": []}
    for name, binary in (("baseline", base_bin), ("candidate", head_bin)):
        for i in range(runs):
            rss_file = workdir / f"{name}-{i}.rss"
            results[name].append(run_binary(binary, fixture, workdir, timeout_bin, rss_file))

    parity = True
    for name in results:
        for r in results[name]:
            if r["records"] != results[name][0]["records"] or r["summary"] != results[name][0]["summary"]:
                parity = False
    parity = parity and results["baseline"][0]["records"] == results["candidate"][0]["records"]
    parity = parity and results["baseline"][0]["summary"] == results["candidate"][0]["summary"]

    def med(name: str, key: str) -> float:
        vals = sorted(r[key] for r in results[name])
        return vals[len(vals) // 2]

    out = {
        "fixture_lines": len(fixture_text.splitlines()),
        "alive_requests": n_alive,
        "runs": runs,
        "parity": parity,
        "baseline": {
            "records": len(results["baseline"][0]["records"]),
            "elapsed_s_median": med("baseline", "elapsed_s"),
            "max_rss_kb_median": med("baseline", "max_rss_kb"),
        },
        "candidate": {
            "records": len(results["candidate"][0]["records"]),
            "elapsed_s_median": med("candidate", "elapsed_s"),
            "max_rss_kb_median": med("candidate", "max_rss_kb"),
        },
    }
    if parity:
        out["sample_records"] = results["baseline"][0]["records"][:3]
    return out


def pct(base: float, cand: float) -> str:
    if base == 0:
        return "n/a"
    return f"{(cand - base) / base * 100:+.1f}%"


def print_report(base: dict, cand: dict, base_hygiene: dict, cand_hygiene: dict, perf: dict | None) -> None:
    print("== Footprint ==")
    fields = [
        ("files", "file_count"),
        ("lines", "lines"),
        ("bytes", "bytes"),
        ("tokens", "tokens"),
        ("source_tokens", "source_tokens"),
        ("test_tokens", "test_tokens"),
        ("doc_tokens", "doc_tokens"),
        ("largest_file_tokens", "largest_file_tokens"),
        ("orientation_tokens", "orientation_tokens"),
    ]
    for label, key in fields:
        b, c = base[key], cand[key]
        print(f"{label:22} {b:>8} -> {c:>8}  ({pct(b, c)})")
    print(f"largest_file: {base['largest_file']} -> {cand['largest_file']}")
    print("\n== Hygiene ==")
    for h in (base_hygiene, cand_hygiene):
        print(f"{h['label']:9} gofmt={'ok' if h['gofmt_clean'] else 'FAIL'} vet={'ok' if h['vet_ok'] else 'FAIL'} test={'ok' if h['test_ok'] else 'FAIL'}")
        for key in ("gofmt_output", "vet_output", "test_output"):
            if h[key] and not (key == "gofmt_output" and h["gofmt_clean"]):
                print(f"  {key}: {h[key][:1000]}")
    if perf:
        print("\n== Local functional + performance ==")
        print(f"fixture={perf['fixture_lines']} lines ({perf['alive_requests']} alive), runs={perf['runs']}, parity={'PASS' if perf['parity'] else 'FAIL'}")
        b, c = perf["baseline"], perf["candidate"]
        print(f"elapsed_s_median     {b['elapsed_s_median']:.3f} -> {c['elapsed_s_median']:.3f}  ({pct(b['elapsed_s_median'], c['elapsed_s_median'])})")
        print(f"max_rss_kb_median    {b['max_rss_kb_median']} -> {c['max_rss_kb_median']}  ({pct(b['max_rss_kb_median'], c['max_rss_kb_median'])})")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base-ref", default="HEAD", help="git ref to use as baseline (default: HEAD)")
    parser.add_argument("--runs", type=int, default=3, help="perf runs per binary (default: 3)")
    parser.add_argument("--alive", type=int, default=200, help="alive proxies in perf fixture (default: 200)")
    parser.add_argument("--json", default="", help="write full JSON report to this path")
    parser.add_argument("--no-perf", action="store_true", help="skip functional/perf evaluation")
    args = parser.parse_args()

    repo = Path(__file__).resolve().parent.parent
    started = time.time()
    with tempfile.TemporaryDirectory(prefix="pc-eval-") as td:
        work = Path(td)
        base_dir = work / "base"
        base_dir.mkdir()
        snapshot_ref(repo, args.base_ref, base_dir)

        base_bin = work / "base-bin"
        head_bin = work / "head-bin"
        build_base = run(["go", "build", "-o", str(base_bin), "."], base_dir)
        build_head = run(["go", "build", "-o", str(head_bin), "."], repo)
        if build_base.returncode != 0 or build_head.returncode != 0:
            print("build failed", file=sys.stderr)
            print("baseline:", build_base.stderr, file=sys.stderr)
            print("candidate:", build_head.stderr, file=sys.stderr)
            return 1

        base_fp = footprint(base_dir)
        head_fp = footprint(repo)
        base_h = hygiene(base_dir, "baseline")
        head_h = hygiene(repo, "candidate")
        perf = None
        if not args.no_perf:
            perf = perf_eval(base_bin, head_bin, work, args.runs, args.alive)

        print_report(base_fp, head_fp, base_h, head_h, perf)
        report = {
            "base_ref": args.base_ref,
            "timestamp": started,
            "footprint": {"baseline": base_fp, "candidate": head_fp},
            "hygiene": {"baseline": base_h, "candidate": head_h},
            "perf": perf,
            "binary_bytes": {"baseline": base_bin.stat().st_size, "candidate": head_bin.stat().st_size},
        }
        if args.json:
            Path(args.json).write_text(json.dumps(report, indent=2))
        ok = base_h["gofmt_clean"] and head_h["gofmt_clean"] and base_h["vet_ok"] and head_h["vet_ok"] and head_h["test_ok"]
        ok = ok and (perf is None or perf["parity"])
        return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
