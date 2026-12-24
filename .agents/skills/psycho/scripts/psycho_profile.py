#!/usr/bin/env python3
"""Optional, explicitly requested FalloutNV CPU capture and offline report."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

import psycho_env
from profile_report import build_report, executable_hash, read_maps

SECONDS = 10
HZ = 499


def require_perf():
    if not sys.platform.startswith("linux"):
        raise RuntimeError("Linux perf is unavailable on this OS.")
    perf = shutil.which("perf")
    if not perf:
        raise RuntimeError("Optional Linux perf was not found on PATH.")
    version = subprocess.run([perf, "--version"], capture_output=True, timeout=5)
    if version.returncode:
        raise RuntimeError("The installed perf command is unavailable for this kernel.")
    return perf


def check_host():
    perf = require_perf()
    if not Path("/proc/self/task").is_dir() or not shutil.which("sleep"):
        raise RuntimeError("Recording needs Linux procfs and sleep.")
    if os.geteuid() == 0:
        raise RuntimeError("Record as the regular user running FalloutNV.exe.")
    return perf


def game_process(pid):
    candidates = []
    paths = [Path("/proc") / str(pid)] if pid else Path("/proc").glob("[0-9]*")
    for path in paths:
        try:
            if path.stat().st_uid != os.getuid():
                continue
            if (path / "comm").read_bytes().strip().lower() != b"falloutnv.exe":
                continue
            maps = (path / "maps").read_text(errors="replace")
            if any(row.name.lower() == "falloutnv.exe" for row in read_maps(maps)):
                candidates.append((path, maps))
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            continue
    if not candidates:
        raise RuntimeError("No readable FalloutNV.exe for this user. No capture started.")
    if len(candidates) > 1:
        ids = ", ".join(p.name for p, _ in candidates)
        raise RuntimeError(f"Multiple games ({ids}). Select one with --pid.")
    return candidates[0]


def threads(proc):
    result = {}
    for task in (proc / "task").glob("[0-9]*"):
        try:
            row = {"name": (task / "comm").read_text(errors="replace").strip()}
            result[task.name] = row
            cpu, waiting, *_ = (task / "schedstat").read_text().split()
            row.update(cpu_ns=int(cpu), runqueue_ns=int(waiting))
        except (OSError, ValueError):
            continue
    return result


def start_ticks(proc):
    # /proc/PID/stat field 22 follows the final parenthesis in the task name.
    fields = (proc / "stat").read_bytes().rsplit(b")", 1)[-1].split()
    if len(fields) < 20:
        raise RuntimeError("Cannot verify the recording target.")
    return fields[19]


def record(pid):
    perf = check_host()
    repo = psycho_env.default_repo_root()
    root = Path(psycho_env.resolve(repo)["reports_dir"]["path"] or repo / ".reports")
    proc, maps = game_process(pid)
    identity = start_ticks(proc)
    started = datetime.now(timezone.utc)
    root.mkdir(parents=True, exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix=started.strftime("fnv-%Y%m%d-%H%M%SZ-"), dir=root))
    print(f"Recording PID {proc.name} for {SECONDS} seconds in {out}", flush=True)
    (out / "maps.txt").write_text(maps, encoding="utf-8")
    command = [perf, "record", "-B", "--no-inherit", "-e", "cpu-clock:u",
               "-F", str(HZ), "--call-graph", "fp,32", "--user-callchains",
               "-p", proc.name, "-o", str(out / "perf.data"), "--", "sleep", str(SECONDS)]
    before = threads(proc)
    if game_process(int(proc.name))[0] != proc or start_ticks(proc) != identity:
        raise RuntimeError("Game changed before recording.")
    start = time.monotonic()
    log = out / "record.log"
    with log.open("wb") as stream:
        recorder = subprocess.Popen(command, stderr=stream, start_new_session=True)
        try:
            while recorder.poll() is None:
                elapsed = time.monotonic() - start
                if elapsed > SECONDS + 5:
                    raise RuntimeError("perf did not finish within the shutdown grace period.")
                if start_ticks(proc) != identity:
                    raise RuntimeError("Game changed during recording.")
                time.sleep(0.2)
        finally:
            # Only our own perf + sleep process group can receive this signal.
            if recorder.poll() is None:
                os.killpg(recorder.pid, signal.SIGINT)
                try:
                    recorder.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    os.killpg(recorder.pid, signal.SIGKILL)
                    recorder.wait()
    if recorder.returncode:
        reason = log.read_text(errors="replace").strip()[-800:]
        raise RuntimeError(f"perf could not record this process. See {log}\n{reason}")
    after = threads(proc)
    if start_ticks(proc) != identity:
        raise RuntimeError("Game changed during recording.")
    data = dict(pid=proc.name, started=started.isoformat(), seconds=SECONDS, hz=HZ,
                elapsed=time.monotonic() - start, start=before, end=after,
                exe_sha256=executable_hash(out, read_maps(maps)))
    (out / "session.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
    print("Recording finished. Building the offline report.", flush=True)
    return out


def decode(folder):
    stacks = folder / "stacks.txt"
    if stacks.is_file() and stacks.stat().st_size:
        return
    if not (folder / "perf.data").is_file():
        raise RuntimeError("Expected stacks.txt or perf.data in the recording directory.")
    perf = require_perf()
    # Keep the original perf.data usable after a decode error or interrupt.
    with tempfile.NamedTemporaryFile(dir=folder, delete=False) as tmp:
        temp = Path(tmp.name)
    try:
        with temp.open("wb") as output, (folder / "decode.log").open("wb") as errors:
            result = subprocess.run([perf, "script", "--ns", "-i", str(folder / "perf.data"),
                                     "-F", "tid,time,period,ip,dso"],
                                    stdout=output, stderr=errors, timeout=90)
        if result.returncode or not temp.stat().st_size:
            raise RuntimeError(f"Could not decode perf.data. Check {folder / 'decode.log'}.")
        temp.replace(stacks)
    finally:
        temp.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("check", help="Check optional recording tools without touching the game")
    capture = commands.add_parser("record", help="Record one 10-second user CPU profile")
    capture.add_argument("--pid", type=int, help="Choose one owned FalloutNV.exe process")
    report = commands.add_parser("report", help="Analyze a saved capture without attaching")
    report.add_argument("directory", type=Path)
    report.add_argument("--out", type=Path, help="Directory for profile.html and profile.json")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.action == "check":
            print(f"Found {check_host()}. Kernel access is only checked on recording.")
            return 0
        if args.action == "record":
            if args.pid is not None and args.pid <= 0:
                parser.error("--pid must be positive")
            folder = output = record(args.pid)
        else:
            folder = args.directory
            output = args.out or folder
        if not (folder / "session.json").is_file():
            raise RuntimeError(f"Missing capture metadata in {folder} (session.json).")
        decode(folder)
        build_report(folder, output)
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired, RuntimeError) as exc:
        print(f"Profile unavailable. {exc}", file=sys.stderr)
        print("Saved session.json and stacks.txt can be analyzed without perf.", file=sys.stderr)
        return 0 if args.action == "check" else 1
    except KeyboardInterrupt:
        print("Profile cancelled.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
