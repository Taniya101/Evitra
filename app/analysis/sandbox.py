"""Runs one analysis tool on one evidence file inside the sandboxed worker.

The web app never parses evidence itself. It hands the bytes to a fresh
worker process (see worker.py for the containment layers), waits with a hard
time limit, reads at most OUTPUT_CAP bytes back, and treats anything unusual —
a crash, a timeout, too much output, invalid JSON — as a failed run.
"""
import json
import os
import resource
import signal
import subprocess  # nosec B404 — used only to start our own worker with a fixed argument list
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field

WORKER_DIR = os.path.dirname(os.path.abspath(__file__))
OUTPUT_CAP = 8 * 1024 * 1024           # 8 MB of JSON results per run
STDERR_CAP = 4096

# Fixed bootstrap: put only the analysis folder on the path and run the worker.
_BOOTSTRAP = ("import sys; sys.path.insert(0, sys.argv[1]); "
              "import worker; worker.main()")


@dataclass
class Limits:
    wall_seconds: int = 30
    cpu_seconds: int = 20
    memory_mb: int = 1024
    open_files: int = 64


@dataclass
class SandboxResult:
    status: str                          # ok | failed | timeout | killed | output_too_large
    output: dict | None = None
    error: str = ""
    layers: dict = field(default_factory=dict)
    duration_ms: int = 0
    returncode: int | None = None


def _apply_limits(limits: Limits, data_size: int):
    memory = max(limits.memory_mb * 1024 * 1024, data_size * 4 + 256 * 1024 * 1024)

    def apply() -> None:                 # runs in the child, between fork and exec
        os.setsid()                      # own process group, so a timeout can kill everything
        try:                             # no network interfaces at all, where the kernel permits it
            os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNET)
        except (OSError, AttributeError):
            pass
        resource.setrlimit(resource.RLIMIT_CPU, (limits.cpu_seconds, limits.cpu_seconds + 1))
        resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
        resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))          # cannot write any file
        resource.setrlimit(resource.RLIMIT_NOFILE, (limits.open_files, limits.open_files))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))           # no core dumps of evidence
        if os.getuid() != 0:                                        # root ignores this limit
            resource.setrlimit(resource.RLIMIT_NPROC, (0, 0))       # cannot start processes
    return apply


def run_tool(tool: str, data: bytes, filename: str = "", params: dict | None = None,
             allow_selftest: bool = False, limits: Limits | None = None,
             disable_audit_hook: bool = False) -> SandboxResult:
    limits = limits or Limits()
    header = json.dumps({"tool": tool, "params": params or {}, "filename": filename,
                         "allow_selftest": allow_selftest,
                         "disable_audit_hook": allow_selftest and disable_audit_hook}).encode()
    payload = header + b"\n" + data

    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="evitra-sbx-") as empty_dir:
        proc = subprocess.Popen(  # nosec B603 — fixed argv, no shell, no user input in the command
            [sys.executable, "-I", "-B", "-c", _BOOTSTRAP, WORKER_DIR],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            cwd=empty_dir, env={"LC_ALL": "C.UTF-8"}, close_fds=True,
            preexec_fn=_apply_limits(limits, len(data)),  # noqa: PLW1509
        )
        out = bytearray()
        state = {"overflow": False}

        def feed():
            try:
                proc.stdin.write(payload)
                proc.stdin.close()
            except (BrokenPipeError, OSError):
                pass

        def drain():
            while chunk := proc.stdout.read(65536):
                if len(out) + len(chunk) > OUTPUT_CAP:
                    state["overflow"] = True
                    _kill(proc)
                    break
                out.extend(chunk)

        def drain_err():
            proc.stderr.read(STDERR_CAP)
            while proc.stderr.read(65536):
                pass

        threads = [threading.Thread(target=f, daemon=True) for f in (feed, drain, drain_err)]
        for t in threads:
            t.start()
        timed_out = False
        try:
            proc.wait(timeout=limits.wall_seconds)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill(proc)
            proc.wait()
        for t in threads:
            t.join(timeout=5)

    duration = int((time.perf_counter() - started) * 1000)
    rc = proc.returncode
    if timed_out:
        return SandboxResult("timeout", error=f"stopped after {limits.wall_seconds}s wall-clock limit",
                             duration_ms=duration, returncode=rc)
    if state["overflow"]:
        return SandboxResult("output_too_large", error=f"output exceeded {OUTPUT_CAP // 1024 // 1024} MB",
                             duration_ms=duration, returncode=rc)
    if rc is not None and rc < 0:
        name = signal.Signals(-rc).name if -rc in signal.Signals._value2member_map_ else str(-rc)
        reason = {"SIGXCPU": "CPU time limit reached", "SIGXFSZ": "tried to write a file",
                  "SIGKILL": "killed (resource limit)", "SIGSEGV": "crashed (segmentation fault)",
                  "SIGABRT": "crashed (aborted)"}.get(name, f"terminated by {name}")
        return SandboxResult("killed", error=reason, duration_ms=duration, returncode=rc)
    try:
        response = json.loads(bytes(out).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return SandboxResult("failed", error="worker returned invalid output", duration_ms=duration, returncode=rc)
    if not isinstance(response, dict):
        return SandboxResult("failed", error="worker returned invalid output", duration_ms=duration, returncode=rc)
    status = "ok" if response.get("ok") and isinstance(response.get("output"), dict) else "failed"
    return SandboxResult(status, output=response.get("output") if status == "ok" else None,
                         error=str(response.get("error", ""))[:500], layers=response.get("layers") or {},
                         duration_ms=duration, returncode=rc)


def _kill(proc) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        proc.kill()
