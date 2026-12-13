"""The sandboxed analysis worker — runs in a separate, locked-down process.

Started by sandbox.py as:  python -I -B -c "...; import worker; worker.main()"

It deliberately imports NOTHING from the EviTra web app, so it has no access
to the database, configuration or keys. It receives one request on stdin:

    <JSON header>\\n<raw evidence bytes>

runs one tool, prints one JSON object on stdout, and exits.

Containment layers (outermost first):
  1. Separate process with an empty environment, an empty working directory,
     and no files — evidence arrives on stdin, results leave on stdout.
  2. OS resource limits (set by the parent before this code runs): CPU time,
     memory, no file writes, few file descriptors, no child processes, no core dumps.
  3. A Linux network namespace with no network interfaces, where the kernel allows it.
  4. A Python audit hook (installed below) that blocks network access, starting
     programs, writing/deleting files and loading native libraries.

Layers 1–3 are enforced by the operating system. Layer 4 only stops Python-level
actions (native code inside a library could bypass it), which is why it is the
innermost layer, not the only one. Production deployments should add a container
with --network none and a read-only filesystem (see DESIGN.md).
"""
import json
import os
import socket
import sys
import time

MAX_HEADER = 64 * 1024

# Audit events that are never allowed once the tool starts running.
_BLOCKED_PREFIXES = (
    "socket.", "subprocess.", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.fork",
    "os.forkpty", "os.kill", "os.killpg", "os.remove", "os.unlink", "os.rename", "os.rmdir", "os.mkdir",
    "os.chmod", "os.chown", "os.truncate", "os.link", "os.symlink", "os.putenv", "os.unsetenv",
    "shutil.", "ctypes.", "urllib.", "http.client.", "ftplib.", "smtplib.", "poplib.", "imaplib.",
    "telnetlib.", "webbrowser.", "pty.", "sqlite3.connect",
)
_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC


class Blocked(Exception):
    pass


def _audit_hook(event: str, args) -> None:
    if event.startswith(_BLOCKED_PREFIXES):
        raise Blocked(event)
    if event == "open":
        _path, mode, flags = (list(args) + [None, None, 0])[:3]
        if (mode and any(c in mode for c in "wax+")) or (flags or 0) & _WRITE_FLAGS:
            raise Blocked("open for writing")


def _network_isolated() -> bool:
    """True if this process sees no network interface except loopback."""
    try:
        names = {name for _, name in socket.if_nameindex()}
    except OSError:
        return False
    return names <= {"lo"}


def _respond(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False, default=str))
    sys.stdout.flush()


def main() -> None:
    raw = sys.stdin.buffer.read()
    header, sep, data = raw.partition(b"\n")
    if not sep or len(header) > MAX_HEADER:
        _respond({"ok": False, "error": "malformed request"})
        return
    request = json.loads(header)

    import tools  # sibling module; loaded by path, not through the web app

    layers = {
        "separate_process": True,
        "empty_environment": set(os.environ) <= {"LC_ALL"},
        "network_namespace": _network_isolated(),
        "audit_hook": False,
    }
    try:
        tool = tools.get(request["tool"], allow_selftest=bool(request.get("allow_selftest")))
        tool.prepare()                        # imports and rule compilation happen BEFORE the hook
    except Exception as exc:  # noqa: BLE001
        _respond({"ok": False, "error": f"setup failed: {type(exc).__name__}: {exc}"[:500], "layers": layers})
        return

    # The test suite can switch the hook off for self-test tools only, to prove the
    # operating-system layers hold on their own (defence in depth).
    if not (request.get("allow_selftest") and request.get("disable_audit_hook")):
        sys.addaudithook(_audit_hook)          # cannot be removed for the rest of the process
        layers["audit_hook"] = True

    started = time.perf_counter()
    try:
        output = tool.run(data, request.get("params") or {}, request.get("filename") or "")
        _respond({"ok": True, "output": output, "layers": layers,
                  "elapsed_ms": int((time.perf_counter() - started) * 1000)})
    except Blocked as exc:
        _respond({"ok": False, "error": f"blocked by sandbox: {exc}", "layers": layers})
    except MemoryError:
        _respond({"ok": False, "error": "memory limit reached", "layers": layers})
    except Exception as exc:  # noqa: BLE001 — any tool failure is reported, never raised
        _respond({"ok": False, "error": f"{type(exc).__name__}: {exc}"[:500], "layers": layers})


if __name__ == "__main__":
    main()
