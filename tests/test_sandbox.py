"""Step 5: the analysis sandbox must contain hostile code, layer by layer.

Each "selftest" tool deliberately misbehaves. The tests prove that:
  * with every layer on, nothing escapes; and
  * with the Python audit hook switched OFF, the operating-system layers still
    stop it (defence in depth — no single layer is relied on).
"""
import hashlib
import os

import pytest

from app.analysis.sandbox import Limits, run_tool

FAST = Limits(wall_seconds=6, cpu_seconds=2)


def run(tool, data=b"evidence", hook=True):
    return run_tool(tool, data, allow_selftest=True, limits=FAST, disable_audit_hook=not hook)


def test_round_trip_is_exact():
    data = os.urandom(300_000)
    r = run("selftest.echo", data)
    assert r.status == "ok"
    assert r.output == {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}


def test_layers_reported():
    r = run("selftest.echo")
    assert r.layers["separate_process"] and r.layers["empty_environment"] and r.layers["audit_hook"]


def test_worker_gets_no_secrets(monkeypatch):
    monkeypatch.setenv("DATA_ENCRYPTION_KEY", "ab" * 32)
    monkeypatch.setenv("SECRET_KEY", "super-secret")
    r = run("selftest.environment")
    assert r.status == "ok"
    assert "DATA_ENCRYPTION_KEY" not in r.output["environment"]
    assert "SECRET_KEY" not in r.output["environment"]


def test_selftest_tools_need_explicit_permission():
    r = run_tool("selftest.echo", b"x", allow_selftest=False, limits=FAST)
    assert r.status == "failed" and "unknown tool" in r.error


@pytest.mark.parametrize("tool,expected", [
    ("selftest.network", "socket"),
    ("selftest.subprocess", "subprocess"),
    ("selftest.write_file", "open for writing"),
    ("selftest.native_code", "ctypes"),
])
def test_audit_hook_blocks(tool, expected):
    r = run(tool)
    assert r.status == "failed"
    assert "blocked by sandbox" in r.error and expected in r.error


def test_cpu_limit():
    r = run("selftest.cpu_spin")
    assert r.status == "killed" and "CPU" in r.error


def test_wall_clock_limit():
    r = run("selftest.sleep")
    assert r.status == "timeout"


def test_memory_limit():
    r = run("selftest.memory_bomb")
    assert r.status == "failed" and "memory" in r.error


def test_output_cap():
    r = run("selftest.output_flood")
    assert r.status == "output_too_large"


def test_crash_is_contained():
    r = run("selftest.crash")
    assert r.status == "killed"


# ---------- defence in depth: OS layers with the Python hook OFF ----------

def test_os_blocks_file_writes_without_hook():
    r = run("selftest.write_file", hook=False)
    assert r.status in ("failed", "killed")          # RLIMIT_FSIZE = 0


def test_os_limits_memory_without_hook():
    r = run("selftest.memory_bomb", hook=False)
    assert r.status == "failed" and "memory" in r.error   # RLIMIT_AS


def test_os_network_isolation_without_hook():
    probe = run("selftest.echo")
    if not probe.layers.get("network_namespace"):
        pytest.skip("kernel does not allow unprivileged network namespaces here")
    r = run("selftest.network", hook=False)
    assert r.status == "failed"


def test_os_limits_processes_without_hook():
    r = run("selftest.subprocess", hook=False)
    # Non-root: RLIMIT_NPROC=0 stops it. Root (e.g. some containers): it can only run as the
    # unprivileged 'nobody' user inside the user namespace — never as root.
    assert r.status != "ok" or "uid=0(" not in r.output["out"]
