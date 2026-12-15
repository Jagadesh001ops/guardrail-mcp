"""Timeouts for Terraform: ask the process to stop first, and kill it only if it ignores that.

A small Python program stands in for Terraform, so the real signals are exercised.
"""

import subprocess
import sys

import pytest

from guardrail import executors
from guardrail.executors import _run_interruptible, run_terraform
from guardrail.models import ToolCall

# Terraform receives CTRL_BREAK on Windows and SIGINT elsewhere.
POLITE = """
import signal, sys, time
def stop(*_):
    print("stopped cleanly", flush=True)
    sys.exit(1)
signal.signal(getattr(signal, "SIGBREAK", signal.SIGINT), stop)
print("working", flush=True)
while True:
    time.sleep(0.1)
"""

STUBBORN = """
import signal, time
signal.signal(getattr(signal, "SIGBREAK", signal.SIGINT), signal.SIG_IGN)
print("working", flush=True)
while True:
    time.sleep(0.1)
"""


def python(code):
    # sys._base_executable skips the venv launcher, which on Windows is a second process.
    return [getattr(sys, "_base_executable", sys.executable), "-c", code]


def test_finished_process_returns_its_result():
    result = _run_interruptible(python("print('hi')"), timeout=20)
    assert (result.returncode, result.stdout) == (0, "hi\n")


def test_timeout_interrupts_first():
    with pytest.raises(subprocess.TimeoutExpired) as caught:
        _run_interruptible(python(POLITE), timeout=3, grace=20)
    assert caught.value.killed is False
    assert "stopped cleanly" in caught.value.output


def test_process_that_ignores_the_interrupt_is_killed():
    with pytest.raises(subprocess.TimeoutExpired) as caught:
        _run_interruptible(python(STUBBORN), timeout=3, grace=1)
    assert caught.value.killed is True
    assert "working" in caught.value.output


@pytest.mark.parametrize("killed, words", [(False, "asked to stop and did"), (True, "was killed; check the state")])
def test_timed_out_terraform_says_how_it_ended(monkeypatch, killed, words):
    def expire(argv, *, timeout):
        expired = subprocess.TimeoutExpired(argv, timeout, output="partial\n", stderr="")
        expired.killed = killed
        raise expired

    monkeypatch.setattr(executors, "_run_interruptible", expire)
    result = run_terraform(ToolCall("terraform", {"action": "plan"}), timeout=5)

    assert result.ok is False
    assert result.summary.startswith("timed out")
    assert words in result.text and "partial" in result.text


@pytest.mark.parametrize("env, expected", [(None, 1800), ("7200", 7200)])
def test_terraform_timeout_comes_from_the_environment(monkeypatch, tmp_path, env, expected):
    from guardrail.server import make_gateway

    if env is None:
        monkeypatch.delenv("GUARDRAIL_TERRAFORM_TIMEOUT", raising=False)
    else:
        monkeypatch.setenv("GUARDRAIL_TERRAFORM_TIMEOUT", env)
    seen = []

    def fake(argv, *, timeout):
        seen.append(timeout)
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(executors, "_run_interruptible", fake)
    gateway = make_gateway("policies/default.toml", tmp_path / "audit.jsonl", tmp_path / "approvals")
    gateway.handle(ToolCall("terraform", {"action": "plan"}))

    assert seen == [expected]


@pytest.mark.parametrize("bad", [0, -5, float("nan"), float("inf")])
def test_terraform_timeout_must_be_positive(bad):
    with pytest.raises(ValueError, match="positive number"):
        executors.make_executor("none", bad)
