"""Executors: the code that actually performs a tool call the gateway allowed.

Only the gateway should call these. Nothing here checks policy.
Each executor returns a CommandResult. A non-zero exit code means ok=False.
"""

from __future__ import annotations

import hashlib
import os
import signal
import subprocess
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path

from guardrail.models import CommandResult, ExecutionError, ToolCall
from guardrail.sandbox import run_in_sandbox

DEFAULT_TIMEOUT_SECONDS = 30
# Real Terraform runs take minutes, and stopping an apply midway can leave resources
# half-made or the state locked, so Terraform gets a much longer limit than the shell.
DEFAULT_TERRAFORM_TIMEOUT_SECONDS = 1800
INTERRUPT_GRACE_SECONDS = 60
TERRAFORM_ACTIONS = {"plan", "apply", "destroy"}


def _interrupt(proc: subprocess.Popen) -> None:
    """Ask a process to stop, the way Ctrl+C would."""
    try:
        proc.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT)
    except OSError:
        pass  # no way to signal it; the caller kills it after the grace period


def _run_interruptible(
    argv: list[str], *, timeout: float, grace: float = INTERRUPT_GRACE_SECONDS
) -> subprocess.CompletedProcess:
    """Like subprocess.run, but on timeout interrupt first and kill only if that is ignored.

    The raised TimeoutExpired carries the output, and `killed` says which way it ended.
    """
    # On Windows a process needs its own group to be sent CTRL_BREAK without hitting us too.
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    with subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,  # our stdin carries the MCP protocol
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        creationflags=flags,
    ) as proc:
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            _interrupt(proc)
            killed = False
            try:
                stdout, stderr = proc.communicate(timeout=grace)
            except subprocess.TimeoutExpired:
                proc.kill()
                killed = True
                stdout, stderr = proc.communicate()
            expired = subprocess.TimeoutExpired(argv, timeout, output=stdout, stderr=stderr)
            expired.killed = killed
            raise expired from None
        except BaseException:
            proc.kill()
            raise
    return subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)


def _run(argv: list[str], program: str, timeout: float, **kwargs) -> subprocess.CompletedProcess:
    """Run a shell command. Timeouts propagate to the caller; OS failures become ExecutionError."""
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, **kwargs)
    except FileNotFoundError:
        raise ExecutionError(f"{program} is not installed or not on PATH") from None
    except OSError as exc:
        raise ExecutionError(f"could not run {program}: {exc.strerror or exc}") from None


def format_result(returncode: int, stdout: str, stderr: str) -> CommandResult:
    text = f"exit code: {returncode}\nstdout:\n{stdout}stderr:\n{stderr}"
    return CommandResult(text=text, ok=returncode == 0, summary=f"exit code {returncode}")


def timeout_result(what: str, timeout: float) -> CommandResult:
    return CommandResult(
        text=f"{what} timed out after {timeout} seconds",
        ok=False,
        summary="timed out",
    )


def run_shell(call: ToolCall, timeout: float = DEFAULT_TIMEOUT_SECONDS) -> CommandResult:
    """Run a shell command on this machine (development only; see make_executor)."""
    if call.tool != "shell":
        raise ValueError(f"run_shell cannot execute tool {call.tool!r}")
    command = call.arguments.get("command")
    if not isinstance(command, str):
        raise ValueError("shell call needs a string 'command' argument")

    try:
        result = _run(command, program="shell", timeout=timeout, shell=True)
    except subprocess.TimeoutExpired:
        return timeout_result("command", timeout)

    return format_result(result.returncode, result.stdout, result.stderr)


def _check_plan_path(plan_file: str) -> None:
    if plan_file.startswith("-"):
        raise ValueError("plan_file must not start with '-'")


def _verified_plan_copy(plan_file: str, approved_files: Mapping[str, str | None], dest: Path) -> str:
    """Copy the plan file into `dest` if its bytes still match the approved hash.

    The file is read once, and the bytes that were checked are the bytes written,
    so changing the original afterwards has no effect on what gets applied.
    """
    source = Path(plan_file).absolute()
    expected = approved_files.get(str(source))
    if expected is None:
        raise ExecutionError(f"plan file was not there when the call was checked: {plan_file}")
    data = source.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ExecutionError(f"plan file changed after it was checked: {plan_file}")
    copy = dest / "tfplan"
    copy.write_bytes(data)
    return str(copy)


def terraform_timeout_result(action: str, expired: subprocess.TimeoutExpired) -> CommandResult:
    if getattr(expired, "killed", False):
        ending = "did not stop when asked and was killed; check the state and any lock before retrying"
    else:
        ending = "was asked to stop and did; check what it had already changed"
    text = (
        f"terraform {action} timed out after {expired.timeout} seconds and {ending}\n"
        f"stdout:\n{expired.output or ''}stderr:\n{expired.stderr or ''}"
    )
    summary = "timed out and was killed" if getattr(expired, "killed", False) else "timed out"
    return CommandResult(text=text, ok=False, summary=summary)


def _run_terraform(argv: list[str], action: str, timeout: float) -> CommandResult:
    try:
        result = _run_interruptible(argv, timeout=timeout)
    except FileNotFoundError:
        raise ExecutionError("terraform is not installed or not on PATH") from None
    except OSError as exc:
        raise ExecutionError(f"could not run terraform: {exc.strerror or exc}") from None
    except subprocess.TimeoutExpired as expired:
        return terraform_timeout_result(action, expired)

    return format_result(result.returncode, result.stdout, result.stderr)


def run_terraform(
    call: ToolCall,
    timeout: float = DEFAULT_TERRAFORM_TIMEOUT_SECONDS,
    approved_files: Mapping[str, str | None] | None = None,
) -> CommandResult:
    """Run a Terraform action. Arguments go in a list, never through a shell.

    When approved_files is given, apply runs a private copy of the plan file after
    checking it against the approved hash.
    """
    if call.tool != "terraform":
        raise ValueError(f"run_terraform cannot execute tool {call.tool!r}")
    action = call.arguments.get("action")
    if action not in TERRAFORM_ACTIONS:
        raise ValueError(f"unsupported terraform action {action!r}")
    plan_file = call.arguments.get("plan_file")

    base = ["terraform", action, "-input=false", "-no-color"]
    if action == "apply":
        if not plan_file:
            raise ValueError("apply needs a saved plan file")
        _check_plan_path(plan_file)
        if not Path(plan_file).is_file():
            raise ExecutionError(f"plan file not found: {plan_file}")
        if approved_files is not None:
            with tempfile.TemporaryDirectory(prefix="guardrail-plan-") as tmp:
                copy = _verified_plan_copy(plan_file, approved_files, Path(tmp))
                return _run_terraform(base + [copy], action, timeout)
        argv = base + [plan_file]
    elif action == "plan" and plan_file:
        _check_plan_path(plan_file)
        argv = base + [f"-out={plan_file}"]
    else:
        if plan_file:
            raise ValueError(f"plan_file is only used with plan and apply, not {action}")
        argv = base

    return _run_terraform(argv, action, timeout)


SHELL_SANDBOX_MODES = {"docker", "none"}


def make_executor(
    shell_sandbox: str = "docker",
    terraform_timeout: float = DEFAULT_TERRAFORM_TIMEOUT_SECONDS,
) -> Callable[[ToolCall, Mapping[str, str | None] | None], CommandResult]:
    """Build the function that carries out allowed calls.

    shell_sandbox="docker" (default) runs shell commands in a container. Script files the
    command runs are copied in after their hashes are checked (see sandbox.py).
    shell_sandbox="none" runs them directly on this machine. Use only for development.
    """
    if shell_sandbox not in SHELL_SANDBOX_MODES:
        raise ValueError(f"shell_sandbox must be one of {sorted(SHELL_SANDBOX_MODES)}, not {shell_sandbox!r}")
    if not 0 < terraform_timeout < float("inf"):
        raise ValueError(f"terraform_timeout must be a positive number of seconds, not {terraform_timeout!r}")

    def execute(call: ToolCall, approved_files: Mapping[str, str | None] | None = None) -> CommandResult:
        if call.tool == "shell":
            if shell_sandbox == "docker":
                return _shell_in_sandbox(call, approved_files)
            return run_shell(call)
        if call.tool == "terraform":
            return run_terraform(call, timeout=terraform_timeout, approved_files=approved_files)
        raise ValueError(f"no executor for tool {call.tool!r}")

    return execute


def _shell_in_sandbox(call: ToolCall, approved_files: Mapping[str, str | None] | None) -> CommandResult:
    command = call.arguments.get("command")
    if not isinstance(command, str):
        raise ValueError("shell call needs a string 'command' argument")
    return run_in_sandbox(command, files=approved_files)
