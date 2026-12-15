"""Files that a tool call will run, and their SHA-256 hashes.

That means script files named by a shell command, and the saved plan file of a
`terraform apply`.

An approval records these hashes. The gateway computes them again after approval
and refuses the call if any file changed in between. The executors that work on a
copy (the Docker sandbox and Terraform apply) check the copy against them too.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from guardrail.matchers import _SCRIPT_RUNNERS, _SYSTEM_BIN_PREFIXES, UnparseableInput, _simple_commands

# Options that mean "the code is inline", so there is no file to hash.
_INLINE_CODE_OPTIONS = {"-c", "-e", "-m"}


def referenced_files(command: str) -> list[str]:
    """Paths of script files a command line will run, as written in the command."""
    paths: list[str] = []
    for c in _simple_commands(command):
        program, args = c[0], c[1:]
        if program in {"source", "."} and args:
            paths.append(args[0])
        elif ("/" in program or "\\" in program) and not program.startswith(_SYSTEM_BIN_PREFIXES):
            paths.append(program)
        elif program in _SCRIPT_RUNNERS and not any(a in _INLINE_CODE_OPTIONS for a in args):
            file_args = [a for a in args if not a.startswith("-")]
            if file_args:
                paths.append(file_args[0])
    return paths


def _sha256(path: Path) -> str | None:
    if not path.is_file():
        return None
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def fingerprint(arguments: Mapping[str, Any]) -> dict[str, str | None]:
    """Map each referenced script (absolute path) to its SHA-256, or None if it does not exist.

    Non-shell calls and shell calls without script files give an empty map.
    """
    command = arguments.get("command")
    if not isinstance(command, str):
        return {}
    try:
        written_paths = referenced_files(command)
    except UnparseableInput:
        return {}  # a command the rules cannot parse has no files we can name
    result: dict[str, str | None] = {}
    for written in written_paths:
        path = Path(written).absolute()
        result[str(path)] = _sha256(path)
    return result


def plan_fingerprint(arguments: Mapping[str, Any]) -> dict[str, str | None]:
    """Map the saved plan file of a `terraform apply` to its SHA-256, or None if it does not exist.

    Other actions give an empty map: `plan` writes its plan file, so there is nothing to check yet.
    """
    plan_file = arguments.get("plan_file")
    if arguments.get("action") != "apply" or not isinstance(plan_file, str) or not plan_file:
        return {}
    path = Path(plan_file).absolute()
    return {str(path): _sha256(path)}
