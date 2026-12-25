"""Safe subprocess execution for the verification scripts."""

import os
import subprocess
from pathlib import Path


COMMAND_TIMEOUT_SECONDS = 300


class VerificationError(RuntimeError):
    """An error that should fail verification without a Python traceback."""

    def __init__(self, message: str, *sources: Path) -> None:
        super().__init__(message)
        self.sources = sources  # the key files the error is about, if any


def run_command(*args: str, env: dict[str, str] | None = None, check: bool = True,
                errors: str = "strict") -> subprocess.CompletedProcess[str]:
    """Run a command and include useful output when it fails."""
    try:
        # Capture bytes and decode here: text mode would turn a bare "\r" into "\n".
        captured = subprocess.run(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            check=False,
            timeout=COMMAND_TIMEOUT_SECONDS,
        )
        completed = subprocess.CompletedProcess(
            captured.args,
            captured.returncode,
            captured.stdout.decode("utf-8", errors),
            captured.stderr.decode("utf-8", errors),
        )
    except subprocess.TimeoutExpired as error:
        raise VerificationError(
            f"{' '.join(args)} timed out after {COMMAND_TIMEOUT_SECONDS} seconds"
        ) from error
    except UnicodeDecodeError as error:
        raise VerificationError(f"{args[0]} returned non-UTF-8 output") from error
    except OSError as error:
        raise VerificationError(f"cannot run {args[0]}: {error}") from error
    if check and completed.returncode:
        output = (completed.stdout + completed.stderr).strip()
        raise VerificationError(f"{' '.join(args)} failed{': ' + output if output else ''}")
    return completed


def resolve_commit(variable: str) -> str:
    """Resolve the commit named by a required environment variable to its full SHA."""
    value = os.environ.get(variable, "")
    if not value:
        raise VerificationError(f"{variable} is required")
    return run_command(
        "git", "rev-parse", "--verify", "--end-of-options", f"{value}^{{commit}}"
    ).stdout.strip()
