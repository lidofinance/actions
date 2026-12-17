"""Conservative, non-executing checks of Dockerfile image references.

This is not a general Dockerfile parser or an image provenance verifier. Syntax
that cannot be resolved safely is rejected rather than silently ignored.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Mapping

from harbor_helper.common import WorkflowError, escape_workflow_command, required
from harbor_helper.config import TARGETS


NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
MAX_ONBUILD = 100  # each level needs one more stage; a longer chain only slows the check
UNKNOWN = "\x00"  # stands for a value this check cannot know; a Dockerfile has no NUL bytes
MAX_WORD = 4096  # no image name is longer; variables that repeat variables grow without end
IMAGE = re.compile(
    r"[a-z0-9]+(?:[._:-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*"
    r"(?::[A-Za-z0-9_][A-Za-z0-9_.-]*)?(?:@sha256:[0-9a-f]{64})?"
)
# docker/dockerfile:1, or 1.9 and newer: older frontends read some text in another way.
# No digest: it can name any image of that repository, whatever the tag.
FRONTEND = re.compile(
    r"(?:docker\.io/)?docker/dockerfile:1(?:\.(?:9|[1-9][0-9]+)(?:\.[0-9]+)?)?"
)
# The text is cut into lines, words and flags by the rules of BuildKit's own
# parser, so that this check reads what the build reads.
# Whitespace for Go's unicode.IsSpace; str.strip() alone also strips \x1c-\x1f.
GO_SPACE = (
    "\t\n\v\f\r \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006"
    "\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000"
)
# The same test on single bytes: that is how BuildKit splits instruction flags.
FLAG_SPACE = "\t\n\v\f\r \x85\xa0"
WORD_BREAK = re.compile(r"[\t\v\f\r ]+")
# A line continues when it ends with one backslash, not with two.
CONTINUATION = re.compile(r"(?<!\\)\\[ \t]*$")
DIRECTIVE = re.compile(r"(?:#|//)\s*(escape|syntax)\s*=\s*(.*)", re.I)
# dhi.io and its Lido mirror on Docker Hub.
DHI_PREFIXES = ("dhi.io/", "lidofinance/dhi-", "docker.io/lidofinance/dhi-")


@dataclass(frozen=True)
class ImageReference:
    image: str
    line: int
    instruction: str


def _word(text: str, variables: Mapping[str, str], line: int) -> str:
    """Removes quotes and escapes and expands $NAME and ${NAME} in one pass: BuildKit's shell lexer."""
    result, quote, position = "", "", 0
    while position < len(text):
        char = text[position]
        position += 1
        if quote == "'":  # nothing is special inside single quotes
            quote = "" if char == "'" else quote
            result += "" if char == "'" else char
        elif char == "$":
            braced = text[position:position + 1] == "{"
            name = NAME.match(text, position + braced)
            if name is None or (braced and text[name.end():name.end() + 1] != "}"):
                raise WorkflowError(f"Dockerfile line {line}: unsupported image ARG expression")
            if name[0] not in variables:
                raise WorkflowError(f"Dockerfile line {line}: unresolved image ARG {name[0]}")
            result += variables[name[0]]
            position = name.end() + braced
            if len(result) > MAX_WORD:
                raise WorkflowError(f"Dockerfile line {line}: image ARG value is too long")
        elif char == "\\":
            # Outside quotes a backslash escapes any character, inside double quotes only these.
            if not quote or text[position:position + 1] in ('"', "$", "\\"):
                result += text[position:position + 1]
                position += 1
            else:
                result += char
        elif char == quote:
            quote = ""
        elif char in "'\"" and not quote:
            quote = char
        else:
            result += char
    if quote:
        raise WorkflowError(f"Dockerfile line {line}: unterminated quote")
    return result


def _instructions(text: str, first: int = 1) -> list[tuple[int, str, str]]:
    """Joins continued lines and splits off the instruction name, as BuildKit does."""
    instructions = []
    # Docker also strips a UTF-8 BOM before interpreting parser directives.
    lines = [raw.rstrip("\r") for raw in text.removeprefix("\ufeff").split("\n")]
    number = 0
    while number < len(lines):
        start = number + first
        line = lines[number].lstrip(GO_SPACE)
        number += 1
        _check_directive(line)
        if not line or line.startswith("#"):
            continue
        pending, continued = CONTINUATION.subn("", line)
        while continued and number < len(lines):
            line = lines[number]
            number += 1
            _check_directive(line)
            # Comments and empty lines inside a continued instruction are skipped.
            if line.lstrip(GO_SPACE)[:1] in ("", "#"):
                continue
            line, continued = CONTINUATION.subn("", line)
            pending += line  # with its indent
        if continued:
            raise WorkflowError("Dockerfile ends with an unfinished continuation")
        # Reject heredocs instead of mistaking their bodies for instructions.
        if "<<" in pending or "\x00" in pending:
            raise WorkflowError(
                f"Dockerfile line {start}: heredocs or NUL bytes are not supported by the DHI check"
            )
        parts = WORD_BREAK.split(pending.strip(GO_SPACE), 1)
        if len(parts) != 2:
            raise WorkflowError(f"Dockerfile line {start}: missing instruction arguments")
        instructions.append((start, parts[0].upper(), parts[1]))
    return instructions


def _check_directive(line: str) -> None:
    # BuildKit also reads "// syntax=", and takes the value up to the first space.
    directive = DIRECTIVE.fullmatch(line.strip())
    if directive:
        key, value = directive[1].lower(), directive[2]
        if key == "escape" and value != "\\":
            raise WorkflowError("DHI check supports only the default Dockerfile escape")
        if key == "syntax" and FRONTEND.fullmatch(value.split(" ")[0]) is None:
            raise WorkflowError(
                "DHI check requires the standard Dockerfile frontend, 1.9 or newer, without a digest"
            )


def _flags(value: str) -> tuple[list[str], str]:
    """Splits off the leading --flags: BuildKit's extractBuilderFlags, which works on bytes."""
    data = value.encode()
    flags, word, quote, blank_ok, phase = [], "", "", False, "spaces"
    position = 0
    while position < len(data):
        char = chr(data[position])
        position += 1
        if phase == "spaces":
            if char in FLAG_SPACE:
                continue
            if char != "-" or data[position:position + 1] != b"-":
                return flags, data[position - 1:].decode(errors="replace")
            phase = "word"
        if phase == "word":
            if char in FLAG_SPACE:
                phase = "spaces"
                if word == "--":
                    return flags, data[position - 1:].decode(errors="replace")
                if blank_ok or word:
                    flags.append(word)
                word, blank_ok = "", False
            elif char in "'\"":
                quote, blank_ok, phase = char, True, "quote"
            elif char != "\\":
                word += char
            elif position < len(data):
                word += chr(data[position])
                position += 1
        else:  # inside quotes
            if char == quote:
                phase = "word"
            elif char != "\\":
                word += char
            elif position < len(data):
                word += chr(data[position])
                position += 1
            else:
                phase = "word"
    if phase != "spaces" and word != "--" and (blank_ok or word):
        flags.append(word)
    return flags, ""


def _words(value: str) -> list[str]:
    """Splits ARG arguments: BuildKit's parseWords. Quotes and escapes stay in the words."""
    words, word, quote, blank_ok, phase = [], "", "", False, "spaces"
    position = 0
    while position < len(value):
        char = value[position]
        position += 1
        if phase == "spaces":
            if char in GO_SPACE:
                continue
            phase = "word"
        if phase == "word":
            if char in GO_SPACE:
                phase = "spaces"
                if blank_ok or word:
                    words.append(word)
                word, blank_ok = "", False
                continue
            if char in "'\"":
                quote, blank_ok, phase = char, True, "quote"
            if char == "\\":
                if position == len(value):
                    continue
                word += char
                char = value[position]
                position += 1
            word += char
            continue
        if char == quote:
            phase = "word"
        if char == "\\" and quote != "'":
            if position == len(value):
                phase = "word"
                continue
            word += char
            char = value[position]
            position += 1
        word += char
    if phase != "spaces" and (blank_ok or word):
        words.append(word)
    return words


def _mount_options(value: str, line: int) -> list[str]:
    """Splits a --mount value: the CSV rules of BuildKit's csvvalue.Fields."""
    invalid = f"Dockerfile line {line}: invalid Dockerfile flags"
    options, position = [], 0
    while True:
        if value[position:position + 1] != '"':
            end = value.find(",", position)
            option = value[position:] if end < 0 else value[position:end]
            if '"' in option:
                raise WorkflowError(invalid)
        else:  # a quoted option; two quotes inside it stand for one
            parts, position = [], position + 1
            while True:
                end = value.find('"', position)
                if end < 0:
                    raise WorkflowError(invalid)
                parts.append(value[position:end])
                position = end + 1
                if value[position:position + 1] != '"':
                    break
                position += 1
            option = '"'.join(parts)
            end = position if position < len(value) else -1
            if end >= 0 and value[end] != ",":
                raise WorkflowError(invalid)
        options.append(option)
        if end < 0:
            return options
        position = end + 1


def image_references(text: str, build_args: Mapping[str, str]) -> list[ImageReference]:
    """Resolve global ARGs and inspect every stage, including unused stages."""
    references = []
    variables: dict[str, str] = {}
    aliases: set[str] = set()
    stages = 0

    def add(image: str, line: int, instruction: str, *, allow_index: bool = False) -> None:
        if instruction != "FROM" and "$" in image:
            # Stage-local ARG/ENV scope is intentionally not approximated.
            raise WorkflowError(
                f"Dockerfile line {line}: variable image sources are supported only in FROM"
            )
        if image.lower() in aliases:
            return
        if allow_index and re.fullmatch(r"[0-9]+", image):
            if len(image) > 9 or int(image) >= stages:
                raise WorkflowError(f"Dockerfile line {line}: invalid stage index {image}")
            return
        if IMAGE.fullmatch(image) is None:
            raise WorkflowError(f"Dockerfile line {line}: invalid image reference {image!r}")
        references.append(ImageReference(image, line, instruction))

    def sources(line: int, instruction: str, flags: list[str], label: str = "") -> None:
        # Only leading Dockerfile flags are relevant; shell commands and JSON
        # bodies are not interpreted. --from and --mount need --flag=value.
        for flag in flags:
            key, separator, argument = flag.partition("=")
            key = key.lower()
            if not separator:
                if key in {"--from", "--mount"}:
                    raise WorkflowError(
                        f"Dockerfile line {line}: unsupported Dockerfile flag {flag}"
                    )
                continue  # a flag without a value, such as COPY --link
            if key == "--from" and instruction in {"COPY", "ADD"}:
                add(argument, line, label + instruction, allow_index=True)
            if key == "--mount" and instruction == "RUN":
                for option in _mount_options(argument, line):
                    name, _, source = option.partition("=")
                    # BuildKit takes a number here as an image name, not as a stage.
                    if name.strip().lower() == "from":
                        add(source, line, label + instruction)

    triggers = []
    for line, instruction, value in _instructions(text):
        if instruction == "ONBUILD":
            # A later stage built FROM this one runs the trigger in this build. BuildKit
            # parses the trigger text again, as a Dockerfile of its own.
            texts, depth = [value], 0
            while texts:
                for _, name, rest in _instructions(texts.pop(), line):
                    if name == "ONBUILD":  # accepted behind a byte order mark: a trigger of a trigger
                        depth += 1
                        if depth > MAX_ONBUILD:
                            raise WorkflowError(f"Dockerfile line {line}: too many nested ONBUILD")
                        texts.append(rest)
                    elif name in {"COPY", "ADD", "RUN"}:
                        triggers.append((line, name, _flags(rest)[0]))
            continue
        if instruction not in {"ARG", "FROM", "COPY", "ADD", "RUN"}:
            continue
        flags, value = _flags(value)
        if instruction == "ARG":
            if stages:
                continue
            if flags:
                raise WorkflowError(f"Dockerfile line {line}: invalid global ARG")
            # One ARG may declare several variables.
            for word in _words(value):
                name, separator, default = word.partition("=")
                if NAME.fullmatch(name) is None:
                    raise WorkflowError(f"Dockerfile line {line}: invalid global ARG")
                if name == "SOURCE_DATE_EPOCH":
                    variables[name] = UNKNOWN  # BuildKit puts its own value here
                    continue
                if name in build_args:
                    variables[name] = build_args[name]
                elif separator:
                    # Docker ARG defaults may be quoted, but are never executed.
                    variables[name] = _word(default, variables, line)
                elif name in variables:
                    # Frontends before 1.11 clear the value here, newer ones keep it.
                    raise WorkflowError(
                        f"Dockerfile line {line}: global ARG {name} is declared again without a default"
                    )
            continue

        if instruction == "FROM":
            words = WORD_BREAK.split(value.strip(GO_SPACE))
            if len(words) not in {1, 3} or any(
                not flag.startswith("--platform=") for flag in flags
            ):
                raise WorkflowError(f"Dockerfile line {line}: unsupported FROM syntax")
            image = _word(words[0], variables, line)
            if UNKNOWN in image:
                raise WorkflowError(f"Dockerfile line {line}: unresolved image ARG SOURCE_DATE_EPOCH")
            add(image, line, instruction)
            if len(words) == 3:
                if (
                    words[1].upper() != "AS"
                    or re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]*", words[2]) is None
                ):
                    raise WorkflowError(f"Dockerfile line {line}: invalid stage alias")
                aliases.add(words[2].lower())
            stages += 1
            continue

        sources(line, instruction, flags)
    # A trigger runs in a later stage, where every stage of the file can be named.
    for line, instruction, flags in triggers:
        sources(line, instruction, flags, "ONBUILD ")
    if stages == 0:
        raise WorkflowError("Dockerfile has no FROM instruction")
    return references


def validate_exceptions(policy: object) -> list[dict]:
    if (
        not isinstance(policy, dict)
        or set(policy) != {"exceptions"}
        or not isinstance(policy["exceptions"], list)
    ):
        raise WorkflowError("Invalid trusted DHI exceptions policy")
    for entry in policy["exceptions"]:
        if not isinstance(entry, dict) or set(entry) != {
            "repository", "targets", "image", "reason", "expires",
        }:
            raise WorkflowError("Invalid DHI exception fields")
        if (
            not isinstance(entry["repository"], str)
            or re.fullmatch(
                r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", entry["repository"]
            ) is None
            or not isinstance(entry["image"], str)
            or IMAGE.fullmatch(entry["image"]) is None
            or not isinstance(entry["targets"], list)
            or not entry["targets"]
            or any(
                not isinstance(target, str) or target not in TARGETS
                for target in entry["targets"]
            )
            or not isinstance(entry["reason"], str)
            or not entry["reason"].strip()
            or not isinstance(entry["expires"], str)
        ):
            raise WorkflowError("Invalid DHI exception values")
        try:
            if date.fromisoformat(entry["expires"]).isoformat() != entry["expires"]:
                raise ValueError("Expected YYYY-MM-DD")
        except ValueError as error:
            raise WorkflowError("Invalid DHI exception expiry date") from error
    return policy["exceptions"]


def _load_exceptions(path: Path) -> list[dict]:
    try:
        policy = json.loads(path.read_text())
    except (OSError, ValueError) as error:
        raise WorkflowError("Cannot read prepared DHI exceptions policy") from error
    return validate_exceptions(policy)


def check_dhi(
    environment: Mapping[str, str],
    *,
    policy_path: Path | None = None,
    today: date | None = None,
) -> dict[str, str]:
    target = required(environment, "TARGET")
    if target not in TARGETS:
        raise WorkflowError(f"Unknown DHI policy target '{target}'")
    repository = required(environment, "GITHUB_REPOSITORY")
    # The workflow does not load DHI exceptions, so DHI_POLICY is not required
    # anymore. A snapshot that is given must still be valid.
    if policy_path is None and environment.get("DHI_POLICY"):
        policy_path = Path(environment["DHI_POLICY"])
    exceptions = _load_exceptions(policy_path) if policy_path else []
    today = today or date.today()
    build_args = {
        name: required(environment, name)
        for name in ("BUILD_VERSION", "BUILD_BRANCH", "BUILD_COMMIT")
    }
    try:
        # Not read_text(): it would turn a lone "\r" into a line break.
        text = Path(required(environment, "DOCKERFILE")).read_bytes().decode()
    except (OSError, UnicodeError) as error:
        raise WorkflowError("Cannot read Dockerfile for DHI validation") from error
    findings = []
    approved = []
    try:
        references = image_references(text, build_args)
        for reference in references:
            # scratch is the empty image: there is nothing to harden.
            if reference.image.startswith(DHI_PREFIXES) or reference.image == "scratch":
                continue
            exception = next(
                (
                    entry for entry in exceptions
                    if entry["repository"].lower() == repository.lower()
                    and target in entry["targets"]
                    and entry["image"] == reference.image
                    and date.fromisoformat(entry["expires"]) >= today
                ),
                None,
            )
            detail = f"line {reference.line} {reference.instruction}: {reference.image}"
            if exception:
                approved.append(
                    f"{detail} (exception until {exception['expires']}: {exception['reason']})"
                )
            else:
                findings.append(f"{detail} is not a DHI image or an active approved exception")
    except WorkflowError as error:
        findings.append(str(error))

    for detail in approved:
        print(f"Approved DHI exception: {escape_workflow_command(detail)}")
    summary_path = environment.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with Path(summary_path).open("a") as summary:
            summary.write("\n### DHI base-image policy\n\n")
            summary.write(
                f"Target: `{target}`. Findings: {len(findings)}. "
                f"Approved exceptions: {len(approved)}.\n"
            )
            if findings:
                summary.write(
                    "\n> [!WARNING]\n> **Not Docker Hardened Images.** "
                    "Please move to `dhi.io/...`:\n"
                )
                for finding in findings:
                    # Dockerfile text must not leave the code span.
                    shown = " ".join(finding.replace("`", "'").split())
                    summary.write(f"> - `{shown}`\n")
    if findings:
        for finding in findings:
            print(f"::warning::{escape_workflow_command('DHI: ' + finding)}")
        if target != "dev":
            raise WorkflowError(f"DHI base-image policy blocks publication to {target}")
    else:
        print("All Dockerfile image references use DHI or active approved exceptions")
    return {}
