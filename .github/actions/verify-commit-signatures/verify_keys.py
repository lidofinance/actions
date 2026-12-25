#!/usr/bin/env python3
"""Validate the lifecycle policy of trusted OpenPGP public-key exports."""

import os
import re
import secrets
import tempfile
import time
from dataclasses import dataclass, replace
from pathlib import Path

from src.commands import VerificationError, resolve_commit, run_command
from src.github_actions import escape_command_value, escape_table_pipes, write_step_summary
from src.gpg import (
    Key,
    PrimaryKey,
    Subkey,
    find_public_key_files,
    parse_public_key_files,
)
from src.paths import TEAM_KEYS_DIRECTORY


DAY_SECONDS = 24 * 60 * 60
# Accepted public-key algorithms (OpenPGP algorithm IDs, as GnuPG lists them).
RSA_ALGORITHMS = {1, 3}  # RSA, RSA sign-only
ECDSA_ALGORITHM = 19
EDDSA_ALGORITHM = 22
MIN_RSA_BITS = 2048
NIST_CURVES = {"nistp256", "nistp384", "nistp521"}
ACCEPTED_ALGORITHMS = "EdDSA, RSA with at least 2048 bits, or ECDSA on NIST P-256/P-384/P-521"
MAX_SIGNING_SUBKEY_LIFETIME_YEARS = 5
MAX_SIGNING_SUBKEY_LIFETIME_SECONDS = MAX_SIGNING_SUBKEY_LIFETIME_YEARS * 366 * DAY_SECONDS
MAX_ACTIVE_SIGNING_SUBKEYS = 4
ROTATION_WINDOW_SECONDS = 30 * DAY_SECONDS
EXPIRY_WARNING_DAYS = (14, 30, 60)
UNUSABLE_VALIDITIES = {"d", "e", "i", "r"}
# Keys introduced by a pull request must use only addresses at this domain.
ALLOWED_EMAIL_DOMAIN = "lido.fi"
# KEY_POLICY_MODE: "pull_request" blocks only on problems a pull request
# introduces; "audit" (the manual audit job) reports every current problem as an error.
KEY_POLICY_MODES = {"pull_request", "audit"}
# UIDs are free text; replaced in the report so they cannot break its table.
CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f]")
UID_EMAIL = re.compile(r"<([^<>\s]+@[^<>\s]+)>\s*$|^([^<>\s]+@[^<>\s]+)$")


@dataclass(frozen=True)
class Finding:
    """One error or warning emitted by the public-key policy."""

    level: str
    message: str
    identity: str = ""  # the key export the finding is about, as <group>/<member>


@dataclass
class ContributorKeyFile:
    """The parsed current state of one contributor's public-key export."""

    identity: str
    keys: dict[str, PrimaryKey]
    shared_uids: set[str]
    active_subkeys: list[Subkey]


KeySnapshot = dict[str, ContributorKeyFile]


def key_identity(relative_path: str) -> str:
    """Name a key file by its path below the key root without ".asc": <group>/<member>."""
    return relative_path.removesuffix(".asc")


def is_active(key: Key, now: int) -> bool:
    """Report whether a key is neither retired nor expired."""
    return key.validity not in UNUSABLE_VALIDITIES and (key.expires is None or key.expires > now)


def index_signing_subkeys(entry: ContributorKeyFile) -> dict[str, Subkey]:
    """Index every signing subkey in one contributor export by fingerprint."""
    return {
        subkey.fingerprint: subkey
        for primary in entry.keys.values()
        for subkey in primary.subkeys
        if subkey.can_sign
    }


def active_signing_subkeys(entry: ContributorKeyFile) -> list[Subkey]:
    return [subkey for subkey in entry.active_subkeys if subkey.can_sign]


def format_utc_date(timestamp: int | None) -> str:
    """Render an optional Unix timestamp as a stable UTC date."""
    if timestamp is None:
        return "never"
    return time.strftime("%Y-%m-%d", time.gmtime(timestamp))


def algorithm_problem(key: Key) -> str | None:
    """Describe why a key's algorithm is not accepted, or return None if it is."""
    if key.algorithm == EDDSA_ALGORITHM:
        return None
    if key.algorithm in RSA_ALGORITHMS:
        if key.bits is not None and key.bits >= MIN_RSA_BITS:
            return None
        return f"RSA with {key.bits or 'unknown'} bits"
    if key.algorithm == ECDSA_ALGORITHM:
        if key.curve in NIST_CURVES:
            return None
        return f"ECDSA on curve {key.curve or 'unknown'}"
    return f"algorithm {key.algorithm or 'unknown'}"


def uid_email(uid: str) -> str | None:
    """Return the email address of a UID such as 'Name <user@example.org>'."""
    match = UID_EMAIL.search(uid.strip())
    return (match.group(1) or match.group(2)) if match else None


def check_introduced_key(identity: str, primary: PrimaryKey, now: int) -> list[Finding]:
    """Apply the stricter policy for a primary key that the pull request introduces."""
    findings: list[Finding] = []
    for uid in sorted(primary.uids - primary.revoked_uids):
        email = uid_email(uid)
        if email is None or email.rsplit("@", 1)[1].lower() != ALLOWED_EMAIL_DOMAIN:
            findings.append(Finding(
                "error",
                f"{identity}: new primary key {primary.fingerprint} has UID {uid!r}; "
                f"keys added in a pull request may only use @{ALLOWED_EMAIL_DOMAIN} addresses",
            ))
    usable = primary.validity not in UNUSABLE_VALIDITIES and any(
        subkey.can_sign and is_active(subkey, now) for subkey in primary.subkeys
    )
    if not usable:
        findings.append(Finding(
            "error",
            f"{identity}: new primary key {primary.fingerprint} is expired, revoked, "
            "or has no active signing subkey",
        ))
    return findings


def check_primary_keys(entry: ContributorKeyFile) -> list[Finding]:
    """Check the UIDs, expiry, and capabilities of an export's primary keys."""
    identity = entry.identity
    findings: list[Finding] = []
    if not entry.shared_uids:
        findings.append(Finding(
            "error",
            f"{identity}: all primary keys in one contributor export must share a name/email UID",
        ))
    for primary in entry.keys.values():
        if primary.expires is not None:
            findings.append(Finding(
                "error",
                f"{identity}: primary key {primary.fingerprint} must not have an expiration",
            ))
        if primary.can_sign:
            findings.append(Finding(
                "warning",
                f"{identity}: primary key {primary.fingerprint} has signing capability; keep it offline",
            ))
        if primary.validity in UNUSABLE_VALIDITIES:
            findings.append(Finding(
                "warning",
                f"{identity}: primary key {primary.fingerprint} is retired "
                f"({primary.validity or 'unknown status'})",
            ))
    return findings


def check_signing_subkey_lifetime(identity: str, subkey: Subkey, now: int) -> Finding | None:
    """Check that an active signing subkey has a valid expiry within the lifetime limit."""
    if subkey.expires is None:
        return Finding("error", f"{identity}: signing subkey {subkey.fingerprint} has no expiration")
    if subkey.created is None or subkey.expires <= subkey.created:
        return Finding(
            "error",
            f"{identity}: signing subkey {subkey.fingerprint} has an invalid expiration",
        )
    # Measure from now, not from creation: extending a subkey's expiry by up
    # to the limit at a time is the expected rotation practice.
    if subkey.expires - now > MAX_SIGNING_SUBKEY_LIFETIME_SECONDS:
        return Finding(
            "error",
            f"{identity}: signing subkey {subkey.fingerprint} is valid for more than "
            f"{MAX_SIGNING_SUBKEY_LIFETIME_YEARS} years from now (expires {format_utc_date(subkey.expires)})",
        )
    return None


def check_signing_subkey_expiry_soon(identity: str, subkey: Subkey, now: int) -> Finding | None:
    """Warn when an active signing subkey expires within one of the warning thresholds."""
    if subkey.expires is None:
        return None
    for days in EXPIRY_WARNING_DAYS:
        if subkey.expires - now <= days * DAY_SECONDS:
            return Finding(
                "warning",
                f"{identity}: signing subkey {subkey.fingerprint} expires within {days} days",
            )
    return None


def check_subkey_counts(
    entry: ContributorKeyFile, active: list[Subkey], now: int, has_introduced: bool, strict: bool
) -> list[Finding]:
    """Check the number of active signing subkeys, including rotations."""
    identity = entry.identity
    findings: list[Finding] = []
    if not active and strict:
        findings.append(Finding("error", f"{identity}: has no active signing subkey"))
    elif not active and not has_introduced:
        # A new key without one is already an error from check_introduced_key.
        findings.append(Finding(
            "warning",
            f"{identity}: has no active signing subkey "
            "(added before this pull request, so it does not block; renew or remove it)",
        ))

    if len(active) > MAX_ACTIVE_SIGNING_SUBKEYS:
        findings.append(Finding(
            "error",
            f"{identity}: has {len(active)} active signing subkeys "
            f"(maximum is {MAX_ACTIVE_SIGNING_SUBKEYS})",
        ))
    elif len(active) > 2:
        long_lived = [
            subkey
            for subkey in active
            if subkey.expires is None or subkey.expires > now + ROTATION_WINDOW_SECONDS
        ]
        if len(long_lived) > 2:
            findings.append(Finding(
                "error",
                f"{identity}: rotation has more than two active signing subkeys beyond 30 days",
            ))
        else:
            findings.append(Finding(
                "warning",
                f"{identity}: rotation in progress with {len(active)} active signing subkeys",
            ))
    return findings


def check_recommended_subkey_counts(entry: ContributorKeyFile, active: list[Subkey]) -> list[Finding]:
    """Warn when an export does not have the recommended two signing and two encryption subkeys."""
    encryption_subkeys = [subkey for subkey in entry.active_subkeys if subkey.can_encrypt]
    return [
        Finding(
            "warning",
            f"{entry.identity}: has {count} active {kind} subkey(s); "
            "the GPG signing guide recommends exactly two",
        )
        for kind, count in (("signing", len(active)), ("encryption", len(encryption_subkeys)))
        if count != 2
    ]


def check_algorithms(entry: ContributorKeyFile, active: list[Subkey]) -> list[Finding]:
    """Check that primary keys and active signing subkeys use accepted algorithms."""
    findings: list[Finding] = []
    for kind, key in [
        *(("primary key", primary) for primary in entry.keys.values()),
        *(("signing subkey", subkey) for subkey in active),
    ]:
        problem = algorithm_problem(key)
        if problem is not None:
            findings.append(Finding(
                "error",
                f"{entry.identity}: {kind} {key.fingerprint} uses {problem}; "
                f"accepted: {ACCEPTED_ALGORITHMS}",
            ))
    return findings


def check_current_key_file(
    entry: ContributorKeyFile, now: int, introduced: set[str], strict: bool = False
) -> list[Finding]:
    """Apply current-state policy to one contributor's public-key export.

    introduced holds the primary-key fingerprints this pull request adds. Only
    those keys must be usable and use @lido.fi addresses; keys added earlier
    that have since expired produce warnings, so they never block a pull
    request, including one that renews them. With strict (audit mode), an
    export with no active signing subkey is always an error.
    """
    # Expiry rules apply only to subkeys that can still sign: a revoked or
    # expired subkey is harmless, and must stay in the export so the
    # verifier keeps seeing its revocation.
    active = active_signing_subkeys(entry)
    introduced = introduced & entry.keys.keys()
    findings: list[Finding] = []
    for fingerprint in sorted(introduced):
        findings.extend(check_introduced_key(entry.identity, entry.keys[fingerprint], now))
    findings.extend(check_primary_keys(entry))
    lifetime = [check_signing_subkey_lifetime(entry.identity, subkey, now) for subkey in active]
    findings.extend(finding for finding in lifetime if finding)
    findings.extend(check_subkey_counts(entry, active, now, bool(introduced), strict))
    expiring = [check_signing_subkey_expiry_soon(entry.identity, subkey, now) for subkey in active]
    findings.extend(finding for finding in expiring if finding)
    findings.extend(check_recommended_subkey_counts(entry, active))
    findings.extend(check_algorithms(entry, active))
    return findings


def describe_primary_key_changes(
    identity: str, old: ContributorKeyFile, new: ContributorKeyFile
) -> list[Finding]:
    """Describe primary-key additions and removals, and UID changes."""
    findings: list[Finding] = []
    if not (old.shared_uids & new.shared_uids):
        findings.append(Finding(
            "error",
            f"{identity}: primary-key change does not preserve a common name/email UID "
            "with the base export",
        ))
    elif old.shared_uids != new.shared_uids:
        findings.append(Finding("warning", f"{identity}: shared name/email UID set changed"))

    for fingerprint in sorted(new.keys.keys() - old.keys.keys()):
        findings.append(Finding(
            "warning",
            f"{identity}: primary key added: {fingerprint} "
            "(master-key rotation requires SecOps review)",
        ))
    for fingerprint in sorted(old.keys.keys() - new.keys.keys()):
        findings.append(Finding("warning", f"{identity}: primary key removed: {fingerprint}"))
    for fingerprint in sorted(old.keys.keys() & new.keys.keys()):
        old_uids = old.keys[fingerprint].uids
        new_uids = new.keys[fingerprint].uids
        for uid in sorted(new_uids - old_uids):
            findings.append(Finding(
                "warning", f"{identity}: UID added to primary key {fingerprint}: {uid!r}"
            ))
        for uid in sorted(old_uids - new_uids):
            findings.append(Finding(
                "warning", f"{identity}: UID removed from primary key {fingerprint}: {uid!r}"
            ))
    return findings


def describe_signing_subkey_changes(
    identity: str, old: ContributorKeyFile, new: ContributorKeyFile
) -> list[Finding]:
    """Describe signing-subkey additions, removals, and expiry or status changes."""
    findings: list[Finding] = []
    old_subkeys = index_signing_subkeys(old)
    new_subkeys = index_signing_subkeys(new)
    for fingerprint in sorted(new_subkeys.keys() - old_subkeys.keys()):
        findings.append(Finding(
            "warning",
            f"{identity}: signing subkey added: {fingerprint} "
            f"(expires {format_utc_date(new_subkeys[fingerprint].expires)})",
        ))
    for fingerprint in sorted(old_subkeys.keys() - new_subkeys.keys()):
        findings.append(Finding("warning", f"{identity}: signing subkey removed: {fingerprint}"))
    for fingerprint in sorted(old_subkeys.keys() & new_subkeys.keys()):
        old_subkey = old_subkeys[fingerprint]
        new_subkey = new_subkeys[fingerprint]
        if old_subkey.expires != new_subkey.expires:
            findings.append(Finding(
                "warning",
                f"{identity}: signing subkey {fingerprint} expiration changed from "
                f"{format_utc_date(old_subkey.expires)} to "
                f"{format_utc_date(new_subkey.expires)}",
            ))
        if old_subkey.validity != new_subkey.validity:
            findings.append(Finding(
                "warning",
                f"{identity}: signing subkey {fingerprint} status changed from "
                f"{old_subkey.validity or 'unknown'} to "
                f"{new_subkey.validity or 'unknown'}",
            ))
    return findings


def check_key_lifecycle_changes(before: KeySnapshot, after: KeySnapshot) -> list[Finding]:
    """Describe how each base export changed: removal, rotations, and UID or expiry changes."""
    findings: list[Finding] = []
    for identity in sorted(before):
        new = after.get(identity)
        if new is None:
            changes = [Finding("warning", f"{identity}: contributor export removed")]
        else:
            changes = [
                *describe_primary_key_changes(identity, before[identity], new),
                *describe_signing_subkey_changes(identity, before[identity], new),
            ]
        findings.extend(replace(finding, identity=identity) for finding in changes)
    return findings


def build_key_snapshot(key_root: Path, now: int) -> KeySnapshot:
    """Parse current exports and build a snapshot for policy comparison."""
    parsed_key_files = parse_public_key_files(find_public_key_files(key_root))
    sources_by_fingerprint: dict[str, Path] = {}
    entries: KeySnapshot = {}

    for source, primary_keys in parsed_key_files.items():
        for primary in primary_keys:
            previous_source = sources_by_fingerprint.setdefault(primary.fingerprint, source)
            if previous_source != source:
                raise VerificationError(
                    f"primary key {primary.fingerprint} is exported by both "
                    f"{previous_source} and {source}",
                    previous_source,
                    source,
                )

        identity = key_identity(source.relative_to(key_root).as_posix())
        entries[identity] = ContributorKeyFile(
            identity=identity,
            keys={primary.fingerprint: primary for primary in primary_keys},
            shared_uids=set.intersection(*(primary.uids for primary in primary_keys)),
            active_subkeys=[
                subkey
                for primary in primary_keys
                if primary.validity not in UNUSABLE_VALIDITIES
                for subkey in primary.subkeys
                if is_active(subkey, now)
            ],
        )
    return entries


def repository_path(key_root: Path) -> str:
    """Return key_root relative to the root of the Git repository that contains it."""
    repository_root = Path(
        run_command("git", "rev-parse", "--show-toplevel").stdout.strip()
    ).resolve()
    try:
        return key_root.resolve().relative_to(repository_root).as_posix()
    except ValueError as error:
        raise VerificationError(
            f"key root {key_root} is outside Git repository {repository_root}"
        ) from error


def materialize_base_key_root(base_sha: str, relative_root: str, destination: Path) -> None:
    """Write the key tree at relative_root, as of the base commit, to destination."""
    listing = run_command(
        "git", "ls-tree", "-r", "--name-only", "-z", base_sha, "--", relative_root
    ).stdout
    files = [source for source in listing.split("\0") if source]
    if not files:
        raise VerificationError(
            f"base commit {base_sha} has no public keys under {relative_root}; "
            "key changes can only be checked against a base that already uses this layout"
        )
    for source in files:
        target = destination / Path(source).relative_to(relative_root)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            run_command("git", "show", f"{base_sha}:{source}").stdout,
            encoding="utf-8",
        )


def changed_key_files(base_sha: str, relative_root: str) -> set[str]:
    """Return the identities (<group>/<member>) of the key files the pull request added or changed.

    The diff starts where the branch left the base, so changes that reached the
    base branch later are not attributed to the pull request. These identities
    only place annotations: if Git cannot compute them, no file counts as changed.
    """
    # Unlike "git diff --merge-base", "git merge-base" picks one best common
    # ancestor when criss-cross merges leave several.
    merge_base = run_command("git", "merge-base", base_sha, "HEAD", check=False)
    if merge_base.returncode:
        return set()
    diff = run_command(
        "git", "diff", "--name-only", "--no-renames", "--diff-filter=d", "-z",
        merge_base.stdout.strip(), "--", relative_root,
        check=False,
    )
    if diff.returncode:
        return set()
    prefix = f"{relative_root}/"
    return {
        key_identity(path.removeprefix(prefix))
        for path in diff.stdout.split("\0")
        if path.startswith(prefix) and path.endswith(".asc")
    }


def collect_policy_findings(
    before: KeySnapshot, after: KeySnapshot, now: int, strict: bool = False
) -> list[Finding]:
    """Check every current export and describe changes since the base.

    Only problems a pull request introduces block it. An error that the same
    contributor export already had at the base commit is reported as a warning,
    so existing problems never block unrelated pull requests. A changed or new
    problem (for example a different count or expiry date) still blocks.
    With strict (audit mode), every current problem stays an error.
    """
    previous = {fingerprint for entry in before.values() for fingerprint in entry.keys}
    findings: list[Finding] = []
    for identity, entry in after.items():
        existing_errors: set[str] = set()
        if not strict and identity in before:
            existing_errors = {
                finding.message
                for finding in check_current_key_file(before[identity], now, set())
                if finding.level == "error"
            }
        for finding in check_current_key_file(entry, now, set(entry.keys) - previous, strict):
            if finding.level == "error" and finding.message in existing_errors:
                finding = replace(
                    finding,
                    level="warning",
                    message=f"{finding.message} (already present before this pull request, so it does not block)",
                )
            findings.append(replace(finding, identity=identity))
    findings.extend(check_key_lifecycle_changes(before, after))
    return findings


def annotation(finding: Finding, path: str | None) -> str:
    """Format a finding as a GitHub workflow command, attached to its key file when given."""
    location = f" file={escape_command_value(path, is_property=True)},line=1" if path else ""
    return f"::{finding.level}{location}::{escape_command_value(finding.message)}"


def render_report(snapshot: KeySnapshot, findings: list[Finding]) -> str:
    """Render the current key state and findings as a PR-friendly report."""
    lines = [
        "## Verify keys",
        "",
        "| Contributor export | Shared name/email UID | Primary keys | Active signing subkeys | Next expiry |",
        "| --- | --- | ---: | ---: | --- |",
    ]
    for identity, entry in sorted(snapshot.items()):
        signing_subkeys = active_signing_subkeys(entry)
        next_expiry = min(
            (subkey.expires for subkey in signing_subkeys if subkey.expires is not None),
            default=None,
        )
        shared_uid = CONTROL_CHARACTERS.sub(" ", escape_table_pipes(", ".join(sorted(entry.shared_uids)) or "—"))
        lines.append(
            f"| {identity} | {shared_uid} | {len(entry.keys)} | "
            f"{len(signing_subkeys)} | {format_utc_date(next_expiry)} |"
        )
    for level, title in (("error", "Errors"), ("warning", "Review warnings")):
        selected = [finding.message for finding in findings if finding.level == level]
        if selected:
            lines.extend(["", f"### {title}", ""])
            lines.extend(f"- {message}" for message in selected)
    if not findings:
        lines.extend(["", "No key changes or findings."])
    return "\n".join(lines) + "\n"


def main() -> int:
    """Check the keys at KEY_ROOT against policy and BASE_SHA; report them, then annotate findings."""
    # An empty KEY_ROOT would resolve to the working directory; use the default.
    key_root = Path(os.environ.get("KEY_ROOT") or TEAM_KEYS_DIRECTORY).resolve()
    relative_root = ""
    changed: set[str] = set()
    try:
        mode = os.environ.get("KEY_POLICY_MODE") or "pull_request"
        if mode not in KEY_POLICY_MODES:
            raise VerificationError(
                f"KEY_POLICY_MODE must be one of {', '.join(sorted(KEY_POLICY_MODES))}: {mode!r}"
            )
        base_sha = resolve_commit("BASE_SHA")
        relative_root = repository_path(key_root)
        changed = changed_key_files(base_sha, relative_root)
        now = int(time.time())
        current = build_key_snapshot(key_root, now)
        with tempfile.TemporaryDirectory(prefix="gpg-key-policy-base-") as temporary:
            base_root = Path(temporary) / "teams"
            materialize_base_key_root(base_sha, relative_root, base_root)
            before = build_key_snapshot(base_root, now)
        findings = collect_policy_findings(before, current, now, strict=mode == "audit")
        content = render_report(current, findings)
    except VerificationError as error:
        # An error about a key file the pull request changed is annotated on that file.
        identities = [
            key_identity(source.relative_to(key_root).as_posix())
            for source in error.sources
            if source.is_relative_to(key_root)
        ]
        identity = next((identity for identity in identities if identity in changed), "")
        findings = [Finding("error", str(error), identity)]
        content = "## Verify keys\n\n### Errors\n\n- " + str(error) + "\n"

    write_step_summary(content)
    # GitHub also runs legacy "##[command]" text found anywhere in a log line,
    # and the report quotes UIDs, so it is printed with commands stopped.
    token = secrets.token_hex(16)
    print(f"::stop-commands::{token}")
    print(content, end="")
    print(f"::{token}::")
    # Annotations on key files the pull request added or changed come first:
    # GitHub shows only the first 10 warnings and 10 errors of a step.
    for finding in sorted(findings, key=lambda finding: finding.identity not in changed):
        path = f"{relative_root}/{finding.identity}.asc" if finding.identity in changed else None
        print(annotation(finding, path))
    return 1 if any(finding.level == "error" for finding in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
