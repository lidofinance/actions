#!/usr/bin/env python3
"""Verify GPG signatures on pull-request commits."""

import os
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from config import GITHUB_WEB_FLOW_PRIMARY_FINGERPRINTS, SIGNER_GROUPS_PROPERTY
from src.commands import VerificationError, resolve_commit, run_command
from src.github_actions import escape_command_value, escape_table_pipes, write_step_summary
from src.gpg import FINGERPRINT, parse_gpg_key_listing, parse_public_key_files
from src.paths import ACTION_DIRECTORY, GITHUB_WEB_FLOW_KEY_FILE, TEAM_KEYS_DIRECTORY
from src.properties import fetch_custom_property_values, parse_signer_groups


# GnuPG status codes that make a signature unacceptable, with the reason to show.
# Checked in this order; the first one present is reported.
BAD_GPG_STATUSES = {
    "EXPKEYSIG": "signing key has expired",
    "REVKEYSIG": "signing key is revoked",
    "EXPSIG": "signature has expired",
    "BADSIG": "bad signature: the commit does not match what was signed",
    "NO_PUBKEY": "signing key is not in trusted-gpg-keys",
    "ERRSIG": "signature could not be checked",
    "NODATA": "signature contains no valid OpenPGP data",
}
# Status codes whose first argument is the key ID of the signing key.
KEY_ID_STATUSES = ("ERRSIG", "NO_PUBKEY", "BADSIG", "EXPKEYSIG", "REVKEYSIG", "EXPSIG", "GOODSIG")
# Git verifies only the signature header of the repository's object format.
SIGNATURE_HEADER_FIELDS = {"sha1": "gpgsig", "sha256": "gpgsig-sha256"}
OPENPGP_ARMOR_HEADERS = ("-----BEGIN PGP SIGNATURE-----", "-----BEGIN PGP MESSAGE-----")
SUMMARY_TITLE = "## Verify commit signatures"

# Maps a fingerprint or long key ID (primary or subkey) to (primary fingerprint, key file).
KeyIndex = dict[str, tuple[str, str]]


@dataclass
class CommitResult:
    """The outcome for one commit, as shown in the log and the job summary."""

    commit: str
    key: str = ""  # primary fingerprint, or the key ID GnuPG reported for an unknown key
    key_file: str = ""  # relative to the action directory; empty for an unknown key
    problem: str = ""  # empty when the commit is verified


def load_signer_key_files(token: str) -> tuple[tuple[str, ...], list[Path]]:
    """Return the repository's signer groups and their public-key files."""
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    # Read the property on every run: the event payload is a snapshot that
    # re-runs reuse, so an admin's change there would not take effect.
    signer_groups = parse_signer_groups(
        fetch_custom_property_values(
            os.environ.get("GITHUB_API_URL", "https://api.github.com"),
            repository,
            token,
        ),
        SIGNER_GROUPS_PROPERTY,
        repository,
    )
    print(f"Signer groups from {SIGNER_GROUPS_PROPERTY!r}: {', '.join(signer_groups)}")

    files: list[Path] = []
    for group in signer_groups:
        group_directory = TEAM_KEYS_DIRECTORY / group
        if not group_directory.is_dir():
            raise VerificationError(f"configured signer group {group!r} has no public-key directory")
        files.extend(source for source in sorted(group_directory.glob("*.asc")) if source.is_file())
    if not files:
        raise VerificationError("the configured signer groups contain no ASCII-armored public keys")
    return signer_groups, files


def import_public_keys(files: list[Path], gpg_env: dict[str, str]) -> set[str]:
    """Import public-key files and return every primary fingerprint in the keyring."""
    for key_file in files:
        result = run_command(
            "gpg", "--batch", "--no-tty", "--no-options", "--no-autostart",
            "--no-auto-key-retrieve", "--no-auto-key-import", "--import", str(key_file),
            env=gpg_env,
            check=False,
        )
        if result.returncode:
            raise VerificationError(
                f"cannot import GPG public key {key_file.name}: {result.stderr.strip()}"
            )

    listing = run_command(
        "gpg", "--batch", "--no-options", "--with-colons", "--list-keys", env=gpg_env
    ).stdout
    return {
        primary.fingerprint
        for primary in parse_gpg_key_listing(Path("imported GPG public keys"), listing)
    }


def index_key_files(files: list[Path], *, skip_unreadable: bool = False) -> KeyIndex:
    """Index each key file's primary and subkey fingerprints and long key IDs."""
    index: KeyIndex = {}
    for source in files:
        try:
            primary_keys = parse_public_key_files([source])[source]
        except VerificationError:
            if skip_unreadable:
                continue
            raise
        key_file = source.relative_to(ACTION_DIRECTORY).as_posix()
        for primary in primary_keys:
            for key in (primary, *primary.subkeys):
                index[key.fingerprint] = (primary.fingerprint, key_file)
                index[key.fingerprint[-16:]] = (primary.fingerprint, key_file)
    return index


def introduced_commits(base_sha: str, head_sha: str) -> list[str]:
    """List the commits on head that are not on base, newest first."""
    merge_base = run_command("git", "merge-base", base_sha, head_sha, check=False)
    if merge_base.returncode:
        raise VerificationError(f"base {base_sha} and head {head_sha} have no merge base")
    return run_command(
        "git", "rev-list", "--topo-order", f"{merge_base.stdout.strip()}..{head_sha}"
    ).stdout.splitlines()


def check_github_merge(commit: str) -> str:
    """Describe why a GitHub web-flow signature is not acceptable, or return ""."""
    parents = run_command("git", "show", "-s", "--format=%P", commit).stdout.split()
    if len(parents) != 2:
        return "GitHub-signed commit is not a two-parent merge"
    expected = run_command(
        "git", "merge-tree", "--write-tree", "--no-messages", *parents, check=False
    )
    if expected.returncode:
        return "GitHub-signed merge is not reproducible as a clean merge"
    actual_tree = run_command("git", "show", "-s", "--format=%T", commit).stdout.strip()
    if expected.stdout.strip() != actual_tree:
        return "GitHub-signed merge tree contains changes beyond the clean parent merge"
    return ""


def signature_header_field() -> str:
    """Return the commit header field that Git verifies in this repository's object format."""
    object_format = run_command("git", "rev-parse", "--show-object-format").stdout.strip()
    if object_format not in SIGNATURE_HEADER_FIELDS:
        raise VerificationError(f"unsupported Git object format {object_format!r}")
    return SIGNATURE_HEADER_FIELDS[object_format]


def unsupported_signature(commit: str, field: str) -> str:
    """Explain why a commit has no OpenPGP signature to check, or return "" when it has one."""
    # Names and the message may use any encoding; the signature armor is ASCII.
    commit_object = run_command("git", "cat-file", "commit", commit, errors="replace").stdout
    # Split lines only at "\n", as Git does: str.splitlines() also splits at
    # characters such as U+2028, and text-mode pipes at "\r" (run_command reads
    # bytes), either of which would let a header value start a line.
    header = commit_object.split("\n\n", 1)[0].split("\n")
    signature = next((line for line in header if line.startswith(f"{field} ")), None)
    if signature is None:
        return "commit is not signed"
    # Only OpenPGP signatures may reach GnuPG status parsing: gpgsm prints status
    # lines for X.509 signatures too, and Git echoes a signature of unknown format
    # in its error, where planted "[GNUPG:]" lines would read as status lines.
    armor = signature.split(" ", 1)[1]
    if armor.startswith("-----BEGIN SSH SIGNATURE-----"):
        return "signed with an SSH key; only GPG signatures are accepted"
    if armor.startswith("-----BEGIN SIGNED MESSAGE-----"):
        return "signed with an X.509 certificate; only GPG signatures are accepted"
    if not armor.startswith(OPENPGP_ARMOR_HEADERS):
        return "signature is not an OpenPGP signature"
    return ""


def signing_key(statuses: list[list[str]]) -> str:
    """Return the most precise signing-key identifier GnuPG reported, or ""."""
    for code, *args in statuses:
        if code == "VALIDSIG" and args:
            return args[-1]  # primary-key fingerprint
    for code, *args in statuses:
        if code == "ERRSIG" and len(args) >= 7 and FINGERPRINT.fullmatch(args[6]):
            return args[6]  # issuer fingerprint, when the signature carries one
    for code, *args in statuses:
        if code in KEY_ID_STATUSES and args:
            return args[0]  # long key ID
    return ""


def verify_commit_signature(
    commit: str,
    gpg_env: dict[str, str],
    allowed_primary_keys: set[str],
    key_index: KeyIndex,
    signer_groups: tuple[str, ...],
    signature_field: str,
) -> CommitResult:
    """Verify one commit and describe its signing key and any problem."""
    if problem := unsupported_signature(commit, signature_field):
        return CommitResult(commit, problem=problem)
    completed = run_command("git", "verify-commit", "--raw", commit, env=gpg_env, check=False)
    statuses = [
        line.split()[1:]
        for line in (completed.stdout + completed.stderr).split("\n")
        if line.startswith("[GNUPG:] ") and len(line.split()) > 1
    ]
    key = signing_key(statuses)
    primary, key_file = key_index.get(key, (key, ""))
    result = CommitResult(commit, primary, key_file)
    not_allowed = f"signing key is not in an allowed signer group (allowed: {', '.join(signer_groups)})"

    codes = {status[0] for status in statuses}
    if bad := next((code for code in BAD_GPG_STATUSES if code in codes), None):
        # Other groups' keys are not imported, so GnuPG reports them as NO_PUBKEY;
        # a key file tells them apart from unknown keys.
        result.problem = not_allowed if bad == "NO_PUBKEY" and key_file else BAD_GPG_STATUSES[bad]
    elif completed.returncode:
        result.problem = "signature could not be verified"
    elif sum(status[0] == "VALIDSIG" for status in statuses) != 1:
        result.problem = "GPG did not report exactly one valid signature"
    elif primary in GITHUB_WEB_FLOW_PRIMARY_FINGERPRINTS:
        result.problem = check_github_merge(commit)
    elif primary not in allowed_primary_keys:
        result.problem = not_allowed
    return result


def error_command(message: str) -> str:
    """Format a message as an error annotation that cannot spill onto other log lines."""
    return f"::error::{escape_command_value(message)}"


def markdown_cell(text: str) -> str:
    """Show a value as inline code in a Markdown table cell, or a dash when empty."""
    return f"`{escape_table_pipes(text).replace('`', '')}`" if text else "—"


def commit_link(commit: str) -> str:
    """Link a commit to its page on GitHub when the run's repository is known."""
    server = os.environ.get("GITHUB_SERVER_URL")
    repository = os.environ.get("GITHUB_REPOSITORY")
    if not server or not repository:
        return markdown_cell(commit[:12])
    return f"[{markdown_cell(commit[:12])}]({server}/{repository}/commit/{commit})"


def summary_table(results: list[CommitResult], signer_groups: tuple[str, ...]) -> str:
    """Render every commit as a table row, failed commits first."""
    failed = sum(bool(result.problem) for result in results)
    lines = [
        SUMMARY_TITLE,
        "",
        f"❌ {failed} of {len(results)} commit(s) failed verification."
        if failed
        else f"✅ All {len(results)} commit(s) verified.",
        "",
        f"Allowed signer groups: {', '.join(markdown_cell(group) for group in signer_groups)}",
        "",
        "| | Commit | Signing key | Key file | Problem |",
        "|---|---|---|---|---|",
    ]
    for result in sorted(results, key=lambda result: not result.problem):
        lines.append(
            f"| {'❌' if result.problem else '✅'} | {commit_link(result.commit)} "
            f"| {markdown_cell(result.key)} | {markdown_cell(result.key_file)} "
            f"| {escape_table_pipes(result.problem)} |"
        )
    return "\n".join(lines) + "\n\n"


def main() -> None:
    """Verify every commit the pull request introduces against the configured signers."""
    # Remove the token from the environment so no git or gpg subprocess inherits it.
    token = os.environ.pop("GITHUB_TOKEN", "")
    event = os.environ.get("GITHUB_EVENT_NAME")
    # Merge-queue commits are created by GitHub, not by a trusted signer.
    if event == "merge_group":
        raise VerificationError(
            f"the {event} event is not supported; "
            "commit signatures are verified only on pull requests"
        )
    base_sha = resolve_commit("BASE_SHA")
    head_sha = resolve_commit("HEAD_SHA")
    signer_groups, public_key_files = load_signer_key_files(token)

    with tempfile.TemporaryDirectory(prefix="commit-signature-verification-") as temporary:
        gpg_home = Path(temporary) / "gnupg"
        gpg_home.mkdir(mode=0o700)
        gpg_env = os.environ | {"GNUPGHOME": str(gpg_home)}

        allowed_primary_keys = import_public_keys(public_key_files, gpg_env)
        if allowed_primary_keys & GITHUB_WEB_FLOW_PRIMARY_FINGERPRINTS:
            raise VerificationError(
                "GitHub web-flow keys must not be configured as contributor signers"
            )
        all_primary_keys = import_public_keys([GITHUB_WEB_FLOW_KEY_FILE], gpg_env)
        if all_primary_keys != allowed_primary_keys | GITHUB_WEB_FLOW_PRIMARY_FINGERPRINTS:
            raise VerificationError(
                f"{GITHUB_WEB_FLOW_KEY_FILE}: GitHub web-flow key fingerprints do not match the pinned policy"
            )
        # Keys of other groups are only used to name the signer of a rejected commit.
        other_key_files = sorted(
            set(TEAM_KEYS_DIRECTORY.glob("*/*.asc")) - set(public_key_files)
        )
        key_index = index_key_files(other_key_files, skip_unreadable=True) | index_key_files(
            [*public_key_files, GITHUB_WEB_FLOW_KEY_FILE]
        )

        commits = introduced_commits(base_sha, head_sha)
        if not commits:
            print("No commits introduced by this range.")
            write_step_summary(f"{SUMMARY_TITLE}\n\nNo commits introduced by this pull request.\n\n")
            return

        signature_field = signature_header_field()
        results: list[CommitResult] = []
        for commit in commits:
            result = verify_commit_signature(
                commit, gpg_env, allowed_primary_keys, key_index, signer_groups, signature_field
            )
            results.append(result)
            if result.problem:
                print(error_command(f"{commit}  {result.key or '-'}  {result.key_file or '-'}  {result.problem}"))
            else:
                print(f"{commit}  {result.key}  {result.key_file}")

    write_step_summary(summary_table(results, signer_groups))
    failed = sum(bool(result.problem) for result in results)
    if failed:
        print(error_command(f"{failed} of {len(commits)} PR commit(s) violate the signer policy"), file=sys.stderr)
        raise SystemExit(1)
    print(f"Verified {len(commits)} PR commit(s).")


if __name__ == "__main__":
    try:
        main()
    except VerificationError as error:
        print(error_command(str(error)), file=sys.stderr)
        write_step_summary(f"{SUMMARY_TITLE}\n\n❌ {error}\n\n")
        raise SystemExit(1)
