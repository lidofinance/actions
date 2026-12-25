#!/usr/bin/env python3
"""Unit tests for GPG public-key policy parsing and rotation limits."""

from __future__ import annotations

import io
import os
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import verify_keys as policy
from src import gpg
from src import commands
from src.commands import VerificationError


def fixture_git_arguments(*args: str) -> list[str]:
    """Git arguments that create unsigned fixture commits, whatever the user's Git configuration."""
    return [
        "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
        "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false",
        *args,
    ]


def commit_arguments(message: str) -> list[str]:
    """Git arguments for an unsigned fixture commit."""
    return fixture_git_arguments("commit", "-qm", message)


class VerifyKeysTest(unittest.TestCase):
    def build_primary_key(self, *subkeys: object) -> object:
        """Build a valid fixture primary key for one contributor export."""
        return gpg.PrimaryKey(
            fingerprint="A" * 40,
            algorithm=22,
            validity="u",
            created=1,
            expires=None,
            capabilities="c",
            uids={"Alice Example <alice@lido.fi>"},
            subkeys=list(subkeys),
        )

    def build_signing_subkey(self, fingerprint: str, created: int, expires: int) -> object:
        """Build a valid fixture signing subkey with a chosen lifetime."""
        return gpg.Subkey(
            fingerprint=fingerprint,
            algorithm=22,
            validity="u",
            created=created,
            expires=expires,
            capabilities="s",
        )

    def build_entry(self, identity: str, primary: gpg.PrimaryKey) -> policy.ContributorKeyFile:
        """Build a snapshot entry from one primary key."""
        return policy.ContributorKeyFile(
            identity=identity,
            keys={primary.fingerprint: primary},
            shared_uids=set(primary.uids),
            active_subkeys=list(primary.subkeys),
        )

    def write_key_export_fixture(self, root: Path) -> Path:
        """Create a minimal configured signer-group fixture."""
        (root / "secops").mkdir()
        source = root / "secops" / "alice.asc"
        source.write_text("public key fixture", encoding="utf-8")
        return source

    def enter_git_repository(self) -> Path:
        """Create a one-commit Git repository without keys and make it the working directory."""
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        repository = Path(temporary.name)
        (repository / "README").write_text("no keys\n", encoding="utf-8")
        for args in (["init", "-q"], ["add", "README"], commit_arguments("base")):
            subprocess.run(["git", *args], cwd=repository, check=True, capture_output=True)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(repository)
        return repository

    @unittest.skipUnless(shutil.which("git"), "git is required")
    def test_resolve_commit(self) -> None:
        """Require the variable and resolve it to a full commit SHA."""
        self.enter_git_repository()
        head = commands.run_command("git", "rev-parse", "HEAD").stdout.strip()
        with patch.dict(os.environ, {"BASE_SHA": "HEAD"}):
            self.assertEqual(commands.resolve_commit("BASE_SHA"), head)
        for value, error in (("", "BASE_SHA is required"), ("no-such-ref", "rev-parse")):
            with self.subTest(value=value), patch.dict(os.environ, {"BASE_SHA": value}):
                with self.assertRaisesRegex(VerificationError, error):
                    commands.resolve_commit("BASE_SHA")

    @unittest.skipUnless(shutil.which("git"), "git is required")
    def test_base_without_keys_is_rejected(self) -> None:
        """Fail closed when the base commit has no keys to compare against."""
        self.enter_git_repository()
        with tempfile.TemporaryDirectory() as destination:
            with self.assertRaisesRegex(VerificationError, "has no public keys under keys/teams"):
                policy.materialize_base_key_root("HEAD", "keys/teams", Path(destination))

    @unittest.skipUnless(shutil.which("git"), "git is required")
    def test_base_key_root_with_non_ascii_path(self) -> None:
        """Copy base files whose names Git would quote in its default output."""
        repository = self.enter_git_repository()
        (repository / "keys" / "teams" / "devops").mkdir(parents=True)
        (repository / "keys" / "teams" / "devops" / "andré.asc").write_text("fixture\n", encoding="utf-8")
        subprocess.run(["git", "add", "keys"], check=True, capture_output=True)
        subprocess.run(["git", *commit_arguments("non-ASCII key file")], check=True, capture_output=True)
        with tempfile.TemporaryDirectory() as destination:
            policy.materialize_base_key_root("HEAD", "keys/teams", Path(destination))
            self.assertEqual((Path(destination) / "devops" / "andré.asc").read_text(encoding="utf-8"), "fixture\n")

    def test_annotation_escapes_command_values(self) -> None:
        """Keep finding text and file paths from ending a workflow command or starting another."""
        finding = policy.Finding("error", "100% bad\r\n::warning::injected")
        self.assertEqual(
            policy.annotation(finding, "keys/a:b,c.asc"),
            "::error file=keys/a%3Ab%2Cc.asc,line=1::100%25 bad%0D%0A::warning::injected",
        )
        self.assertEqual(policy.annotation(finding, None), "::error::100%25 bad%0D%0A::warning::injected")

    def enter_key_repository(self) -> None:
        """Enter a fixture Git repository and create a GnuPG home for fixture keys."""
        self.repository = self.enter_git_repository()
        self.gnupg = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.gnupg)
        self.gnupg.chmod(0o700)

    def run_tool(self, *args: str) -> str:
        """Run a command in the fixture repository with the fixture GnuPG home."""
        env = os.environ | {"GNUPGHOME": str(self.gnupg)}
        return subprocess.run(args, env=env, check=True, capture_output=True, text=True).stdout

    def commit_key(self, fingerprint: str, path: str) -> None:
        """Write a fixture key's export to path and commit it."""
        target = self.repository / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(self.run_tool("gpg", "--batch", "--armor", "--export", fingerprint), encoding="utf-8")
        self.run_tool("git", "add", path)
        self.run_tool("git", *commit_arguments(path))

    def commit_new_key(self, uid: str, path: str) -> str:
        """Generate a key with a one-year signing subkey, commit its export, and return its fingerprint."""
        gpg = ["gpg", "--batch", "--passphrase", ""]
        self.run_tool(*gpg, "--quick-generate-key", uid, "ed25519", "cert", "never")
        listing = self.run_tool(*gpg, "--with-colons", "--list-keys", uid)
        fingerprint = next(line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr:"))
        self.run_tool(*gpg, "--quick-add-key", fingerprint, "ed25519", "sign", "1y")
        self.commit_key(fingerprint, path)
        return fingerprint

    def run_policy_annotations(self, base: str) -> list[str]:
        """Run verify_keys.py's main() on the fixture keys; return its annotation lines.

        Also check that the report is the job summary and is printed with workflow commands stopped.
        """
        output = io.StringIO()
        summary = self.repository / "summary.md"
        environment = {
            "KEY_ROOT": str(self.repository / "keys" / "teams"),
            "BASE_SHA": base,
            "KEY_POLICY_MODE": "",
            "GITHUB_STEP_SUMMARY": str(summary),
        }
        with patch.dict(os.environ, environment), redirect_stdout(output):
            self.assertEqual(policy.main(), 1)
        stop, *lines = output.getvalue().splitlines()
        self.assertRegex(stop, r"^::stop-commands::[0-9a-f]{32}$")
        resume = lines.index(f"::{stop.removeprefix('::stop-commands::')}::")
        self.assertEqual("\n".join(lines[:resume]) + "\n", summary.read_text(encoding="utf-8"))
        return lines[resume + 1:]

    @unittest.skipUnless(shutil.which("git") and shutil.which("gpg"), "git and gpg are required")
    def test_findings_on_changed_key_files_are_file_annotations(self) -> None:
        """Attach findings on keys the pull request adds or changes to their files, listed first."""
        self.enter_key_repository()
        self.commit_new_key("Old Signer <old@lido.fi>", "keys/teams/devops/old.asc")
        base = self.run_tool("git", "rev-parse", "HEAD").strip()
        new = self.commit_new_key("New Signer <new@example.invalid>", "keys/teams/devops/new.asc")

        lines = self.run_policy_annotations(base)
        self.assertEqual(
            lines[0],
            f"::error file=keys/teams/devops/new.asc,line=1::devops/new: new primary key {new} has UID "
            "'New Signer <new@example.invalid>'; keys added in a pull request may only use @lido.fi addresses",
        )
        new_warnings = [line for line in lines[1:] if "devops/new:" in line]
        old_warnings = [line for line in lines[1:] if "devops/old:" in line]
        self.assertEqual(lines[1:], new_warnings + old_warnings)
        self.assertTrue(new_warnings and old_warnings, lines)
        for line in new_warnings:
            self.assertTrue(line.startswith("::warning file=keys/teams/devops/new.asc,line=1::"), line)
        for line in old_warnings:
            self.assertTrue(line.startswith("::warning::"), line)

    @unittest.skipUnless(shutil.which("git") and shutil.which("gpg"), "git and gpg are required")
    def test_base_branch_changes_after_branching_are_not_file_annotations(self) -> None:
        """Attach only the pull request's own changes to files, not later changes on the base branch."""
        self.enter_key_repository()
        old = self.commit_new_key("Old Signer <old@lido.fi>", "keys/teams/devops/old.asc")
        self.run_tool("git", "branch", "pull-request")
        # The base branch changes old.asc after the pull request branched off.
        self.run_tool("gpg", "--batch", "--passphrase", "", "--quick-add-uid", old, "Old Signer <old.signer@lido.fi>")
        self.commit_key(old, "keys/teams/devops/old.asc")
        base = self.run_tool("git", "rev-parse", "HEAD").strip()
        self.run_tool("git", "checkout", "-q", "pull-request")
        self.commit_new_key("New Signer <new@example.invalid>", "keys/teams/devops/new.asc")

        lines = self.run_policy_annotations(base)
        located = [line for line in lines if " file=" in line]
        self.assertTrue(located, lines)
        self.assertTrue(all("file=keys/teams/devops/new.asc," in line for line in located), located)
        self.assertIn("::warning::devops/old: UID removed from primary key", "\n".join(lines))

    @unittest.skipUnless(shutil.which("git") and shutil.which("gpg"), "git and gpg are required")
    def test_unreadable_changed_key_file_is_annotated_on_that_file(self) -> None:
        """Attach an error that stops the check to the key file the pull request added."""
        self.enter_key_repository()
        self.commit_new_key("Old Signer <old@lido.fi>", "keys/teams/devops/old.asc")
        base = self.run_tool("git", "rev-parse", "HEAD").strip()
        broken = self.repository / "keys/teams/devops/new.asc"
        broken.write_text("not a key\n", encoding="utf-8")
        self.run_tool("git", "add", str(broken))
        self.run_tool("git", *commit_arguments("broken key"))

        self.assertEqual(
            self.run_policy_annotations(base),
            [f"::error file=keys/teams/devops/new.asc,line=1::{broken}: must contain only ASCII-armored public keys"],
        )

    @unittest.skipUnless(shutil.which("git") and shutil.which("gpg"), "git and gpg are required")
    def test_misnamed_changed_key_file_is_annotated_on_that_file(self) -> None:
        """Attach the file-name error for an added ".asc" dotfile to that file."""
        self.enter_key_repository()
        old = self.commit_new_key("Old Signer <old@lido.fi>", "keys/teams/devops/old.asc")
        base = self.run_tool("git", "rev-parse", "HEAD").strip()
        self.commit_key(old, "keys/teams/devops/.asc")

        lines = self.run_policy_annotations(base)
        self.assertEqual(len(lines), 1, lines)
        self.assertTrue(lines[0].startswith("::error file=keys/teams/devops/.asc,line=1::"), lines)
        self.assertIn("public keys must be stored as", lines[0])

    @unittest.skipUnless(shutil.which("git") and shutil.which("gpg"), "git and gpg are required")
    def test_duplicate_export_is_annotated_on_the_changed_file(self) -> None:
        """Attach a key exported by two files to the file the pull request added."""
        self.enter_key_repository()
        old = self.commit_new_key("Old Signer <old@lido.fi>", "keys/teams/devops/old.asc")
        base = self.run_tool("git", "rev-parse", "HEAD").strip()
        self.commit_key(old, "keys/teams/devops/copy.asc")

        lines = self.run_policy_annotations(base)
        self.assertEqual(len(lines), 1, lines)
        self.assertTrue(lines[0].startswith("::error file=keys/teams/devops/copy.asc,line=1::"), lines)
        self.assertIn(f"primary key {old} is exported by both", lines[0])

    def commit_readme(self, text: str) -> str:
        """Commit a README change and return the new commit."""
        (self.repository / "README").write_text(text, encoding="utf-8")
        self.run_tool("git", "add", "README")
        self.run_tool("git", *commit_arguments(text))
        return self.run_tool("git", "rev-parse", "HEAD").strip()

    @unittest.skipUnless(shutil.which("git") and shutil.which("gpg"), "git and gpg are required")
    def test_criss_cross_history_still_gets_file_annotations(self) -> None:
        """Use one merge base when criss-cross merges leave several."""
        self.enter_key_repository()
        self.commit_new_key("Old Signer <old@lido.fi>", "keys/teams/devops/old.asc")
        self.run_tool("git", "branch", "pull-request")
        base_side = self.commit_readme("base side\n")
        self.run_tool("git", "checkout", "-q", "pull-request")
        pull_request_side = self.commit_readme("pull request side\n")
        # Merge each side into the other, so the two tips have two merge bases.
        self.run_tool("git", *fixture_git_arguments("merge", "-q", "-s", "ours", "-m", "merge base side", base_side))
        self.run_tool("git", "checkout", "-q", "--detach", base_side)
        self.run_tool(
            "git", *fixture_git_arguments("merge", "-q", "-s", "ours", "-m", "merge pull request side", pull_request_side)
        )
        base = self.run_tool("git", "rev-parse", "HEAD").strip()
        self.run_tool("git", "checkout", "-q", "pull-request")
        self.assertEqual(len(self.run_tool("git", "merge-base", "--all", base, "HEAD").split()), 2)
        new = self.commit_new_key("New Signer <new@example.invalid>", "keys/teams/devops/new.asc")

        lines = self.run_policy_annotations(base)
        self.assertTrue(lines[0].startswith("::error file=keys/teams/devops/new.asc,line=1::"), lines)
        self.assertIn(f"devops/new: new primary key {new} has UID", lines[0])

    @unittest.skipUnless(shutil.which("git") and shutil.which("gpg"), "git and gpg are required")
    def test_unrelated_base_reports_findings_without_files(self) -> None:
        """Print findings without file locations when the base shares no history with the branch."""
        self.enter_key_repository()
        self.commit_new_key("Old Signer <old@lido.fi>", "keys/teams/devops/old.asc")
        branch = self.run_tool("git", "rev-parse", "--abbrev-ref", "HEAD").strip()
        # Same files, no shared history.
        self.run_tool("git", "checkout", "-q", "--orphan", "unrelated")
        self.run_tool("git", *commit_arguments("unrelated base"))
        base = self.run_tool("git", "rev-parse", "HEAD").strip()
        self.run_tool("git", "checkout", "-q", branch)
        new = self.commit_new_key("New Signer <new@example.invalid>", "keys/teams/devops/new.asc")

        lines = self.run_policy_annotations(base)
        self.assertFalse([line for line in lines if " file=" in line], lines)
        self.assertIn(
            f"::error::devops/new: new primary key {new} has UID 'New Signer <new@example.invalid>'; "
            "keys added in a pull request may only use @lido.fi addresses",
            lines,
        )

    def test_key_file_names_must_be_plain(self) -> None:
        """Reject group and member names that could break the report or workflow commands."""
        for relative in ("DevOps/alice.asc", "devops/Alice.asc", "devops/a\n::warning::injected.asc", "devops/.alice.asc"):
            with self.subTest(relative=relative), tempfile.TemporaryDirectory() as temporary:
                source = Path(temporary) / relative
                source.parent.mkdir()
                source.write_text("public key fixture", encoding="utf-8")
                with self.assertRaisesRegex(VerificationError, "<member> matching") as raised:
                    gpg.find_public_key_files(Path(temporary))
                self.assertNotIn("\n", str(raised.exception))

    def test_report_replaces_control_characters_in_uids(self) -> None:
        """Keep a UID with line breaks from starting a workflow command in the report."""
        primary = self.build_primary_key()
        primary.uids = {"Eve\r::warning::injected\n<eve@lido.fi>"}
        report = policy.render_report({"secops/eve": self.build_entry("secops/eve", primary)}, [])
        self.assertIn("| secops/eve | Eve ::warning::injected <eve@lido.fi> |", report)
        self.assertFalse([line for line in report.splitlines() if line.startswith("::")], report)

    def test_gpg_listing_records_split_only_at_line_feeds(self) -> None:
        """Keep a UID with Unicode line separators from adding records to the listing."""
        injected = f"\u2028pub:u:255:22:1234:1:::u:::c::::::23::0:\u0085fpr:::::::::{'B' * 40}:"
        # GnuPG escapes ":" in a UID, but leaves these separators as they are.
        listed_uid = "Eve <eve@lido.fi>" + injected.replace(":", "\\x3a")
        listing = (
            "pub:u:255:22:1234:1:::u:::c::::::23::0:\n"
            f"fpr:::::::::{'A' * 40}:\n"
            f"uid:u::::1::0::{listed_uid}::::::::::0:\n"
        )
        keys = gpg.parse_gpg_key_listing(Path("eve.asc"), listing)
        self.assertEqual([key.fingerprint for key in keys], ["A" * 40])
        self.assertEqual(keys[0].uids, {"Eve <eve@lido.fi>" + injected})

    def test_primary_capabilities_ignore_whole_key_letters(self) -> None:
        """Read a primary key's own capabilities from lowercase letters only."""
        listing = (
            "pub:u:255:22:1234:1:::u:::cSC::::::23::0:\n"
            f"fpr:::::::::{'A' * 40}:\n"
            "sub:u:255:22:5678:2:31536002:::::s::::::23:\n"
            f"fpr:::::::::{'B' * 40}:\n"
        )
        primary = gpg.parse_gpg_key_listing(Path("alice.asc"), listing)[0]
        self.assertFalse(primary.can_sign)
        self.assertTrue(primary.subkeys[0].can_sign)
        primary.capabilities = "scSC"
        self.assertTrue(primary.can_sign)

    def test_gpg_listing_parses_primary_and_signing_subkey(self) -> None:
        """Parse the primary key, UID, and signing-subkey records from GnuPG."""
        listing = (
            "pub:u:255:22:1234:1:::u:::c::::::23::0:\n"
            f"fpr:::::::::{'A' * 40}:\n"
            "uid:u::::1::hash::Alice Example <alice@example.invalid>::::::::::0:\n"
            "sub:u:255:22:5678:2:31536002:::::s::::::23:\n"
            f"fpr:::::::::{'B' * 40}:\n"
        )
        keys = gpg.parse_gpg_key_listing(Path("alice.asc"), listing)
        self.assertEqual(keys[0].fingerprint, "A" * 40)
        self.assertEqual(keys[0].algorithm, 22)
        self.assertEqual(keys[0].uids, {"Alice Example <alice@example.invalid>"})
        self.assertTrue(keys[0].subkeys[0].can_sign)
        self.assertEqual(keys[0].subkeys[0].fingerprint, "B" * 40)

    def test_gpg_colon_field_decodes_unicode_and_c_style_escapes(self) -> None:
        """Preserve UTF-8 text while decoding the escapes GnuPG uses in UIDs."""
        escaped = r"André\x3a Back\x5cslash\nTab\x09"
        self.assertEqual(
            gpg.unescape_gpg_colon_field(escaped),
            "André: Back\\slash\nTab\t",
        )

    def test_gpg_listing_rejects_secret_key_records(self) -> None:
        """Reject secret material even when a public record precedes it."""
        listing = (
            "pub:u:255:22:1234:1:::u:::c::::::23::0:\n"
            f"fpr:::::::::{'A' * 40}:\n"
            "sec:u:255:22:1234:1:::u:::c::::::23::0:\n"
        )
        with self.assertRaisesRegex(VerificationError, "private key material"):
            gpg.parse_gpg_key_listing(Path("mixed.asc"), listing)

    def test_binary_key_export_is_rejected(self) -> None:
        """Do not accept binary public or secret packets in an .asc file."""
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "mixed.asc"
            source.write_bytes(b"\x99binary OpenPGP packets")
            with self.assertRaisesRegex(VerificationError, "ASCII-armored public keys"):
                gpg.parse_public_key_files([source])

    def test_non_utf8_command_output_is_a_verification_error(self) -> None:
        """Report binary Git output without exposing a Python traceback."""
        captured = subprocess.CompletedProcess([], 0, stdout=b"\xff", stderr=b"")
        with patch.object(commands.subprocess, "run", return_value=captured):
            with self.assertRaisesRegex(VerificationError, "non-UTF-8 output"):
                commands.run_command("git", "show", "HEAD:binary.asc")

    def test_command_output_keeps_carriage_returns(self) -> None:
        """Return command output with bare and CRLF carriage returns as the command wrote them."""
        output = commands.run_command("printf", "a\\rb\\r\\nc").stdout
        self.assertEqual(output, "a\rb\r\nc")

    def test_public_key_discovery_rejects_nested_path(self) -> None:
        """Reject nested exports instead of silently excluding them from policy checks."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "secops" / "archived" / "alice.asc"
            source.parent.mkdir(parents=True)
            source.write_text("public key fixture", encoding="utf-8")
            with self.assertRaisesRegex(VerificationError, "<signer-group>/<member>.asc"):
                gpg.find_public_key_files(root)

    def test_three_key_rotation_allows_an_imminent_retirement(self) -> None:
        """Permit a third active key only while an older key retires soon."""
        now = 10_000_000
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = self.write_key_export_fixture(root)
            primary = self.build_primary_key(
                self.build_signing_subkey("B" * 40, now, now + 10 * 24 * 60 * 60),
                self.build_signing_subkey("C" * 40, now, now + 200 * 24 * 60 * 60),
                self.build_signing_subkey("D" * 40, now, now + 200 * 24 * 60 * 60),
            )
            with patch.object(policy, "parse_public_key_files", return_value={source: [primary]}):
                snapshot = policy.build_key_snapshot(root, now)
                findings = policy.collect_policy_findings({}, snapshot, now)
        self.assertFalse([finding for finding in findings if finding.level == "error"])
        messages = "\n".join(finding.message for finding in findings)
        self.assertIn("rotation in progress", messages)
        self.assertIn("guide recommends exactly two", messages)

    def test_empty_key_root_uses_default_directory(self) -> None:
        """Treat an empty KEY_ROOT as unset instead of scanning the working directory."""
        scanned: list[Path] = []

        def record(root: Path, now: int) -> None:
            scanned.append(root)
            raise VerificationError("stop after recording the key root")

        with patch.dict(os.environ, {"KEY_ROOT": "", "GITHUB_STEP_SUMMARY": ""}), \
                patch.object(policy, "resolve_commit", return_value="0" * 40), \
                patch.object(policy, "repository_path", return_value="keys"), \
                patch.object(policy, "changed_key_files", return_value=set()), \
                patch.object(policy, "build_key_snapshot", side_effect=record), \
                redirect_stdout(io.StringIO()):
            policy.main()
        self.assertEqual(scanned, [policy.TEAM_KEYS_DIRECTORY.resolve()])

    def test_extended_subkey_is_measured_from_now(self) -> None:
        """Accept an old subkey whose expiry was extended to within the limit from now."""
        now = 10_000_000
        year = 366 * 24 * 60 * 60
        entry = self.build_entry(
            "devops/extended",
            self.build_primary_key(
                self.build_signing_subkey("B" * 40, now - 3 * year, now + 200 * 24 * 60 * 60),
                self.build_signing_subkey("C" * 40, now - 3 * year, now + 300 * 24 * 60 * 60),
            ),
        )
        messages = "\n".join(finding.message for finding in policy.check_current_key_file(entry, now, set()))
        self.assertNotIn("years from now", messages)

    def test_subkey_valid_within_five_years_from_now_is_accepted(self) -> None:
        """Accept a signing subkey that expires exactly at the five-year limit."""
        now = 10_000_000
        entry = self.build_entry(
            "devops/long-lived",
            self.build_primary_key(
                self.build_signing_subkey("B" * 40, now, now + policy.MAX_SIGNING_SUBKEY_LIFETIME_SECONDS),
                self.build_signing_subkey("C" * 40, now, now + 4 * 366 * 24 * 60 * 60),
            ),
        )
        messages = "\n".join(finding.message for finding in policy.check_current_key_file(entry, now, set()))
        self.assertNotIn("years from now", messages)

    def test_subkey_valid_beyond_five_years_from_now_is_rejected(self) -> None:
        """Reject a signing subkey that stays valid for more than five years from now."""
        now = 10_000_000
        entry = self.build_entry(
            "devops/long-lived",
            self.build_primary_key(
                self.build_signing_subkey("B" * 40, now, now + policy.MAX_SIGNING_SUBKEY_LIFETIME_SECONDS + 1),
                self.build_signing_subkey("C" * 40, now, now + 200 * 24 * 60 * 60),
            ),
        )
        findings = policy.check_current_key_file(entry, now, set())
        self.assertIn(
            "error",
            [finding.level for finding in findings if "is valid for more than 5 years from now" in finding.message],
        )

    def build_key(self, fingerprint: str, uids: set[str], *subkeys: object) -> gpg.PrimaryKey:
        """Build a primary key with its own fingerprint and UIDs."""
        primary = self.build_primary_key(*subkeys)
        primary.fingerprint = fingerprint
        primary.uids = set(uids)
        return primary

    def errors(self, findings: list[object]) -> list[str]:
        """Return the messages of error-level findings."""
        return [finding.message for finding in findings if finding.level == "error"]

    def test_revoked_subkey_with_long_expiry_is_ignored(self) -> None:
        """Do not apply expiry rules to a subkey that can no longer sign."""
        now = 10_000_000
        year = 366 * 24 * 60 * 60
        revoked = self.build_signing_subkey("B" * 40, now - year, now + 10 * year)
        revoked.validity = "r"
        no_expiry_revoked = self.build_signing_subkey("C" * 40, now - year, None)
        no_expiry_revoked.validity = "r"
        current = [
            self.build_signing_subkey("D" * 40, now, now + 200 * 24 * 60 * 60),
            self.build_signing_subkey("E" * 40, now, now + 200 * 24 * 60 * 60),
        ]
        primary = self.build_primary_key(revoked, no_expiry_revoked, *current)
        entry = policy.ContributorKeyFile("secops/alice", {primary.fingerprint: primary}, set(primary.uids), current)
        self.assertEqual(self.errors(policy.check_current_key_file(entry, now, set())), [])

    def test_expired_key_added_earlier_only_warns(self) -> None:
        """Never block a pull request on a key that expired after an earlier pull request added it."""
        now = 10_000_000
        expired = self.build_key("E" * 40, {"Eve <eve@lido.fi>"}, self.build_signing_subkey("F" * 40, 1, now - 1))
        entry = policy.ContributorKeyFile("secops/eve", {expired.fingerprint: expired}, set(expired.uids), [])
        findings = policy.collect_policy_findings({"secops/eve": entry}, {"secops/eve": entry}, now)
        self.assertEqual(self.errors(findings), [])
        self.assertIn(
            "secops/eve: has no active signing subkey (added before this pull request",
            "\n".join(finding.message for finding in findings),
        )

    def test_partially_renewed_expired_key_does_not_block(self) -> None:
        """Allow a pull request that updates a previously added expired key."""
        now = 10_000_000
        old = self.build_key("E" * 40, {"Eve <eve@lido.fi>"}, self.build_signing_subkey("F" * 40, 1, now - 1))
        new = self.build_key("E" * 40, {"Eve <eve@lido.fi>"}, self.build_signing_subkey("F" * 40, 1, now - 1))
        new.capabilities = "cs"  # updated export, still without an active signing subkey
        before = {"secops/eve": policy.ContributorKeyFile("secops/eve", {old.fingerprint: old}, set(old.uids), [])}
        after = {"secops/eve": policy.ContributorKeyFile("secops/eve", {new.fingerprint: new}, set(new.uids), [])}
        self.assertEqual(self.errors(policy.collect_policy_findings(before, after, now)), [])

    def test_expired_key_added_in_pull_request_blocks(self) -> None:
        """Block a pull request that adds a key with no active signing subkey."""
        now = 10_000_000
        expired = self.build_key("E" * 40, {"Eve <eve@lido.fi>"}, self.build_signing_subkey("F" * 40, 1, now - 1))
        after = {"secops/eve": policy.ContributorKeyFile("secops/eve", {expired.fingerprint: expired}, set(expired.uids), [])}
        errors = self.errors(policy.collect_policy_findings({}, after, now))
        self.assertIn(
            "secops/eve: new primary key " + "E" * 40 + " is expired, revoked, or has no active signing subkey",
            errors,
        )

    def test_expired_primary_added_to_existing_export_blocks(self) -> None:
        """Treat a new primary key in an existing export as introduced by the pull request."""
        now = 10_000_000
        signing = [
            self.build_signing_subkey("B" * 40, now, now + 200 * 24 * 60 * 60),
            self.build_signing_subkey("C" * 40, now, now + 200 * 24 * 60 * 60),
        ]
        old = self.build_key("A" * 40, {"Eve <eve@lido.fi>"}, *signing)
        added = self.build_key("E" * 40, {"Eve <eve@lido.fi>"}, self.build_signing_subkey("F" * 40, 1, now - 1))
        before = {"secops/eve": policy.ContributorKeyFile("secops/eve", {old.fingerprint: old}, set(old.uids), signing)}
        after = {"secops/eve": policy.ContributorKeyFile("secops/eve", {old.fingerprint: old, added.fingerprint: added}, set(old.uids), signing)}
        errors = self.errors(policy.collect_policy_findings(before, after, now))
        self.assertTrue(any("new primary key " + "E" * 40 + " is expired" in error for error in errors), errors)

    def test_new_key_with_non_lido_email_blocks(self) -> None:
        """Only allow @lido.fi addresses on keys a pull request adds."""
        now = 10_000_000
        signing = self.build_signing_subkey("B" * 40, now, now + 200 * 24 * 60 * 60)
        for uid in ("Eve <eve@gmail.com>", "Eve <eve@lido.fi.example.com>", "Eve <eve@sub.lido.fi>", "Eve"):
            with self.subTest(uid=uid):
                key = self.build_key("E" * 40, {"Eve <eve@lido.fi>", uid}, signing)
                after = {"secops/eve": policy.ContributorKeyFile("secops/eve", {key.fingerprint: key}, {"Eve <eve@lido.fi>"}, [signing])}
                errors = self.errors(policy.collect_policy_findings({}, after, now))
                self.assertIn(
                    f"secops/eve: new primary key {'E' * 40} has UID {uid!r}; "
                    "keys added in a pull request may only use @lido.fi addresses",
                    errors,
                )

    def test_new_key_with_lido_emails_is_accepted(self) -> None:
        """Accept @lido.fi addresses in any letter case, and ignore revoked UIDs."""
        now = 10_000_000
        signing = self.build_signing_subkey("B" * 40, now, now + 200 * 24 * 60 * 60)
        key = self.build_key("E" * 40, {"Vladimir G <Vladimir.G@Lido.FI>", "old <old@gmail.com>"}, signing)
        key.revoked_uids = {"old <old@gmail.com>"}
        after = {"secops/v": policy.ContributorKeyFile("secops/v", {key.fingerprint: key}, set(key.uids), [signing])}
        errors = self.errors(policy.collect_policy_findings({}, after, now))
        self.assertFalse([error for error in errors if "addresses" in error], errors)

    def test_existing_non_lido_key_is_not_blocked(self) -> None:
        """Keep accepting keys with other addresses that earlier pull requests added."""
        now = 10_000_000
        signing = self.build_signing_subkey("B" * 40, now, now + 200 * 24 * 60 * 60)
        key = self.build_key("E" * 40, {"Azmy <azmy@gmail.com>"}, signing)
        entry = policy.ContributorKeyFile("devops/azmy", {key.fingerprint: key}, set(key.uids), [signing])
        errors = self.errors(policy.collect_policy_findings({"devops/azmy": entry}, {"devops/azmy": entry}, now))
        self.assertFalse([error for error in errors if "addresses" in error], errors)

    def test_accepted_algorithms(self) -> None:
        """Accept EdDSA, RSA with at least 2048 bits, and ECDSA on NIST curves."""
        for algorithm, bits, curve in [
            (22, 255, "ed25519"),
            (1, 2048, ""),
            (1, 4096, ""),
            (3, 3072, ""),
            (19, 256, "nistp256"),
            (19, 384, "nistp384"),
            (19, 521, "nistp521"),
        ]:
            with self.subTest(algorithm=algorithm, bits=bits, curve=curve):
                key = gpg.Subkey("B" * 40, algorithm, "u", 1, None, "s", bits=bits, curve=curve)
                self.assertIsNone(policy.algorithm_problem(key))

    def test_rejected_algorithms(self) -> None:
        """Reject weak RSA, non-NIST ECDSA curves, and other algorithms."""
        for algorithm, bits, curve, problem in [
            (1, 1024, "", "RSA with 1024 bits"),
            (1, None, "", "RSA with unknown bits"),
            (19, 256, "brainpoolp256r1", "ECDSA on curve brainpoolp256r1"),
            (19, 256, "secp256k1", "ECDSA on curve secp256k1"),
            (17, 3072, "", "algorithm 17"),
        ]:
            with self.subTest(algorithm=algorithm, curve=curve):
                key = gpg.Subkey("B" * 40, algorithm, "u", 1, None, "s", bits=bits, curve=curve)
                self.assertEqual(policy.algorithm_problem(key), problem)

    def test_new_key_with_rejected_algorithm_blocks(self) -> None:
        """Block a pull request that adds a signing subkey with an unaccepted algorithm."""
        now = 10_000_000
        weak = self.build_signing_subkey("B" * 40, now, now + 200 * 24 * 60 * 60)
        weak.algorithm, weak.bits = 1, 1024
        good = self.build_signing_subkey("C" * 40, now, now + 200 * 24 * 60 * 60)
        key = self.build_key("E" * 40, {"Eve <eve@lido.fi>"}, weak, good)
        after = {"secops/eve": policy.ContributorKeyFile("secops/eve", {key.fingerprint: key}, set(key.uids), [weak, good])}
        self.assertIn(
            "secops/eve: signing subkey " + "B" * 40 + " uses RSA with 1024 bits; accepted: "
            "EdDSA, RSA with at least 2048 bits, or ECDSA on NIST P-256/P-384/P-521",
            self.errors(policy.collect_policy_findings({}, after, now)),
        )

    def test_gpg_listing_records_bits_and_curve(self) -> None:
        """Read key size and ECC curve name from GnuPG's colon listing."""
        listing = (
            "pub:u:384:19:1234:1:::u:::cESCA:::::nistp384:::0:\n"
            f"fpr:::::::::{'A' * 40}:\n"
            "uid:u::::1::hash::Alice <alice@lido.fi>::::::::::0:\n"
            "sub:u:4096:1:5678:2:31536002:::::s::::::23:\n"
            f"fpr:::::::::{'B' * 40}:\n"
        )
        key = gpg.parse_gpg_key_listing(Path("alice.asc"), listing)[0]
        self.assertEqual((key.algorithm, key.bits, key.curve), (19, 384, "nistp384"))
        self.assertEqual((key.subkeys[0].algorithm, key.subkeys[0].bits, key.subkeys[0].curve), (1, 4096, ""))

    def test_gpg_listing_records_revoked_uids(self) -> None:
        """Remember which UIDs GnuPG marks as revoked."""
        listing = (
            "pub:u:255:22:1234:1:::u:::c::::::23::0:\n"
            f"fpr:::::::::{'A' * 40}:\n"
            "uid:u::::1::hash::Alice <alice@lido.fi>::::::::::0:\n"
            "uid:r::::1::hash::Alice <alice@gmail.com>::::::::::0:\n"
        )
        key = gpg.parse_gpg_key_listing(Path("alice.asc"), listing)[0]
        self.assertEqual(key.uids, {"Alice <alice@lido.fi>", "Alice <alice@gmail.com>"})
        self.assertEqual(key.revoked_uids, {"Alice <alice@gmail.com>"})

    def build_long_lived_rotation(self, now: int) -> tuple[gpg.PrimaryKey, list[gpg.Subkey]]:
        """Build a key with three signing subkeys valid beyond the rotation window."""
        subkeys = [
            self.build_signing_subkey(letter * 40, now, now + 200 * 24 * 60 * 60) for letter in "BCD"
        ]
        return self.build_primary_key(*subkeys), subkeys

    def test_problems_present_at_base_only_warn(self) -> None:
        """Do not block a pull request on rotation or primary-expiry errors an earlier pull request introduced."""
        now = 10_000_000
        primary, subkeys = self.build_long_lived_rotation(now)
        primary.expires = now + 10 * 366 * 24 * 60 * 60
        entry = policy.ContributorKeyFile("devops/amarao", {primary.fingerprint: primary}, set(primary.uids), subkeys)
        findings = policy.collect_policy_findings({"devops/amarao": entry}, {"devops/amarao": entry}, now)
        self.assertEqual(self.errors(findings), [])
        warnings = "\n".join(finding.message for finding in findings if finding.level == "warning")
        self.assertIn("rotation has more than two active signing subkeys beyond 30 days (already present", warnings)
        self.assertIn("must not have an expiration (already present", warnings)

    def test_new_problem_on_existing_key_still_blocks(self) -> None:
        """Block a pull request that adds a different problem to a key with an existing one."""
        now = 10_000_000
        year = 366 * 24 * 60 * 60
        old_primary, old_subkeys = self.build_long_lived_rotation(now)
        new_primary, new_subkeys = self.build_long_lived_rotation(now)
        new_subkeys[0].expires = now + policy.MAX_SIGNING_SUBKEY_LIFETIME_SECONDS + year
        before = {"devops/amarao": policy.ContributorKeyFile("devops/amarao", {old_primary.fingerprint: old_primary}, set(old_primary.uids), old_subkeys)}
        after = {"devops/amarao": policy.ContributorKeyFile("devops/amarao", {new_primary.fingerprint: new_primary}, set(new_primary.uids), new_subkeys)}
        findings = policy.collect_policy_findings(before, after, now)
        errors = self.errors(findings)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("is valid for more than 5 years from now", errors[0])
        self.assertIn(
            "rotation has more than two active signing subkeys beyond 30 days (already present",
            "\n".join(finding.message for finding in findings),
        )

    def test_existing_problem_moved_to_new_file_blocks(self) -> None:
        """Only downgrade an error for the same contributor export it was found in."""
        now = 10_000_000
        primary, subkeys = self.build_long_lived_rotation(now)
        old = policy.ContributorKeyFile("devops/amarao", {primary.fingerprint: primary}, set(primary.uids), subkeys)
        new = policy.ContributorKeyFile("secops/amarao", {primary.fingerprint: primary}, set(primary.uids), subkeys)
        errors = self.errors(policy.collect_policy_findings({"devops/amarao": old}, {"secops/amarao": new}, now))
        self.assertIn("secops/amarao: rotation has more than two active signing subkeys beyond 30 days", errors)

    def test_audit_mode_reports_existing_problems_as_errors(self) -> None:
        """Let the audit fail on problems that never block pull requests."""
        now = 10_000_000
        primary, subkeys = self.build_long_lived_rotation(now)
        primary.expires = now + 10 * 366 * 24 * 60 * 60
        rotating = policy.ContributorKeyFile("devops/amarao", {primary.fingerprint: primary}, set(primary.uids), subkeys)
        expired_key = self.build_key("E" * 40, {"Eve <eve@lido.fi>"}, self.build_signing_subkey("F" * 40, 1, now - 1))
        expired = policy.ContributorKeyFile("secops/eve", {expired_key.fingerprint: expired_key}, set(expired_key.uids), [])
        snapshot = {"devops/amarao": rotating, "secops/eve": expired}
        errors = self.errors(policy.collect_policy_findings(snapshot, snapshot, now, strict=True))
        self.assertIn("devops/amarao: rotation has more than two active signing subkeys beyond 30 days", errors)
        self.assertIn("devops/amarao: primary key " + "A" * 40 + " must not have an expiration", errors)
        self.assertIn("secops/eve: has no active signing subkey", errors)
        self.assertEqual(self.errors(policy.collect_policy_findings(snapshot, snapshot, now)), [])

    def test_unknown_policy_mode_is_rejected(self) -> None:
        """Fail instead of silently falling back when KEY_POLICY_MODE is misspelled."""
        output = io.StringIO()
        with patch.dict(os.environ, {"KEY_POLICY_MODE": "audits", "BASE_SHA": "HEAD", "GITHUB_STEP_SUMMARY": ""}), \
                redirect_stdout(output):
            result = policy.main()
        self.assertEqual(result, 1)
        self.assertIn("KEY_POLICY_MODE must be one of audit, pull_request: 'audits'", output.getvalue())

    def test_three_long_lived_keys_are_rejected(self) -> None:
        """Reject a three-key state that is not a time-bounded rotation."""
        now = 10_000_000
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = self.write_key_export_fixture(root)
            primary = self.build_primary_key(
                self.build_signing_subkey("B" * 40, now, now + 200 * 24 * 60 * 60),
                self.build_signing_subkey("C" * 40, now, now + 200 * 24 * 60 * 60),
                self.build_signing_subkey("D" * 40, now, now + 200 * 24 * 60 * 60),
            )
            with patch.object(policy, "parse_public_key_files", return_value={source: [primary]}):
                snapshot = policy.build_key_snapshot(root, now)
                findings = policy.collect_policy_findings({}, snapshot, now)
        self.assertIn(
            "rotation has more than two active signing subkeys beyond 30 days",
            "\n".join(finding.message for finding in findings),
        )

    def test_current_policy_checks_unchanged_exports(self) -> None:
        """Report current policy failures even when an export is unchanged."""
        now = 10_000_000
        existing = self.build_primary_key()
        existing.algorithm = 1
        existing.expires = now + 1
        existing.capabilities = "sc"
        added = self.build_primary_key(
            self.build_signing_subkey("B" * 40, now, now + 200 * 24 * 60 * 60)
        )
        before = {"secops/existing": self.build_entry("secops/existing", existing)}
        after = {
            **before,
            "devops/added": self.build_entry("devops/added", added),
        }

        findings = policy.collect_policy_findings(before, after, now)

        messages = "\n".join(finding.message for finding in findings)
        self.assertIn("secops/existing: has no active signing subkey", messages)

    def test_current_policy_checks_changed_exports(self) -> None:
        """Apply current-state checks when an existing export is changed."""
        now = 10_000_000
        before_primary = self.build_primary_key(
            self.build_signing_subkey("B" * 40, now, now + 200 * 24 * 60 * 60)
        )
        after_primary = self.build_primary_key(
            self.build_signing_subkey("B" * 40, now, now + 200 * 24 * 60 * 60)
        )
        after_primary.expires = now + 1
        after_primary.uids = {"Bob Example <bob@example.invalid>"}
        before = {"secops/alice": self.build_entry("secops/alice", before_primary)}
        after = {"secops/alice": self.build_entry("secops/alice", after_primary)}

        findings = policy.collect_policy_findings(before, after, now)

        messages = "\n".join(finding.message for finding in findings)
        self.assertIn(
            "secops/alice: primary key " + "A" * 40 + " must not have an expiration",
            messages,
        )
        self.assertTrue(
            any(
                finding.level == "error"
                and "does not preserve a common name/email UID" in finding.message
                for finding in findings
            )
        )


if __name__ == "__main__":
    unittest.main()
