#!/usr/bin/env python3
"""End-to-end tests for the commit-signature verifier."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import verify_commit_signatures as verifier


ACTION_DIRECTORY = Path(__file__).resolve().parent.parent
VERIFIER = ACTION_DIRECTORY / "verify_commit_signatures.py"
TEST_TOKEN = "test-token"
MISSING = object()


def planted_signature(field: str, armor_label: str) -> str:
    """Return a signature header whose block carries a planted GnuPG status line.

    The planted line must never be read as GnuPG output.
    """
    return (
        f"{field} -----BEGIN {armor_label}-----\n AAAA\n [GNUPG:] EXPKEYSIG 0123456789ABCDEF x\n"
        f" -----END {armor_label}-----\n"
    )


class CustomPropertyApi(BaseHTTPRequestHandler):
    """Serve GET /repos/{owner}/{repo}/properties/values like the GitHub REST API."""

    status = 200
    body: object = []
    redirect_to: str | None = None
    requests: list[tuple[str, str | None]] = []

    def do_GET(self) -> None:  # noqa: N802 - http.server naming
        """Record the request and answer with the configured response."""
        type(self).requests.append((self.path, self.headers.get("Authorization")))
        if type(self).redirect_to and self.path.startswith("/repos/"):
            self.send_response(301)
            self.send_header("Location", type(self).redirect_to)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        payload = json.dumps(type(self).body).encode()
        self.send_response(type(self).status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args: object) -> None:
        """Keep test output quiet."""


@unittest.skipUnless(shutil.which("git") and shutil.which("gpg"), "git and gpg are required")
class VerifyCommitSignaturesTest(unittest.TestCase):
    def setUp(self) -> None:
        """Create isolated keys, trusted-key configuration, and a Git fixture."""
        self.temporary = tempfile.TemporaryDirectory(prefix="verify-commit-signatures-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.summary = self.root / "step-summary.md"
        self.gpg_home = self.root / "signing-gnupg"
        self.gpg_home.mkdir(mode=0o700)
        self.gpg_env = os.environ | {"GNUPGHOME": str(self.gpg_home)}
        self.trusted_fingerprint = self.generate_signing_key("Trusted signer <trusted@example.invalid>")
        self.other_group_fingerprint = self.generate_signing_key("Other-group signer <other@example.invalid>")
        self.github_fingerprint = self.generate_signing_key("GitHub test signer <github@example.invalid>")

        implementation_directory = self.root / "implementation"
        implementation_directory.mkdir()
        self.verifier = implementation_directory / "verify_commit_signatures.py"
        shutil.copy2(VERIFIER, self.verifier)
        shutil.copytree(ACTION_DIRECTORY / "src", implementation_directory / "src")
        team_keys = implementation_directory / "trusted-gpg-keys" / "teams"
        trusted_key_directory = team_keys / "webexp"
        trusted_key_directory.mkdir(parents=True)
        (trusted_key_directory / "trusted.asc").write_text(
            self.export_public_key(self.trusted_fingerprint), encoding="utf-8"
        )
        (implementation_directory / "trusted-gpg-keys" / "github").mkdir()
        (implementation_directory / "trusted-gpg-keys" / "github" / "github-web-flow.asc").write_text(
            self.export_public_key(self.github_fingerprint), encoding="utf-8"
        )
        (team_keys / "secops").mkdir()
        (team_keys / "secops" / "other.asc").write_text(
            self.export_public_key(self.other_group_fingerprint), encoding="utf-8"
        )
        (implementation_directory / "config.py").write_text(
            'SIGNER_GROUPS_PROPERTY = "valid-signatures"\n'
            f"GITHUB_WEB_FLOW_PRIMARY_FINGERPRINTS = frozenset({{{self.github_fingerprint!r}}})\n",
            encoding="utf-8",
        )

        CustomPropertyApi.status = 200
        CustomPropertyApi.redirect_to = None
        CustomPropertyApi.requests = []
        self.set_signer_property(["webexp"])
        self.api = ThreadingHTTPServer(("127.0.0.1", 0), CustomPropertyApi)
        threading.Thread(target=self.api.serve_forever, daemon=True).start()
        self.addCleanup(self.api.server_close)
        self.addCleanup(self.api.shutdown)

        self.run_fixture_git("init", "-q", "-b", "master")
        self.run_fixture_git("config", "user.name", "Verifier test")
        self.run_fixture_git("config", "user.email", "verifier@example.invalid")
        self.run_fixture_git("config", "user.signingkey", self.trusted_fingerprint)

        (self.repo / "README").write_text("base\n", encoding="utf-8")
        self.run_fixture_git("add", ".")
        self.run_fixture_git("-c", "commit.gpgsign=false", "commit", "-qm", "base")
        self.base = self.run_fixture_git("rev-parse", "HEAD").stdout.strip()

    def set_signer_property(self, value: object) -> None:
        """Set the mocked "valid-signatures" value; MISSING omits the property."""
        entries: list[dict[str, object]] = [{"property_name": "category", "value": "production"}]
        if value is not MISSING:
            entries.append({"property_name": "valid-signatures", "value": value})
        CustomPropertyApi.body = entries

    def run_fixture_command(self, *args: str, env: dict[str, str] | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
        """Run a fixture command and fail the test with its captured output."""
        completed = subprocess.run(
            args,
            cwd=self.repo,
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        if check and completed.returncode:
            self.fail(f"{' '.join(args)} failed:\n{completed.stdout}{completed.stderr}")
        return completed

    def run_fixture_git(self, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        """Run Git against the fixture repository with its isolated GPG home."""
        return self.run_fixture_command("git", *args, env=self.gpg_env, check=check)

    def generate_signing_key(self, identity: str) -> str:
        """Generate one short-lived fixture signing key and return its fingerprint."""
        self.run_fixture_command(
            "gpg", "--batch", "--passphrase", "", "--quick-generate-key", identity, "rsa2048", "sign", "1d",
            env=self.gpg_env,
        )
        keys = self.run_fixture_command("gpg", "--batch", "--with-colons", "--list-keys", identity, env=self.gpg_env).stdout
        return next(line.split(":")[9] for line in keys.splitlines() if line.startswith("fpr:"))

    def export_public_key(self, fingerprint: str) -> str:
        """Export one fixture public key as ASCII armor."""
        return self.run_fixture_command(
            "gpg", "--batch", "--armor", "--export", fingerprint, env=self.gpg_env
        ).stdout

    def create_commit(self, message: str, *, signed: bool = True, signer: str | None = None, change: str | None = None) -> str:
        """Create a signed or unsigned fixture commit and return its SHA."""
        if change is not None:
            with (self.repo / "README").open("a", encoding="utf-8") as readme:
                readme.write(change)
        self.run_fixture_git("add", ".")
        if signed:
            options = ["-c", f"user.signingkey={signer or self.trusted_fingerprint}", "-c", "commit.gpgsign=true"]
        else:
            options = ["-c", "commit.gpgsign=false"]
        self.run_fixture_git(*options, "commit", "--allow-empty", "-qm", message)
        return self.run_fixture_git("rev-parse", "HEAD").stdout.strip()

    def write_commit_object(self, commit: str) -> str:
        """Store a raw commit object, point HEAD at it, and return its SHA."""
        written = subprocess.run(
            ["git", "hash-object", "-t", "commit", "-w", "--stdin"],
            cwd=self.repo, input=commit, text=True, capture_output=True, check=True,
        )
        sha = written.stdout.strip()
        self.run_fixture_git("update-ref", "HEAD", sha)
        return sha

    def create_commit_with_signatures(self, *headers: str) -> str:
        """Create a commit whose header ends with the given signature headers; return its SHA."""
        head = self.run_fixture_git("rev-parse", "HEAD").stdout.strip()
        tree = self.run_fixture_git("rev-parse", "HEAD^{tree}").stdout.strip()
        return self.write_commit_object(
            f"tree {tree}\nparent {head}\n"
            "author Fixture <fixture@example.invalid> 0 +0000\n"
            "committer Fixture <fixture@example.invalid> 0 +0000\n"
            f"{''.join(headers)}\nForeign signature\n"
        )

    def run_verifier(self, head: str | None = None, base: str | None = None, **overrides: str) -> subprocess.CompletedProcess[str]:
        """Run the action entrypoint for the fixture's selected commit range."""
        return self.run_fixture_command(
            sys.executable,
            str(self.verifier),
            env=os.environ | {
                "BASE_SHA": base or self.base,
                "HEAD_SHA": head or self.run_fixture_git("rev-parse", "HEAD").stdout.strip(),
                "GITHUB_REPOSITORY": "example/test-repository",
                "GITHUB_API_URL": f"http://127.0.0.1:{self.api.server_port}",
                "GITHUB_TOKEN": TEST_TOKEN,
                "GITHUB_EVENT_NAME": "pull_request",
                "GITHUB_SERVER_URL": "https://github.example.invalid",
                "GITHUB_STEP_SUMMARY": str(self.summary),
                "GNUPGHOME": str(self.gpg_home),
            } | overrides,
            check=False,
        )

    def wrap_tools(self, prefixes: dict[str, str]) -> str:
        """Put shell wrappers for the given tools first on PATH; return the new PATH."""
        wrappers = self.root / "wrappers"
        wrappers.mkdir()
        for tool, prefix in prefixes.items():
            wrapper = wrappers / tool
            wrapper.write_text(f'#!/bin/sh\n{prefix}exec "{shutil.which(tool)}" "$@"\n', encoding="utf-8")
            wrapper.chmod(0o755)
        return f"{wrappers}{os.pathsep}{os.environ['PATH']}"

    def assert_verification_rejected(self, expected: str, **overrides: str) -> None:
        """Assert that verification fails and emits the expected explanation."""
        result = self.run_verifier(**overrides)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(expected, result.stdout + result.stderr)

    def test_trusted_signed_commit_is_accepted(self) -> None:
        """Accept a PR commit signed by the configured public key."""
        self.create_commit("Trusted change", change="trusted\n")
        result = self.run_verifier()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_verified_commit_shows_commit_key_and_key_file(self) -> None:
        """Log each verified commit as its hash, primary-key fingerprint, and key file only."""
        commit = self.create_commit("Trusted change", change="trusted\n")
        result = self.run_verifier()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(
            f"\n{commit}  {self.trusted_fingerprint}  trusted-gpg-keys/teams/webexp/trusted.asc\n",
            result.stdout,
        )
        self.assertNotIn("@", result.stdout)

    def test_signer_from_another_group_is_rejected_and_named(self) -> None:
        """Reject a key from a group the repository does not allow, and name its key file."""
        commit = self.create_commit("Other group change", signer=self.other_group_fingerprint, change="other group\n")
        self.assert_verification_rejected(
            f"::error::{commit}  {self.other_group_fingerprint}  trusted-gpg-keys/teams/secops/other.asc  "
            "signing key is not in an allowed signer group (allowed: webexp)"
        )

    def test_unreadable_key_file_in_another_group_is_skipped(self) -> None:
        """Do not let a malformed key file in an unrelated group break verification."""
        (self.verifier.parent / "trusted-gpg-keys" / "teams" / "secops" / "broken.asc").write_text(
            "garbage\n", encoding="utf-8"
        )
        commit = self.create_commit("Other group change", signer=self.other_group_fingerprint, change="other group\n")
        self.assert_verification_rejected(
            f"::error::{commit}  {self.other_group_fingerprint}  trusted-gpg-keys/teams/secops/other.asc  "
            "signing key is not in an allowed signer group (allowed: webexp)"
        )

    def test_signer_outside_trusted_keys_is_rejected(self) -> None:
        """Reject a key that is in no key file, showing the fingerprint GnuPG reported."""
        outsider = self.generate_signing_key("Outside signer <outside@example.invalid>")
        commit = self.create_commit("Outside change", signer=outsider, change="outside\n")
        self.assert_verification_rejected(f"::error::{commit}  {outsider}  -  signing key is not in trusted-gpg-keys")

    def test_unsigned_commit_is_reported_as_unsigned(self) -> None:
        """Say plainly that a commit carries no signature."""
        commit = self.create_commit("Unsigned change", signed=False, change="unsigned\n")
        self.assert_verification_rejected(f"::error::{commit}  -  -  commit is not signed")

    def test_ssh_signature_is_reported_as_unsupported(self) -> None:
        """Name SSH signatures instead of reporting them as unverifiable."""
        commit = self.create_commit_with_signatures(planted_signature("gpgsig", "SSH SIGNATURE"))
        self.assert_verification_rejected(
            f"::error::{commit}  -  -  signed with an SSH key; only GPG signatures are accepted"
        )

    def test_x509_signature_is_reported_as_unsupported(self) -> None:
        """Name X.509 signatures even though gpgsm, where installed, prints GnuPG status lines."""
        commit = self.create_commit_with_signatures(planted_signature("gpgsig", "SIGNED MESSAGE"))
        self.assert_verification_rejected(
            f"::error::{commit}  -  -  signed with an X.509 certificate; only GPG signatures are accepted"
        )

    def test_unknown_signature_format_is_rejected_before_gpg(self) -> None:
        """Reject a signature of unknown format without reading the error Git echoes it in."""
        commit = self.create_commit_with_signatures(planted_signature("gpgsig", "FOO SIGNATURE"))
        self.assert_verification_rejected(f"::error::{commit}  -  -  signature is not an OpenPGP signature")

    def test_signature_header_is_found_only_at_line_feeds(self) -> None:
        """Ignore a fake signature header that Python, but not Git, would split onto its own line."""
        commit = self.create_commit_with_signatures(
            "x-note \x1cgpgsig -----BEGIN PGP SIGNATURE-----\n",
            planted_signature("gpgsig", "FOO SIGNATURE"),
        )
        self.assert_verification_rejected(f"::error::{commit}  -  -  signature is not an OpenPGP signature")

    def test_signature_header_is_not_found_at_carriage_returns(self) -> None:
        """Ignore a fake signature header after a bare carriage return, which Git does not split at."""
        commit = self.create_commit_with_signatures(
            "x-note text\rgpgsig -----BEGIN PGP SIGNATURE-----\n",
            planted_signature("gpgsig", "FOO SIGNATURE"),
        )
        stored = subprocess.run(
            ["git", "cat-file", "commit", commit], cwd=self.repo, capture_output=True, check=True,
        ).stdout
        self.assertIn(b"\nx-note text\rgpgsig -----BEGIN PGP SIGNATURE-----\n", stored)
        self.assert_verification_rejected(f"::error::{commit}  -  -  signature is not an OpenPGP signature")

    def test_only_the_signature_header_of_the_object_format_is_checked(self) -> None:
        """Check the gpgsig header Git verifies in a SHA-1 repository, not an earlier gpgsig-sha256 one."""
        commit = self.create_commit_with_signatures(
            planted_signature("gpgsig-sha256", "PGP SIGNATURE"),
            planted_signature("gpgsig", "FOO SIGNATURE"),
        )
        self.assert_verification_rejected(f"::error::{commit}  -  -  signature is not an OpenPGP signature")

    def test_signature_header_of_another_object_format_is_ignored(self) -> None:
        """Accept a GPG-signed commit that also carries a foreign gpgsig-sha256 header, which SHA-1 Git skips."""
        signed = self.run_fixture_git("cat-file", "commit", self.create_commit("Trusted change", change="trusted\n")).stdout
        foreign = planted_signature("gpgsig-sha256", "FOO SIGNATURE")
        commit = self.write_commit_object(signed.replace("\ngpgsig ", f"\n{foreign}gpgsig ", 1))
        result = self.run_verifier()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(
            f"\n{commit}  {self.trusted_fingerprint}  trusted-gpg-keys/teams/webexp/trusted.asc\n",
            result.stdout,
        )

    def test_signed_commit_with_latin1_message_is_accepted(self) -> None:
        """Verify a signed commit whose message Git stores in ISO-8859-1, not UTF-8."""
        message = self.root / "message.txt"
        message.write_bytes(b"Caf\xe9 change\n")
        self.run_fixture_git(
            "-c", "i18n.commitEncoding=ISO-8859-1", "-c", "commit.gpgsign=true",
            "commit", "--allow-empty", "-q", "-F", str(message),
        )
        result = self.run_verifier()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_expired_signing_key_is_reported(self) -> None:
        """Name the expired key and its file when the signing key has expired."""
        commit = self.create_commit("Trusted change", change="trusted\n")
        # The fixture keys expire after one day; verify as if three days had passed.
        faked_time = int(time.time()) + 3 * 24 * 60 * 60
        path = self.wrap_tools({"gpg": f'set -- --faked-system-time {faked_time} "$@"\n'})
        self.assert_verification_rejected(
            f"::error::{commit}  {self.trusted_fingerprint}  trusted-gpg-keys/teams/webexp/trusted.asc  "
            "signing key has expired",
            PATH=path,
        )

    def test_job_summary_lists_every_commit_with_failures_first(self) -> None:
        """Write one table row per commit to the job summary, failed commits first, no names or emails."""
        trusted = self.create_commit("Trusted change", change="trusted\n")
        unsigned = self.create_commit("Unsigned change", signed=False, change="unsigned\n")
        other = self.create_commit("Other group change", signer=self.other_group_fingerprint, change="other\n")
        result = self.run_verifier()
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        summary = self.summary.read_text(encoding="utf-8")
        link = "https://github.example.invalid/example/test-repository/commit/"
        rows = [line for line in summary.splitlines() if line.startswith("| ❌") or line.startswith("| ✅")]
        self.assertEqual(
            rows,
            [
                f"| ❌ | [`{other[:12]}`]({link}{other}) | `{self.other_group_fingerprint}` "
                "| `trusted-gpg-keys/teams/secops/other.asc` "
                "| signing key is not in an allowed signer group (allowed: webexp) |",
                f"| ❌ | [`{unsigned[:12]}`]({link}{unsigned}) | — | — | commit is not signed |",
                f"| ✅ | [`{trusted[:12]}`]({link}{trusted}) | `{self.trusted_fingerprint}` "
                "| `trusted-gpg-keys/teams/webexp/trusted.asc` |  |",
            ],
        )
        self.assertIn("❌ 2 of 3 commit(s) failed verification.", summary)
        self.assertIn("Allowed signer groups: `webexp`", summary)
        self.assertNotIn("@", summary + result.stdout)

    def test_job_summary_reports_configuration_errors(self) -> None:
        """Show an error that stops verification before any commit in the job summary too."""
        self.set_signer_property(MISSING)
        self.create_commit("Trusted change", change="trusted\n")
        self.assertNotEqual(self.run_verifier().returncode, 0)
        self.assertIn("has no 'valid-signatures' custom property", self.summary.read_text(encoding="utf-8"))

    def test_github_signed_clean_merge_is_accepted(self) -> None:
        """Allow GitHub to sign only a reproducible merge of trusted parent histories."""
        self.run_fixture_git("checkout", "-qb", "feature")
        self.create_commit("Trusted feature", change="feature\n")
        self.run_fixture_git("checkout", "-q", "master")
        (self.repo / "base-update").write_text("base update\n", encoding="utf-8")
        self.create_commit("Trusted base update")
        self.run_fixture_git(
            "merge", "--no-ff", f"-S{self.github_fingerprint}", "-qm", "GitHub merge", "feature"
        )
        merge = self.run_fixture_git("rev-parse", "HEAD").stdout.strip()
        result = self.run_verifier()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(
            f"\n{merge}  {self.github_fingerprint}  trusted-gpg-keys/github/github-web-flow.asc\n",
            result.stdout,
        )

    def test_github_signed_single_parent_commit_is_rejected(self) -> None:
        """Do not authorize meaningful web-flow commits with the GitHub key."""
        self.create_commit("GitHub web edit", signer=self.github_fingerprint, change="web edit\n")
        self.assert_verification_rejected("GitHub-signed commit is not a two-parent merge")

    def test_github_signed_merge_with_extra_content_is_rejected(self) -> None:
        """Reject an evil merge even when its signature and both parents are trusted."""
        self.run_fixture_git("checkout", "-qb", "feature")
        self.create_commit("Trusted feature", change="feature\n")
        self.run_fixture_git("checkout", "-q", "master")
        (self.repo / "base-update").write_text("base update\n", encoding="utf-8")
        self.create_commit("Trusted base update")
        self.run_fixture_git("merge", "--no-ff", "--no-commit", "feature")
        (self.repo / "unexpected").write_text("not present in either parent\n", encoding="utf-8")
        self.create_commit("Evil merge", signer=self.github_fingerprint)
        self.assert_verification_rejected("contains changes beyond the clean parent merge")

    def test_github_key_in_signer_group_is_rejected(self) -> None:
        """Never let a signer group trust the GitHub web-flow key for ordinary commits."""
        (self.verifier.parent / "trusted-gpg-keys" / "teams" / "webexp" / "github.asc").write_text(
            self.export_public_key(self.github_fingerprint), encoding="utf-8"
        )
        self.create_commit("Trusted change", change="trusted\n")
        self.assert_verification_rejected("GitHub web-flow keys must not be configured as contributor signers")

    def test_github_signed_clean_merge_does_not_hide_unsigned_parent(self) -> None:
        """Continue checking every introduced commit behind an allowed merge."""
        self.run_fixture_git("checkout", "-qb", "feature")
        self.create_commit("Unsigned feature", signed=False, change="unsigned feature\n")
        self.run_fixture_git("checkout", "-q", "master")
        self.run_fixture_git(
            "merge", "--no-ff", f"-S{self.github_fingerprint}", "-qm", "GitHub merge", "feature"
        )
        self.assert_verification_rejected("commit is not signed")

    def test_base_only_commits_are_not_validated(self) -> None:
        """Ignore unsigned commits introduced only by an advanced base branch."""
        self.run_fixture_git("checkout", "-qb", "pull-request")
        head = self.create_commit("Trusted pull-request change", change="trusted\n")
        self.run_fixture_git("checkout", "-q", "master")
        advanced_base = self.create_commit("Unsigned base change", signed=False, change="base-only\n")
        result = self.run_verifier(head=head, base=advanced_base)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_property_is_read_from_api_on_each_run(self) -> None:
        """Query the live custom property with the workflow token every run."""
        self.create_commit("Trusted change", change="trusted\n")
        self.assertEqual(self.run_verifier().returncode, 0)
        self.set_signer_property(["secops"])
        self.assert_verification_rejected("signing key is not in an allowed signer group (allowed: secops)")
        self.assertEqual(
            CustomPropertyApi.requests,
            [("/repos/example/test-repository/properties/values", f"Bearer {TEST_TOKEN}")] * 2,
        )

    def test_any_listed_group_may_sign(self) -> None:
        """Trust the union of all groups named in the property."""
        self.set_signer_property(["secops", "webexp"])
        self.create_commit("Trusted change", change="trusted\n")
        self.create_commit("Second group change", signer=self.other_group_fingerprint, change="secops\n")
        result = self.run_verifier()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_single_string_value_is_accepted(self) -> None:
        """Accept a single-select or string property naming one group."""
        self.set_signer_property("webexp")
        self.create_commit("Trusted change", change="trusted\n")
        result = self.run_verifier()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_missing_property_is_rejected(self) -> None:
        """Fail closed when the repository has no signer-group property."""
        self.set_signer_property(MISSING)
        self.assert_verification_rejected("has no 'valid-signatures' custom property")

    def test_unset_property_is_rejected(self) -> None:
        """Treat a property defined without a value for this repository as missing."""
        self.set_signer_property(None)
        self.assert_verification_rejected("has no 'valid-signatures' custom property")

    def test_empty_property_is_rejected(self) -> None:
        """Fail closed when the property lists no groups."""
        self.set_signer_property([])
        self.assert_verification_rejected("is empty")

    def test_path_like_group_is_rejected(self) -> None:
        """Never let a property value escape the trusted-gpg-keys/teams directory."""
        self.set_signer_property(["../webexp"])
        self.assert_verification_rejected("invalid signer group '../webexp'")

    def test_group_without_key_directory_is_rejected(self) -> None:
        """Fail when a listed group has no public-key directory."""
        self.set_signer_property(["webexp", "qa"])
        self.assert_verification_rejected("configured signer group 'qa' has no public-key directory")

    def test_missing_commit_range_is_rejected(self) -> None:
        """Require both ends of the pull request's commit range."""
        for variable in ("BASE_SHA", "HEAD_SHA"):
            with self.subTest(variable=variable):
                self.assert_verification_rejected(f"{variable} is required", **{variable: ""})

    def test_api_error_is_rejected(self) -> None:
        """Fail closed when the custom properties cannot be read."""
        CustomPropertyApi.status = 404
        CustomPropertyApi.body = {"message": "Not Found"}
        self.assert_verification_rejected("HTTP 404")

    def test_missing_token_is_rejected(self) -> None:
        """Require a token to read the custom property."""
        self.assert_verification_rejected("GITHUB_TOKEN is required", GITHUB_TOKEN="")

    def test_dot_segments_in_repository_are_rejected(self) -> None:
        """Never build an API path from '.' or '..' repository segments."""
        self.assert_verification_rejected(
            "invalid GITHUB_REPOSITORY value", GITHUB_REPOSITORY="../properties"
        )
        self.assertEqual(CustomPropertyApi.requests, [])

    def test_insecure_api_url_is_rejected(self) -> None:
        """Never send the token to a non-HTTPS remote API URL."""
        self.assert_verification_rejected(
            "must be an HTTPS URL", GITHUB_API_URL="http://api.example.invalid"
        )

    def test_merge_group_event_is_rejected(self) -> None:
        """Fail on merge-queue runs, which are not supported, before reading anything."""
        self.create_commit("Trusted change", change="trusted\n")
        self.assert_verification_rejected(
            "the merge_group event is not supported", GITHUB_EVENT_NAME="merge_group"
        )
        self.assertEqual(CustomPropertyApi.requests, [])

    def test_token_is_not_forwarded_on_redirect(self) -> None:
        """Send the token only to the properties URL, never to a redirect target."""
        CustomPropertyApi.redirect_to = f"http://localhost:{self.api.server_port}/elsewhere"
        CustomPropertyApi.status = 401
        CustomPropertyApi.body = {"message": "Requires authentication"}
        self.assert_verification_rejected("HTTP 401")
        self.assertEqual(
            CustomPropertyApi.requests,
            [
                ("/repos/example/test-repository/properties/values", f"Bearer {TEST_TOKEN}"),
                ("/elsewhere", None),
            ],
        )

    def test_token_is_not_passed_to_subprocesses(self) -> None:
        """Keep the workflow token out of every git and gpg child process."""
        leaks = self.root / "leaks"
        path = self.wrap_tools({
            tool: f'[ -n "$GITHUB_TOKEN" ] && echo {tool} >> "{leaks}"\n' for tool in ("git", "gpg")
        })
        self.create_commit("Trusted change", change="trusted\n")
        result = self.run_verifier(PATH=path)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(leaks.exists(), leaks.read_text() if leaks.exists() else "")


class SignatureStatusTest(unittest.TestCase):
    """Map GnuPG status lines that are hard to produce in a fixture to reported problems."""

    PRIMARY = "A" * 40
    SUBKEY = "B" * 24 + "1234567890ABCDEF"
    KEY_FILE = "trusted-gpg-keys/teams/webexp/alice.asc"

    def verify(self, status: str, returncode: int = 1) -> verifier.CommitResult:
        """Verify a commit whose git verify-commit output is the given GnuPG status."""
        completed = subprocess.CompletedProcess([], returncode, stdout=status, stderr="")
        key_index = {
            key: (self.PRIMARY, self.KEY_FILE)
            for key in (self.PRIMARY, self.SUBKEY, self.SUBKEY[-16:])
        }
        with patch.object(verifier, "unsupported_signature", return_value=""), \
                patch.object(verifier, "run_command", return_value=completed):
            return verifier.verify_commit_signature(
                "c" * 40, {}, {self.PRIMARY}, key_index, ("webexp",), "gpgsig"
            )

    def test_revoked_key(self) -> None:
        """Report a revoked signing key with its primary fingerprint and file."""
        result = self.verify(
            "[GNUPG:] NEWSIG\n"
            "[GNUPG:] REVKEYSIG 1234567890ABCDEF Alice <alice@example.invalid>\n"
            f"[GNUPG:] VALIDSIG {self.SUBKEY} 2026-01-01 1 0 4 0 22 10 00 {self.PRIMARY}\n"
        )
        self.assertEqual(
            (result.key, result.key_file, result.problem),
            (self.PRIMARY, self.KEY_FILE, "signing key is revoked"),
        )

    def test_bad_signature(self) -> None:
        """Resolve the key ID of a bad signature to its primary key."""
        result = self.verify("[GNUPG:] NEWSIG\n[GNUPG:] BADSIG 1234567890ABCDEF Alice <alice@example.invalid>\n")
        self.assertEqual(
            (result.key, result.key_file, result.problem),
            (self.PRIMARY, self.KEY_FILE, "bad signature: the commit does not match what was signed"),
        )

    def test_two_valid_signatures_are_rejected(self) -> None:
        """Keep requiring exactly one valid signature."""
        valid = f"[GNUPG:] VALIDSIG {self.SUBKEY} 2026-01-01 1 0 4 0 22 10 00 {self.PRIMARY}\n"
        result = self.verify(valid * 2, returncode=0)
        self.assertEqual(result.problem, "GPG did not report exactly one valid signature")


if __name__ == "__main__":
    unittest.main()
