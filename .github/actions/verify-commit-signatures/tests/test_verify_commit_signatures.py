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
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


ACTION_DIRECTORY = Path(__file__).resolve().parent.parent
VERIFIER = ACTION_DIRECTORY / "verify_commit_signatures.py"
TEST_TOKEN = "test-token"
MISSING = object()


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
        self.root = Path(self.temporary.name)
        self.gpg_home = self.root / "signing-gnupg"
        self.gpg_home.mkdir(mode=0o700)
        self.gpg_env = os.environ | {"GNUPGHOME": str(self.gpg_home)}
        self.trusted_fingerprint = self.generate_signing_key("Trusted signer <trusted@example.invalid>")
        self.unknown_fingerprint = self.generate_signing_key("Unknown signer <unknown@example.invalid>")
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
        (team_keys / "secops" / "unknown.asc").write_text(
            self.export_public_key(self.unknown_fingerprint), encoding="utf-8"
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

        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.run_fixture_git("init", "-q", "-b", "master")
        self.run_fixture_git("config", "user.name", "Verifier test")
        self.run_fixture_git("config", "user.email", "verifier@example.invalid")
        self.run_fixture_git("config", "user.signingkey", self.trusted_fingerprint)

        (self.repo / "README").write_text("base\n", encoding="utf-8")
        self.run_fixture_git("add", ".")
        self.run_fixture_git("-c", "commit.gpgsign=false", "commit", "-qm", "base")
        self.base = self.run_fixture_git("rev-parse", "HEAD").stdout.strip()

    def tearDown(self) -> None:
        """Remove the temporary test fixture."""
        self.temporary.cleanup()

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
            cwd=self.repo if hasattr(self, "repo") else None,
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
        command = ["commit", "--allow-empty", "-qm", message]
        if signed:
            command.insert(0, f"-c")
            command.insert(1, f"user.signingkey={signer or self.trusted_fingerprint}")
            command.insert(2, "-c")
            command.insert(3, "commit.gpgsign=true")
        else:
            command.insert(0, "-c")
            command.insert(1, "commit.gpgsign=false")
        self.run_fixture_git(*command)
        return self.run_fixture_git("rev-parse", "HEAD").stdout.strip()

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
                "GNUPGHOME": str(self.gpg_home),
            } | overrides,
            check=False,
        )

    def assert_verification_rejected(self, expected: str, head: str | None = None) -> None:
        """Assert that verification fails and emits the expected explanation."""
        result = self.run_verifier(head)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(expected, result.stdout + result.stderr)

    def test_trusted_signed_commit_is_accepted(self) -> None:
        """Accept a PR commit signed by the configured public key."""
        self.create_commit("Trusted change", change="trusted\n")
        result = self.run_verifier()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_unknown_signer_is_rejected(self) -> None:
        """Reject a PR commit signed by a key outside the allowed group."""
        self.create_commit("Unknown change", signer=self.unknown_fingerprint, change="unknown\n")
        self.assert_verification_rejected("unverifiable GPG signature")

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
        result = self.run_verifier()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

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

    def test_github_signed_clean_merge_does_not_hide_unsigned_parent(self) -> None:
        """Continue checking every introduced commit behind an allowed merge."""
        self.run_fixture_git("checkout", "-qb", "feature")
        self.create_commit("Unsigned feature", signed=False, change="unsigned feature\n")
        self.run_fixture_git("checkout", "-q", "master")
        self.run_fixture_git(
            "merge", "--no-ff", f"-S{self.github_fingerprint}", "-qm", "GitHub merge", "feature"
        )
        self.assert_verification_rejected("invalid, expired, revoked, or unverifiable GPG signature")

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
        self.assert_verification_rejected("unverifiable GPG signature")
        self.assertEqual(
            CustomPropertyApi.requests,
            [("/repos/example/test-repository/properties/values", f"Bearer {TEST_TOKEN}")] * 2,
        )

    def test_any_listed_group_may_sign(self) -> None:
        """Trust the union of all groups named in the property."""
        self.set_signer_property(["secops", "webexp"])
        self.create_commit("Trusted change", change="trusted\n")
        self.create_commit("Second group change", signer=self.unknown_fingerprint, change="secops\n")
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

    def test_api_error_is_rejected(self) -> None:
        """Fail closed when the custom properties cannot be read."""
        CustomPropertyApi.status = 404
        CustomPropertyApi.body = {"message": "Not Found"}
        self.assert_verification_rejected("HTTP 404")

    def test_missing_token_is_rejected(self) -> None:
        """Require a token to read the custom property."""
        self.assert_verification_rejected_with("GITHUB_TOKEN is required", GITHUB_TOKEN="")

    def test_dot_segments_in_repository_are_rejected(self) -> None:
        """Never build an API path from '.' or '..' repository segments."""
        self.assert_verification_rejected_with(
            "invalid GITHUB_REPOSITORY value", GITHUB_REPOSITORY="../properties"
        )
        self.assertEqual(CustomPropertyApi.requests, [])

    def test_insecure_api_url_is_rejected(self) -> None:
        """Never send the token to a non-HTTPS remote API URL."""
        self.assert_verification_rejected_with(
            "must be an HTTPS URL", GITHUB_API_URL="http://api.example.invalid"
        )

    def test_merge_queue_squash_commit_gets_merge_method_hint(self) -> None:
        """Explain how to configure a merge queue that produces GitHub-signed squash commits."""
        self.create_commit("Queue squash", signer=self.github_fingerprint, change="squash\n")
        self.assert_verification_rejected_with(
            "configure the merge queue to use the 'Merge commit' method",
            GITHUB_EVENT_NAME="merge_group",
        )

    def test_merge_queue_merge_commits_are_accepted(self) -> None:
        """Accept a merge group built from GitHub-signed clean merges of trusted PR commits."""
        self.run_fixture_git("checkout", "-qb", "first-pr")
        first = self.create_commit("First PR", change="first\n")
        self.run_fixture_git("checkout", "-q", "master")
        self.run_fixture_git("checkout", "-qb", "second-pr")
        (self.repo / "second").write_text("second\n", encoding="utf-8")
        second = self.create_commit("Second PR")
        self.run_fixture_git("checkout", "-q", "master")
        self.run_fixture_git("checkout", "-qb", "gh-readonly-queue/master/pr-2")
        self.run_fixture_git("merge", "--no-ff", f"-S{self.github_fingerprint}", "-qm", "Merge PR 1", first)
        self.run_fixture_git("merge", "--no-ff", f"-S{self.github_fingerprint}", "-qm", "Merge PR 2", second)
        result = self.run_verifier(GITHUB_EVENT_NAME="merge_group")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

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
        wrappers = self.root / "wrappers"
        wrappers.mkdir()
        leaks = self.root / "leaks"
        for tool in ("git", "gpg"):
            wrapper = wrappers / tool
            wrapper.write_text(
                "#!/bin/sh\n"
                f'[ -n "$GITHUB_TOKEN" ] && echo {tool} >> "{leaks}"\n'
                f'exec "{shutil.which(tool)}" "$@"\n',
                encoding="utf-8",
            )
            wrapper.chmod(0o755)
        self.create_commit("Trusted change", change="trusted\n")
        result = self.run_verifier(PATH=f"{wrappers}{os.pathsep}{os.environ['PATH']}")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(leaks.exists(), leaks.read_text() if leaks.exists() else "")

    def test_pull_request_squash_commit_has_no_merge_queue_hint(self) -> None:
        """Show the merge-queue hint only for merge_group runs."""
        self.create_commit("GitHub web edit", signer=self.github_fingerprint, change="web edit\n")
        result = self.run_verifier()
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("GitHub-signed commit is not a two-parent merge", result.stderr)
        self.assertNotIn("merge queue", result.stdout + result.stderr)

    def assert_verification_rejected_with(self, expected: str, **overrides: str) -> None:
        """Assert failure with environment overrides and the expected explanation."""
        result = self.run_verifier(**overrides)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(expected, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
