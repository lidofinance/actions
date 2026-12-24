#!/usr/bin/env python3
"""Unit tests for GPG public-key policy parsing and rotation limits."""

from __future__ import annotations

import io
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import verify_keys as policy
from src import gpg
from src import commands
from src.commands import VerificationError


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
        decode_error = UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid byte")
        with patch.object(commands.subprocess, "run", side_effect=decode_error):
            with self.assertRaisesRegex(VerificationError, "non-UTF-8 output"):
                commands.run_command("git", "show", "HEAD:binary.asc")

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
                findings = policy.collect_policy_findings(
                    None, snapshot, now
                )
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

        completed = subprocess.CompletedProcess([], 0, stdout="0" * 40 + "\n", stderr="")
        with patch.dict(os.environ, {"KEY_ROOT": "", "BASE_SHA": "HEAD"}), \
                patch.object(policy, "run_command", return_value=completed), \
                patch.object(policy, "build_key_snapshot", side_effect=record), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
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
        """Let the scheduled audit fail on problems that never block pull requests."""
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
        with patch.dict(os.environ, {"KEY_POLICY_MODE": "audits", "BASE_SHA": "HEAD"}), \
                redirect_stdout(output), redirect_stderr(io.StringIO()):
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
                findings = policy.collect_policy_findings(
                    None, snapshot, now
                )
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
        self.assertNotIn("signer group 'devops' is not used", messages)
        self.assertNotIn("contributor export added", messages)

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
