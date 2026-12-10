"""The scan step of the release workflow, run with the installed Socket CLI against the stub API."""
import unittest

from socket_stub import package
from support import RELEASE_WORKFLOW, WorkflowTestCase


class ReleaseScanTests(WorkflowTestCase):
    def scan(self, branches, default, release_from, packages=(), head_scan=(), **env):
        self.repository(branches, default)
        self.checkout(release_from)
        self.stub.scans["head-scan"] = list(head_scan)
        self.stub.head_scan_id = "head-scan"
        self.stub.next_scan = list(packages)
        # The release run itself starts on the default branch, whatever is released.
        result = self.run_step(
            RELEASE_WORKFLOW, "Scan the release commit", cwd=self.candidate,
            GITHUB_REF=f"refs/heads/{default}", GITHUB_SHA=self.commits[default],
            GITHUB_EVENT_NAME="workflow_dispatch", **env,
        )
        self.status = self.outputs().get("status")
        return result

    def verdict(self):
        self.run_step(RELEASE_WORKFLOW, "Decide the verdict", STATUS=self.status)
        return self.outputs()["verdict"]

    # The regular scan of the default branch owns the head scan: a release never replaces it.

    def test_release_is_never_the_head_scan(self):
        cases = [
            (["main", "develop"], "develop", "main"), (["main", "develop"], "develop", "develop"),
            (["master", "develop"], "develop", "master"), (["develop", "feature"], "develop", "develop"),
            (["main"], "main", "main"), (["main", "release"], "main", "release"),
        ]
        for branches, default, release_from in cases:
            with self.subTest(default=default, release_from=release_from):
                self.setUp()
                self.scan(branches, default, release_from)
                scan = self.created_scan()
                self.assertEqual((scan["make_default_branch"], scan["set_as_pending_head"]), ("False", "False"), scan)
                self.doCleanups()

    def test_scan_names_the_released_branch_and_commit(self):
        self.scan(["main", "develop"], "develop", "main")
        scan = self.created_scan()
        self.assertEqual(scan["repo"], "test-repo")
        self.assertEqual(scan["branch"], "main")
        self.assertEqual(scan["commit_hash"], self.commits["main"])
        self.assertEqual(scan["commit_message"].strip(), "commit on main")
        self.assertNotIn("pull_request", scan)

    # The verdict.

    def test_no_findings_pass(self):
        result = self.scan(["main"], "main", "main", [package("left-pad", "1.0.0")])
        self.assertEqual(self.status, "0", result.log)
        self.assertEqual(self.verdict(), "pass")

    def test_warn_finding_passes(self):
        self.scan(["main"], "main", "main", [package("left-pad", "1.0.0", ("cve", "warn"))])
        self.assertEqual(self.status, "0")
        self.assertEqual(self.verdict(), "pass")
        self.assertEqual(len(self.report()["new_alerts"]), 1)

    def test_block_finding_blocks(self):
        self.scan(["main"], "main", "main", [package("left-pad", "1.0.0", ("malware", "error"))])
        self.assertEqual(self.status, "1")
        self.assertEqual(self.verdict(), "block")
        self.assertIn("/diff/head-scan/", self.report()["diff_url"])

    def test_block_that_is_in_the_head_scan_already_blocks(self):
        block = ("malware", "error")
        self.scan(["main"], "main", "main", [package("lib", "1.1", block)], head_scan=[package("lib", "1.0", block)])
        self.assertEqual(self.status, "1")
        self.assertEqual(self.verdict(), "block")

    def test_missing_api_key_is_not_scanned(self):
        self.env["SOCKET_SECURITY_API_KEY"] = ""
        result = self.scan(["main"], "main", "main")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.stub.created_scans(), [])

    def test_failed_comparison_is_not_scanned(self):
        self.stub.fail.add("/diff")  # both the comparison and its older fallback
        self.scan(["main"], "main", "main", [package("left-pad", "1.0.0", ("malware", "error"))])
        self.assertEqual(self.status, "3")
        self.assertEqual(self.verdict(), "not-scanned")


if __name__ == "__main__":
    unittest.main()
