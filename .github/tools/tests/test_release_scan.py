"""The scan step of the release workflow, run with the installed Socket CLI against the stub API."""
import unittest

from socket_stub import package
from support import RELEASE_WORKFLOW, WorkflowTestCase


class ReleaseScanTests(WorkflowTestCase):
    def scan(self, branches, default, release_from, packages=(), **env):
        self.repository(branches, default)
        self.checkout(release_from)
        self.stub.next_scan = list(packages)
        baseline = self.run_step(RELEASE_WORKFLOW, "Create the empty baseline scan")
        self.assertEqual(baseline.returncode, 0, baseline.log)
        self.baseline = self.outputs()["scan_id"]
        # The release run itself starts on the default branch, whatever is released.
        result = self.run_step(
            RELEASE_WORKFLOW, "Scan the release commit", cwd=self.candidate,
            BASELINE_SCAN_ID=self.baseline, REPO_DEFAULT_BRANCH=default,
            GITHUB_REF=f"refs/heads/{default}", GITHUB_SHA=self.commits[default],
            GITHUB_EVENT_NAME="workflow_dispatch", **env,
        )
        self.status = self.outputs().get("status")
        return result

    def verdict(self):
        self.run_step(RELEASE_WORKFLOW, "Decide the verdict", STATUS=self.status, BASELINE_SCAN_ID=self.baseline)
        return self.outputs()["verdict"]

    def assert_head_scan(self, expected):
        scan = self.created_scan()
        self.assertEqual(
            (scan["make_default_branch"], scan["set_as_pending_head"]), (str(expected), str(expected)), scan
        )

    # Which release becomes the head scan of the repository in Socket.

    def test_release_from_main_is_the_head_scan(self):
        self.scan(["main", "develop"], "develop", "main")
        self.assert_head_scan(True)

    def test_release_from_develop_is_not_the_head_scan_when_main_exists(self):
        # develop is the default branch in GitHub here, as in most of our repositories.
        self.scan(["main", "develop"], "develop", "develop")
        self.assert_head_scan(False)

    def test_release_from_master_is_the_head_scan(self):
        self.scan(["master", "develop"], "develop", "master")
        self.assert_head_scan(True)

    def test_release_from_develop_is_the_head_scan_without_main_and_master(self):
        self.scan(["develop", "feature"], "develop", "develop")
        self.assert_head_scan(True)

    def test_default_branch_is_the_head_scan_when_main_and_master_both_exist(self):
        self.scan(["main", "master"], "master", "master")
        self.assert_head_scan(True)

    def test_main_is_not_the_head_scan_when_master_also_exists_and_is_default(self):
        self.scan(["main", "master"], "master", "main")
        self.assert_head_scan(False)

    def test_release_from_another_branch_is_not_the_head_scan(self):
        self.scan(["main", "release"], "main", "release")
        self.assert_head_scan(False)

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
        self.assertIn(f"/diff/{self.baseline}/", self.report()["diff_url"])

    def test_socket_error_is_not_scanned(self):
        self.repository(["main"], "main")
        self.checkout("main")
        self.stub.fail.add("/full-scans")
        baseline = self.run_step(RELEASE_WORKFLOW, "Create the empty baseline scan")
        self.assertNotEqual(baseline.returncode, 0)
        self.assertNotIn("scan_id", self.outputs())

    def test_failed_comparison_is_not_scanned(self):
        self.stub.fail.add("/diff")  # both the comparison and its older fallback
        self.scan(["main"], "main", "main", [package("left-pad", "1.0.0", ("malware", "error"))])
        self.assertEqual(self.status, "3")
        self.assertEqual(self.verdict(), "not-scanned")


if __name__ == "__main__":
    unittest.main()
