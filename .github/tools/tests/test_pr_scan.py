"""The scan steps of the PR workflow, run with the installed Socket CLI against the stub API."""
import unittest

from socket_stub import package
from support import PR_WORKFLOW, WorkflowTestCase

SCAN = "Scan the PR snapshot and update the PR comment"
CONFIRM = "Confirm that Socket compared the scan with the empty baseline"
BLOCK = ("malware", "error")
WARN = ("cve", "warn")


class PrScanTestCase(WorkflowTestCase):
    def scan(self, packages, head="feature", base="main", default="main", baseline=None):
        self.repository({head, base}, default)
        self.checkout(head)
        self.stub.next_scan = list(packages)
        if baseline is None:
            created = self.run_step(PR_WORKFLOW, "Create the empty baseline scan")
            self.assertEqual(created.returncode, 0, created.log)
            baseline = self.outputs()["scan_id"]
        self.baseline = baseline
        return self.run_step(
            PR_WORKFLOW, SCAN, cwd=self.candidate, BASELINE_SCAN_ID=baseline, PR_NUMBER="7",
            GH_API_TOKEN="test-token", GITHUB_EVENT_NAME="pull_request", GITHUB_REF="refs/pull/7/merge",
            GITHUB_SHA=self.commits[base], GITHUB_HEAD_REF=head, GITHUB_BASE_REF=base,
        )

    def confirm(self):
        return self.run_step(PR_WORKFLOW, CONFIRM, BASELINE_SCAN_ID=self.baseline)


class PrScanTests(PrScanTestCase):
    def test_no_findings_pass_without_a_comment(self):
        result = self.scan([package("left-pad", "1.0.0")])
        self.assertEqual(result.returncode, 0, result.log)
        self.assertEqual(self.confirm().returncode, 0)
        self.assertEqual(self.stub.comments, [])

    def test_warn_finding_passes_and_is_listed_in_the_comment(self):
        result = self.scan([package("left-pad", "1.0.0", WARN)])
        self.assertEqual(result.returncode, 0, result.log)
        self.assertEqual(self.confirm().returncode, 0)
        self.assertEqual(len(self.stub.comments), 1)
        self.assertIn("left-pad", self.stub.comments[0])

    def test_block_finding_fails_and_is_listed_in_the_comment(self):
        result = self.scan([package("left-pad", "1.0.0", BLOCK)])
        self.assertEqual(result.returncode, 1, result.log)
        self.assertEqual(self.confirm().returncode, 0)
        self.assertIn("left-pad", self.stub.comments[0])
        self.assertIn(f"/diff/{self.baseline}/", self.report()["diff_url"])

    def test_every_package_of_the_snapshot_is_reported_not_only_changed_ones(self):
        result = self.scan([package("old", "1.0.0", BLOCK), package("other", "2.0.0", WARN)])
        self.assertEqual(result.returncode, 1, result.log)
        self.assertEqual(len(self.report()["new_alerts"]), 2)

    def test_socket_error_fails_and_counts_as_not_scanned(self):
        self.stub.fail.add("/diff")  # both the comparison and its older fallback
        result = self.scan([package("left-pad", "1.0.0")])
        self.assertEqual(result.returncode, 3, result.log)
        confirm = self.confirm()
        self.assertEqual(confirm.returncode, 3)
        self.assertIn("Treat this PR as not scanned", confirm.log)

    def test_comparison_falls_back_to_the_older_endpoint(self):
        self.stub.fail.add("/diff-scans")
        result = self.scan([package("left-pad", "1.0.0", BLOCK)])
        self.assertEqual(result.returncode, 1, result.log)
        self.assertEqual(self.confirm().returncode, 0)

    def test_scan_names_the_pr_branch_commit_and_number(self):
        self.scan([package("left-pad", "1.0.0")])
        scan = self.created_scan()
        self.assertEqual(scan["branch"], "feature")
        self.assertEqual(scan["commit_hash"], self.commits["feature"])
        self.assertEqual(scan["pull_request"], "7")

    # A PR scan must never become the head scan of a branch.

    def assert_not_head_scan(self):
        scan = self.created_scan()
        self.assertEqual((scan["make_default_branch"], scan["set_as_pending_head"]), ("False", "False"), scan)

    def test_pr_from_a_feature_branch_is_not_the_head_scan(self):
        self.scan([package("left-pad", "1.0.0")])
        self.assert_not_head_scan()

    def test_pr_from_the_default_branch_is_not_the_head_scan(self):
        # "Dev to main": develop is the default branch in GitHub and the PR head.
        self.scan([package("left-pad", "1.0.0")], head="develop", base="main", default="develop")
        self.assert_not_head_scan()

    def test_pr_into_the_default_branch_is_not_the_head_scan(self):
        self.scan([package("left-pad", "1.0.0")], head="feature", base="develop", default="develop")
        self.assert_not_head_scan()


class BaselineTests(PrScanTestCase):
    """What the empty baseline changes, compared with the head scan of the repository.

    CLI 2.13.2 lost the findings of an updated package when it compared with the head
    scan. These tests show what the installed CLI does in both modes.
    """

    def scan_against(self, baseline, head_packages, pr_packages):
        self.stub.scans["head-scan"] = list(head_packages)
        self.stub.scans["empty"] = []
        return self.scan(pr_packages, baseline=baseline)

    def test_block_on_an_updated_package_is_found_with_the_empty_baseline(self):
        result = self.scan_against("empty", [package("lib", "1.0", BLOCK)], [package("lib", "1.1", BLOCK)])
        self.assertEqual(result.returncode, 1, result.log)
        self.assertIn("lib", self.stub.comments[0])

    def test_block_on_an_updated_package_is_found_with_the_head_scan(self):
        result = self.scan_against("head-scan", [package("lib", "1.0", BLOCK)], [package("lib", "1.1", BLOCK)])
        self.assertEqual(result.returncode, 1, result.log)
        self.assertIn("lib", self.stub.comments[0])

    def test_block_on_an_unchanged_package_is_found_with_the_head_scan(self):
        result = self.scan_against("head-scan", [package("lib", "1.0", BLOCK)], [package("lib", "1.0", BLOCK)])
        self.assertEqual(result.returncode, 1, result.log)
        self.assertIn("lib", self.stub.comments[0])

    def test_warn_on_an_updated_package_is_listed_with_the_head_scan(self):
        result = self.scan_against("head-scan", [package("lib", "1.0", WARN)], [package("lib", "1.1", WARN)])
        self.assertEqual(result.returncode, 0, result.log)
        self.assertIn("lib", self.stub.comments[0])

    def test_new_block_next_to_old_packages_is_found_with_the_head_scan(self):
        result = self.scan_against(
            "head-scan", [package("lib", "1.0")], [package("lib", "1.0"), package("evil", "1.0", BLOCK)]
        )
        self.assertEqual(result.returncode, 1, result.log)
        self.assertIn("evil", self.stub.comments[0])


if __name__ == "__main__":
    unittest.main()
