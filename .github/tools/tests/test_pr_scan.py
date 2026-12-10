"""The scan steps of the PR workflow, run with the installed Socket CLI against the stub API."""
import unittest

from socket_stub import package
from support import PR_WORKFLOW, WorkflowTestCase

SCAN = "Scan the PR snapshot and update the PR comment"
CONFIRM = "Confirm that Socket compared the scan with a baseline"
BLOCK = ("malware", "error")
WARN = ("cve", "warn")


class PrScanTestCase(WorkflowTestCase):
    def scan(self, packages, head="feature", base="main", default="main", head_scan=()):
        """Scan a PR. head_scan: the packages of the repository's head scan, None for no head scan."""
        self.repository({head, base}, default)
        self.checkout(head)
        if head_scan is not None:
            self.stub.scans["head-scan"] = list(head_scan)
            self.stub.head_scan_id = "head-scan"
        self.stub.next_scan = list(packages)
        return self.run_step(
            PR_WORKFLOW, SCAN, cwd=self.candidate, PR_NUMBER="7",
            GH_API_TOKEN="test-token", GITHUB_EVENT_NAME="pull_request", GITHUB_REF="refs/pull/7/merge",
            GITHUB_SHA=self.commits[base], GITHUB_HEAD_REF=head, GITHUB_BASE_REF=base,
        )

    def confirm(self):
        return self.run_step(PR_WORKFLOW, CONFIRM)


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

    def test_pr_is_compared_with_the_head_scan_of_the_repository(self):
        self.scan([package("left-pad", "1.0.0")], head_scan=[package("left-pad", "1.0.0")])
        self.assertIn("/diff/head-scan/", self.report()["diff_url"])

    def test_baseline_is_the_newest_scan_of_the_same_type_on_the_default_branch(self):
        self.stub.default_branch = "develop"
        self.scan([package("left-pad", "1.0.0")], head_scan=[package("left-pad", "1.0.0")])
        lookups = [query for method, path, query in self.stub.requests
                   if method == "GET" and path.endswith("/full-scans")]
        self.assertEqual(len(lookups), 1, lookups)
        self.assertEqual(
            {key: lookups[0][key] for key in ("repo", "branch", "scan_type", "direction")},
            {"repo": "test-repo", "branch": "develop", "scan_type": "socket", "direction": "desc"},
        )
        self.assertIn("/diff/head-scan/", self.report()["diff_url"])

    def test_baseline_lookup_refused_by_socket_fails_the_scan(self):
        self.stub.fail.add("/repos/")
        result = self.scan([package("left-pad", "1.0.0")])
        self.assertEqual(result.returncode, 3, result.log)
        self.assertEqual(self.confirm().returncode, 3)

    def test_repository_without_a_head_scan_is_compared_with_an_empty_scan(self):
        result = self.scan([package("left-pad", "1.0.0", BLOCK)], head_scan=None)
        self.assertEqual(result.returncode, 1, result.log)
        self.assertEqual(self.confirm().returncode, 0)
        self.assertIn("left-pad", self.stub.comments[0])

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

    def test_missing_api_key_fails_before_the_scan(self):
        self.env["SOCKET_SECURITY_API_KEY"] = ""
        result = self.scan([package("left-pad", "1.0.0")])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SOCKET_SECURITY_API_KEY is not available", result.log)
        self.assertEqual(self.stub.created_scans(), [])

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


class ExistingFindingsTests(PrScanTestCase):
    """Findings that are in the head scan already must be reported and must block.

    CLI 2.13.2 lost the findings of an updated package in this comparison, which is
    why the workflow used to compare with an empty scan of its own.
    """

    def test_block_on_an_updated_package_is_found(self):
        result = self.scan([package("lib", "1.1", BLOCK)], head_scan=[package("lib", "1.0", BLOCK)])
        self.assertEqual(result.returncode, 1, result.log)
        self.assertIn("lib", self.stub.comments[0])

    def test_block_on_an_unchanged_package_is_found(self):
        result = self.scan([package("lib", "1.0", BLOCK)], head_scan=[package("lib", "1.0", BLOCK)])
        self.assertEqual(result.returncode, 1, result.log)
        self.assertIn("lib", self.stub.comments[0])

    def test_warn_on_an_updated_package_is_listed(self):
        result = self.scan([package("lib", "1.1", WARN)], head_scan=[package("lib", "1.0", WARN)])
        self.assertEqual(result.returncode, 0, result.log)
        self.assertIn("lib", self.stub.comments[0])

    def test_new_block_next_to_old_packages_is_found(self):
        result = self.scan(
            [package("lib", "1.0"), package("evil", "1.0", BLOCK)], head_scan=[package("lib", "1.0")]
        )
        self.assertEqual(result.returncode, 1, result.log)
        self.assertIn("evil", self.stub.comments[0])

    def test_every_finding_of_the_snapshot_is_in_the_report(self):
        result = self.scan(
            [package("old", "1.0", BLOCK), package("kept", "2.0", WARN), package("new", "1.0", WARN)],
            head_scan=[package("old", "0.9", BLOCK), package("kept", "2.0", WARN)],
        )
        self.assertEqual(result.returncode, 1, result.log)
        self.assertEqual(sorted(alert["pkg_name"] for alert in self.report()["new_alerts"]), ["kept", "new", "old"])


if __name__ == "__main__":
    unittest.main()
