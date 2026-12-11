"""The parts of the Socket workflows that do not need a scan: retries, flags, the fork check."""
import json
import re
import shutil
import stat
import subprocess
import sys
import unittest
from pathlib import Path

from support import PR_WORKFLOW, RELEASE_WORKFLOW, ROOT, WorkflowTestCase, step

TOOLS = ROOT / ".github/tools"
sys.path.insert(0, str(TOOLS))
import update_socket_supported_files  # noqa: E402

PR_SCAN = "Scan the PR snapshot and update the PR comment"
RELEASE_SCAN = "Scan the release commit"
REACH_FLAGS = ["--reach", "--reach-disable-analytics", "--reach-version"]

# Stands in for socketcli: records its arguments and plays the next planned result.
FAKE_CLI = '''#!/usr/bin/env python3
import json, os, pathlib, sys
state = pathlib.Path(os.environ["FAKE_CLI_STATE"])
calls = json.loads(state.read_text()) if state.exists() else []
exit_code, writes_report = json.loads(os.environ["FAKE_CLI_PLAN"])[len(calls)]
calls.append({"args": sys.argv[1:], "facts_files": [str(p) for p in pathlib.Path(".").rglob(".socket.facts.json*")]})
state.write_text(json.dumps(calls))
if writes_report:
    pathlib.Path(sys.argv[sys.argv.index("--json-file") + 1]).write_text("{}")
elif "--reach" in sys.argv:
    pathlib.Path(".socket.facts.json").write_text("{}")  # what a failed analysis leaves behind
sys.exit(exit_code)
'''


class RetryTests(WorkflowTestCase):
    """When the first attempt gives no report, the scan is repeated without reachability."""

    def run_scan(self, workflow, name, plan, **env):
        self.repository(["main"], "main")
        self.checkout("main")
        (self.runner_temp / "socket").mkdir()
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        fake = bin_dir / "socketcli"
        fake.write_text(FAKE_CLI)
        fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
        self.path = f"{bin_dir}:{self.path}"
        state = self.root / "calls.json"
        result = self.run_step(
            workflow, name, cwd=self.candidate, FAKE_CLI_PLAN=json.dumps(plan), FAKE_CLI_STATE=str(state),
            BASELINE_SCAN_ID="base", PR_NUMBER="7", REACH_ENGINE_VERSION="1.2.3", REPO_DEFAULT_BRANCH="main",
            **{"REACHABILITY": "", **env},
        )
        self.calls = json.loads(state.read_text())
        return result

    def reach_flags(self, call):
        return [flag for flag in REACH_FLAGS if flag in self.calls[call]["args"]]

    def test_pr_scan_runs_with_reachability_and_the_pinned_engine(self):
        result = self.run_scan(PR_WORKFLOW, PR_SCAN, [[0, True]])
        self.assertEqual(result.returncode, 0, result.log)
        self.assertEqual(self.reach_flags(0), REACH_FLAGS)
        args = self.calls[0]["args"]
        self.assertEqual(args[args.index("--reach-version") + 1], "1.2.3")

    def test_pr_scan_repeats_without_reachability_after_exit_3_without_a_report(self):
        result = self.run_scan(PR_WORKFLOW, PR_SCAN, [[3, False], [1, True]])
        self.assertEqual(result.returncode, 1, result.log)
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(self.reach_flags(1), [])
        # The failed analysis leaves a facts file behind; the second scan must not upload it.
        self.assertEqual(self.calls[0]["facts_files"], [])
        self.assertEqual(self.calls[1]["facts_files"], [])
        self.assertTrue((self.runner_temp / "socket/reachability-fallback").exists())

    def test_pr_scan_does_not_repeat_when_exit_3_comes_with_a_report(self):
        result = self.run_scan(PR_WORKFLOW, PR_SCAN, [[3, True]])
        self.assertEqual(result.returncode, 3)
        self.assertEqual(len(self.calls), 1)

    def test_pr_scan_does_not_repeat_after_a_block(self):
        result = self.run_scan(PR_WORKFLOW, PR_SCAN, [[1, True]])
        self.assertEqual(result.returncode, 1)
        self.assertEqual(len(self.calls), 1)

    def test_pr_scan_without_reachability_is_not_repeated(self):
        for value in ("off", "OFF"):
            with self.subTest(value):
                self.setUp()
                result = self.run_scan(PR_WORKFLOW, PR_SCAN, [[3, False]], REACHABILITY=value)
                self.assertEqual(result.returncode, 3)
                self.assertEqual(len(self.calls), 1)
                self.assertEqual(self.reach_flags(0), [])
                self.doCleanups()

    def test_release_scan_repeats_after_exit_3_and_after_a_timeout(self):
        for exit_code in (3, 124):
            with self.subTest(exit_code):
                self.setUp()
                self.run_scan(RELEASE_WORKFLOW, RELEASE_SCAN, [[exit_code, False], [0, True]])
                self.assertEqual(len(self.calls), 2)
                self.assertEqual(self.reach_flags(0), REACH_FLAGS)
                self.assertEqual(self.reach_flags(1), [])
                self.assertEqual(self.outputs()["status"], "0")
                self.doCleanups()

    def test_release_scan_reports_the_exit_code_of_the_last_attempt(self):
        self.run_scan(RELEASE_WORKFLOW, RELEASE_SCAN, [[3, False], [3, False]])
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(self.outputs()["status"], "3")


class VerdictTests(WorkflowTestCase):
    def verdict(self, status, diff_url):
        socket = self.runner_temp / "socket"
        socket.mkdir(exist_ok=True)
        if diff_url is not None:
            (socket / "report.json").write_text(json.dumps({"diff_url": diff_url}))
        result = self.run_step(RELEASE_WORKFLOW, "Decide the verdict", STATUS=status, BASELINE_SCAN_ID="base")
        return self.outputs()["verdict"], result.returncode

    def test_release_verdicts(self):
        compared = "https://socket.dev/dashboard/org/o/diff/base/new"
        plain = "https://socket.dev/dashboard/org/o/sbom/new"
        cases = [
            ("0", compared, "pass", 0), ("1", compared, "block", 1), ("3", compared, "not-scanned", 1),
            ("0", plain, "not-scanned", 1), ("1", plain, "not-scanned", 1), ("0", None, "not-scanned", 1),
            ("124", None, "not-scanned", 1), ("", None, "not-scanned", 1),
        ]
        for status, diff_url, verdict, exit_code in cases:
            with self.subTest(status=status, diff_url=diff_url):
                self.setUp()
                self.assertEqual(self.verdict(status, diff_url), (verdict, exit_code))
                self.doCleanups()

    def test_pr_scan_without_a_comparison_counts_as_not_scanned(self):
        name = "Confirm that Socket compared the scan with the empty baseline"
        socket = self.runner_temp / "socket"
        socket.mkdir()
        self.assertEqual(self.run_step(PR_WORKFLOW, name, BASELINE_SCAN_ID="base").returncode, 3)
        (socket / "report.json").write_text('{"diff_url": "https://socket.dev/dashboard/org/o/sbom/new"}')
        self.assertEqual(self.run_step(PR_WORKFLOW, name, BASELINE_SCAN_ID="base").returncode, 3)
        (socket / "report.json").write_text('{"diff_url": "https://socket.dev/dashboard/org/o/diff/other/new"}')
        self.assertEqual(self.run_step(PR_WORKFLOW, name, BASELINE_SCAN_ID="base").returncode, 3)
        (socket / "report.json").write_text('{"diff_url": "https://socket.dev/dashboard/org/o/diff/base/new"}')
        self.assertEqual(self.run_step(PR_WORKFLOW, name, BASELINE_SCAN_ID="base").returncode, 0)


class InstalledCliTests(unittest.TestCase):
    """The workflows against the CLI release the lock file installs."""

    @classmethod
    def setUpClass(cls):
        cli = shutil.which("socketcli")
        assert cli, "socketcli is not installed"
        cls.python = Path(cli).read_text().splitlines()[0].removeprefix("#!").strip()

    def cli_python(self, code, *args):
        return subprocess.run([self.python, "-c", code, *args], check=True, capture_output=True, text=True).stdout

    def test_lock_file_version_is_installed(self):
        locked = re.search(r"(?m)^socketsecurity==(\S+)", (TOOLS / "socket-python-cli.lock").read_text()).group(1)
        installed = self.cli_python("import socketsecurity; print(socketsecurity.__version__)").strip()
        self.assertEqual(installed, locked)

    def test_cli_accepts_every_flag_the_workflows_pass(self):
        code = (
            "import sys; from socketsecurity.config import create_argument_parser\n"
            "known, unknown = create_argument_parser().parse_known_args(sys.argv[1:])\n"
            "print(' '.join(a for a in unknown if a.startswith('--')))"
        )
        for workflow, name in ((PR_WORKFLOW, PR_SCAN), (RELEASE_WORKFLOW, RELEASE_SCAN)):
            script = "\n".join(line for line in step(workflow, name)[0].splitlines() if not line.lstrip().startswith("#"))
            flags = sorted(set(re.findall(r"(?<![\w-])--[a-z][a-z-]+", script)) - {"--kill-after", "--verify", "--quiet"})
            self.assertIn("--strict-blocking", flags)
            # --default-branch and --no-default-branch exclude each other: check them one by one.
            for flag in flags:
                self.assertEqual(self.cli_python(code, flag, "value").strip(), "", f"{name}: {flag}")

    def test_workflows_pin_the_reachability_engine_of_this_cli_release(self):
        pinned = self.cli_python(
            "from socketsecurity.core.tools.reachability import DEFAULT_COANA_CLI_VERSION as v; print(v)"
        ).strip()
        for workflow in (PR_WORKFLOW, RELEASE_WORKFLOW):
            self.assertEqual(re.search(r"REACH_ENGINE_VERSION: (\S+)", workflow).group(1), pinned)

    def test_release_workflow_installs_the_lock_file_of_this_commit(self):
        ref = re.search(r"(?m)^          ref: ([0-9a-f]{40})$", RELEASE_WORKFLOW).group(1)
        pinned = subprocess.run(
            ["git", "show", f"{ref}:.github/tools/socket-python-cli.lock"], cwd=ROOT, capture_output=True, text=True,
        )
        self.assertEqual(pinned.returncode, 0, pinned.stderr)
        self.assertEqual(pinned.stdout, (TOOLS / "socket-python-cli.lock").read_text())
        # A squash merge drops the pinned commit from the history of the branch.
        ancestor = subprocess.run(["git", "merge-base", "--is-ancestor", ref, "HEAD"], cwd=ROOT)
        self.assertEqual(ancestor.returncode, 0, f"{ref} is not in the history of this commit")


class ForkCheckTests(WorkflowTestCase):
    def check(self, files, renamed=()):
        bin_dir = self.root / "bin"
        bin_dir.mkdir(exist_ok=True)
        listed = [{"filename": name} for name in files]
        listed += [{"filename": new, "previous_filename": old} for old, new in renamed]
        (self.root / "pr-files.json").write_text(json.dumps(listed))
        # gh applies the --jq filter of the step to the list of files.
        gh = bin_dir / "gh"
        gh.write_text(
            '#!/bin/sh\nwhile [ "$1" != --jq ]; do shift; done\n'
            f'exec jq -r "$2" "{self.root}/pr-files.json"\n'
        )
        gh.chmod(gh.stat().st_mode | stat.S_IEXEC)
        self.path = f"{bin_dir}:{self.path}"
        return self.run_step(
            PR_WORKFLOW, "Fail when the fork PR changes dependency manifests",
            PATTERNS=str(TOOLS / "socket-supported-files.txt"), PR_NUMBER="7", GH_TOKEN="test-token",
        )

    def test_pr_without_manifests_passes(self):
        result = self.check(["README.md", "src/app.py", "docs/yarn.lock.txt", "src/package.jsonc", "go.model"])
        self.assertEqual(result.returncode, 0, result.log)
        self.assertIn("::notice::Not scanned", result.log)

    def test_pr_with_a_manifest_fails_and_names_it(self):
        manifests = [
            "package.json", "apps/web/package.json", "yarn.lock", "pnpm-lock.yml", "Pipfile",
            "deploy/requirements/base.in", "dev-requirements.txt", "go.sum", "crates/x/Cargo.toml",
            "app/build.gradle.kts", "src/App/App.csproj", ".github/workflows/ci.yaml", "sbom/app.cdx.json",
            "Package@swift-5.9.swift", "pyproject.toml", "uv.lock", "Gemfile.lock", "composer.json",
        ]
        for manifest in manifests:
            with self.subTest(manifest):
                result = self.check(["README.md", manifest])
                self.assertEqual(result.returncode, 1, result.log)
                self.assertIn(f"::error::Dependency manifest changed: {manifest}", result.log)
                self.assertIn("push this branch to test-owner/test-repo", result.log)

    def test_pr_that_renames_a_manifest_away_fails(self):
        result = self.check(["README.md"], renamed=[("apps/web/package.json", "apps/web/package.json.bak")])
        self.assertEqual(result.returncode, 1, result.log)
        self.assertIn("::error::Dependency manifest changed: apps/web/package.json", result.log)

    def test_pr_too_large_to_list_fails(self):
        result = self.check([f"docs/{number}.md" for number in range(3000)])
        self.assertEqual(result.returncode, 1)

    def test_fork_job_and_scan_job_never_run_for_the_same_pr(self):
        fork = re.search(r"(?m)^  fork:\n(?:.*\n)*?    if: (.*)", PR_WORKFLOW).group(1)
        scan = re.search(r"(?m)^  scan:\n(?:.*\n)*?    if: (.*)", PR_WORKFLOW).group(1)
        same = "github.event.pull_request.head.repo.full_name == github.repository"
        other = "github.event.pull_request.head.repo.full_name != github.repository"
        self.assertEqual(fork, f"github.event_name == 'pull_request' && {other}")
        self.assertEqual(scan, f"{same} || github.event_name == 'merge_group'")

    def test_fork_job_gets_no_secrets_and_runs_no_code_of_the_pr(self):
        job = re.search(r"(?ms)^  fork:\n.*?(?=^  scan:)", PR_WORKFLOW).group()
        self.assertNotIn("secrets.", job)
        self.assertEqual(re.findall(r"repository: (\S+)", job), ["lidofinance/actions"])
        self.assertEqual(len(re.findall(r"uses: actions/checkout@", job)), 1)


class SupportedFilesTests(unittest.TestCase):
    def test_patterns_of_socket_are_expanded_to_plain_ones(self):
        expand = update_socket_supported_files.expand
        self.assertEqual(expand("package.json"), ["package.json"])
        self.assertEqual(expand("pnpm-lock.y{a,}ml"), ["pnpm-lock.yaml", "pnpm-lock.yml"])
        self.assertEqual(expand("*[-.]spdx.json"), ["*-spdx.json", "*.spdx.json"])
        self.assertEqual(
            sorted(set(expand("{bom,*[-.]c{yclone,}dx}.json"))),
            ["*-cdx.json", "*-cyclonedx.json", "*.cdx.json", "*.cyclonedx.json", "bom.json"],
        )

    def test_list_holds_only_plain_patterns(self):
        patterns = (TOOLS / "socket-supported-files.txt").read_text().splitlines()
        self.assertGreater(len(patterns), 50)
        self.assertEqual(patterns, sorted(set(patterns)))
        for pattern in patterns:
            self.assertNotRegex(pattern, r"[\[\]{}?\s]")


if __name__ == "__main__":
    unittest.main()
