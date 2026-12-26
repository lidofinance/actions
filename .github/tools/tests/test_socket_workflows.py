"""Checks of the Socket workflows against the CLI the lock file installs."""
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TOOLS = ROOT / ".github/tools"
PR_WORKFLOW = (ROOT / ".github/workflows/socketdev-pr-scan.yml").read_text()
FORKS_WORKFLOW = (ROOT / ".github/workflows/socketdev-pr-scan-forks.yml").read_text()
RELEASE_WORKFLOW = (ROOT / ".github/workflows/socketdev-release-scan.yml").read_text()


def script(workflow, name):
    """The run script of the step with this name."""
    step = re.search(rf"(?m)^      - name: {re.escape(name)}\n(?:(?:        .*)?\n)+", workflow).group()
    lines = re.search(r"(?m)^        run: \|\n((?:(?:          .*)?\n)+)", step).group(1).splitlines()
    return "\n".join(line[10:] for line in lines) + "\n"


class InstalledCliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cli = shutil.which("socketcli")
        assert cli, "socketcli is not installed"
        cls.python = Path(cli).read_text().splitlines()[0].removeprefix("#!").strip()

    def cli_python(self, code, *args):
        return subprocess.run([self.python, "-c", code, *args], check=True, capture_output=True, text=True).stdout

    def test_cli_accepts_every_flag_the_workflows_pass(self):
        code = (
            "import sys; from socketsecurity.config import create_argument_parser\n"
            "known, unknown = create_argument_parser().parse_known_args(sys.argv[1:])\n"
            "print(' '.join(a for a in unknown if a.startswith('--')))"
        )
        steps = ((PR_WORKFLOW, "Scan the PR snapshot and update the PR comment"), (RELEASE_WORKFLOW, "Scan the release commit"))
        for workflow, name in steps:
            code_lines = [line for line in script(workflow, name).splitlines() if not line.lstrip().startswith("#")]
            flags = set(re.findall(r"(?<![\w-])--[a-z][a-z-]+", "\n".join(code_lines)))
            flags -= {"--kill-after", "--verify", "--quiet"}  # flags of timeout and git
            self.assertIn("--no-default-branch", flags)
            for flag in sorted(flags):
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


class ForksWorkflowTests(unittest.TestCase):
    def condition(self, job):
        return re.search(rf"(?m)^  {job}:\n(?:    .*\n)*?    if: >-\n((?:      .*\n)+)", FORKS_WORKFLOW).group(1)

    def test_scan_with_the_api_key_never_runs_on_pull_request_target(self):
        self.assertIn("(github.event_name == 'pull_request' &&", self.condition("scan"))
        self.assertNotIn("pull_request_target", self.condition("scan"))
        self.assertIn("github.event_name == 'pull_request_target' &&", self.condition("fork"))

    def test_steps_are_the_steps_of_the_pr_workflow(self):
        steps = r"(?m)^      - name: .*\n(?:(?:        .*)?\n)+"
        self.assertEqual(re.findall(steps, FORKS_WORKFLOW), re.findall(steps, PR_WORKFLOW))


class ForkCheckTests(unittest.TestCase):
    def check(self, files, renamed=(), patterns=TOOLS / "socket-supported-files.txt"):
        """Run the fork check on a PR with these files; gh is replaced by jq over a fixed list."""
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        listed = [{"filename": name} for name in files]
        listed += [{"filename": new, "previous_filename": old} for old, new in renamed]
        (root / "pr-files.json").write_text(json.dumps(listed))
        gh = root / "gh"
        gh.write_text(f'#!/bin/sh\nwhile [ "$1" != --jq ]; do shift; done\nexec jq -r "$2" "{root}/pr-files.json"\n')
        gh.chmod(0o755)
        return subprocess.run(
            ["bash", "-e", "-c", script(PR_WORKFLOW, "Fail when the fork PR changes dependency manifests")],
            cwd=root, capture_output=True, text=True,
            env={
                "PATH": f"{root}:{os.environ['PATH']}", "GITHUB_REPOSITORY": "test-owner/test-repo",
                "PR_NUMBER": "7", "PATTERNS": str(patterns),
            },
        )

    def test_pr_without_manifests_passes(self):
        result = self.check(["README.md", "src/app.py", "docs/yarn.lock.txt", "src/package.jsonc"])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_pr_with_a_manifest_fails_and_names_it(self):
        for manifest in ("package.json", "apps/web/yarn.lock", "deploy/requirements/base.in", ".github/workflows/ci.yaml"):
            with self.subTest(manifest):
                result = self.check(["README.md", manifest])
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(f"::error::Dependency manifest changed: {manifest}", result.stdout)

    def test_pr_that_renames_a_manifest_away_fails(self):
        result = self.check(["README.md"], renamed=[("apps/web/package.json", "apps/web/package.json.bak")])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)

    def test_pr_too_large_to_list_fails(self):
        self.assertEqual(self.check([f"docs/{number}.md" for number in range(3000)]).returncode, 1)

    def test_renamed_file_counts_once(self):
        result = self.check([], renamed=[(f"docs/old{number}.md", f"docs/new{number}.md") for number in range(1500)])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_empty_list_of_patterns_fails(self):
        self.assertEqual(self.check(["README.md"], patterns=os.devnull).returncode, 1)


if __name__ == "__main__":
    unittest.main()
