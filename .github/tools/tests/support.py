"""Runs steps of the Socket workflows the way a GitHub runner does, against the stub API."""
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from socket_stub import ORG, SocketStub

ROOT = Path(__file__).resolve().parents[3]
PR_WORKFLOW = (ROOT / ".github/workflows/socketdev-pr-scan.yml").read_text()
RELEASE_WORKFLOW = (ROOT / ".github/workflows/socketdev-release-scan.yml").read_text()
GIT = ["git", "-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false"]


def step(workflow, name):
    """The script and the literal env values of the step with this name."""
    match = re.search(rf"(?m)^      - name: {re.escape(name)}\n((?:(?:        .*)?\n)+)", workflow)
    assert match, f"step not found: {name}"
    body = match.group(1)
    script = re.search(r"(?m)^        run: \|\n((?:(?:          .*)?\n)+)", body).group(1)
    script = "\n".join(line[10:] for line in script.splitlines()) + "\n"
    env = {}
    block = re.search(r"(?m)^        env:\n((?:          .*\n)+)", body)
    for line in block.group(1).splitlines() if block else []:
        key, _, value = line.strip().partition(": ")
        if not key.startswith("#") and "${{" not in value:
            env[key] = value.strip("'\"")
    return script, env


def git(cwd, *args):
    return subprocess.run([*GIT, *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


class WorkflowTestCase(unittest.TestCase):
    """A temporary runner: a repository checked out into "candidate", the stub API, RUNNER_TEMP."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.stub = SocketStub()
        self.addCleanup(self.stub.close)
        self.runner_temp = self.root / "runner-temp"
        self.runner_temp.mkdir()
        self.output = self.root / "github-output"
        self.output.touch()
        self.path = os.environ["PATH"]
        self.env = {
            "HOME": str(self.root), "RUNNER_TEMP": str(self.runner_temp),
            "GITHUB_OUTPUT": str(self.output), "GITHUB_STEP_SUMMARY": str(self.root / "summary.md"),
            "RUN_ENVIRONMENT": "dev",  # lets the CLI talk to an http:// address
            "BASE_API_URL": f"{self.stub.url}/v0", "SOCKET_SECURITY_API_KEY": "test-key",
            "SCAN_REPO": "test-repo", "GITHUB_REPOSITORY": "test-owner/test-repo",
            "GITHUB_REPOSITORY_OWNER": "test-owner", "GITHUB_API_URL": self.stub.url,
            "GITHUB_SERVER_URL": "https://github.com", "GITHUB_ACTIONS": "true",
            "REACHABILITY": "off", "REACH_ENGINE_VERSION": "0.0.0",
        }

    def repository(self, branches, default):
        """Create a remote with these branches and check it out as actions/checkout does."""
        origin = self.root / "origin"
        git(self.root, "init", "-q", "-b", default, str(origin))
        (origin / "package.json").write_text('{"name": "app", "dependencies": {"left-pad": "1.0.0"}}\n')
        git(origin, "add", ".")
        git(origin, "commit", "-q", "-m", f"commit on {default}")
        self.commits = {default: git(origin, "rev-parse", "HEAD")}
        for branch in branches:
            if branch != default:
                git(origin, "checkout", "-q", "-b", branch, default)
                git(origin, "commit", "-q", "--allow-empty", "-m", f"commit on {branch}")
                self.commits[branch] = git(origin, "rev-parse", "HEAD")
        git(origin, "checkout", "-q", default)
        self.candidate = self.root / "candidate"
        git(self.root, "clone", "-q", str(origin), str(self.candidate))
        git(self.candidate, "remote", "set-url", "origin", "https://github.com/test-owner/test-repo.git")

    def checkout(self, branch):
        git(self.candidate, "checkout", "-q", "--detach", self.commits[branch])
        self.env.update(SCAN_BRANCH=branch, SCAN_COMMIT=self.commits[branch])

    def run_step(self, workflow, name, cwd=None, **env):
        script, step_env = step(workflow, name)
        result = subprocess.run(
            ["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", script],
            cwd=cwd or self.root, env={"PATH": self.path, **self.env, **step_env, **env},
            capture_output=True, text=True, timeout=120,
        )
        result.log = result.stdout + result.stderr
        return result

    def outputs(self):
        return dict(line.split("=", 1) for line in self.output.read_text().splitlines())

    def report(self):
        return json.loads((self.runner_temp / "socket/report.json").read_text())

    def created_scan(self):
        """Parameters of the one scan the CLI created (not its empty baseline)."""
        scans = [query for query in self.stub.created_scans() if query.get("tmp", "").lower() != "true"]
        self.assertEqual(len(scans), 1, scans)
        return scans[0]
