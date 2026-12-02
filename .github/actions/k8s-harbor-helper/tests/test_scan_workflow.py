import json
import os
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

from harbor_helper.trivy import prepare_trivy
from test_workflow_contract import WORKFLOW, run_blocks


class TrivyScanWorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.root = Path(self.temporary_directory.name)
        self.runner_temp = self.root / "runner temp"
        self.runner_temp.mkdir()
        self.token = "test-app-installation-token"
        self.config = Path(prepare_trivy({
            "RUNNER_TEMP": str(self.runner_temp), "VEX_REPO_TOKEN": self.token,
        })["vex_config"])
        self.calls = self.root / "docker-calls.jsonl"
        binary_directory = self.root / "bin"
        binary_directory.mkdir()
        docker = binary_directory / "docker"
        docker.write_text("#!/usr/bin/env python3\n" + textwrap.dedent('''\
            import json
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            with Path(os.environ["DOCKER_CALLS"]).open("a") as calls:
                calls.write(json.dumps(args) + "\\n")
            if args[0] == "port":
                print("127.0.0.1:5443")
            if args[:2] == ["image", "inspect"] and os.environ.get("FAIL_PHASE") != "digest":
                print("local-build@sha256:" + "d" * 64)
                print("127.0.0.1:5443/team-example/application@sha256:" + "c" * 64)
            if args[0] == "push":
                certificate = Path(os.environ["FAKE_ETC"], "docker/certs.d/127.0.0.1:5443/ca.crt")
                assert certificate.read_text() == "test certificate", "push must trust the certificate"
            if args[0] != "run" or "--detach" in args:
                sys.exit(23 if os.environ.get("FAIL_PHASE") == args[0] else 0)
            phase = "vex" if args[-3:] == ["vex", "repo", "download"] else "scan"
            if os.environ.get("FAIL_PHASE") == phase:
                sys.exit(23)
            assert "GITHUB_TOKEN=" in args
            assert "GITHUB_TOKEN" not in args
            mounts = {}
            for index, argument in enumerate(args):
                if argument == "--volume":
                    source, target, *_ = args[index + 1].split(":")
                    mounts[target] = Path(source)
            repositories = json.loads(mounts["/root/.trivy/vex/repository.yaml"].read_text())["repositories"]
            assert repositories[0]["token"] == os.environ["EXPECTED_VEX_TOKEN"]
            assert all("token" not in repo for repo in repositories[1:])
            marker = mounts["/cache"] / "vex-downloaded"
            if phase == "vex":
                marker.touch()
            else:
                assert marker.is_file(), "VEX cache must survive between containers"
                assert mounts["/tls/registry.crt"].read_text() == "test certificate"
                (mounts["/reports"] / "trivy-report.json").write_text('{"Results": []}')
            '''))
        docker.chmod(0o755)
        openssl = binary_directory / "openssl"
        openssl.write_text("#!/usr/bin/env python3\n" + textwrap.dedent('''\
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            Path(args[args.index("-keyout") + 1]).write_text("test key")
            Path(args[args.index("-out") + 1]).write_text("test certificate")
            '''))
        openssl.chmod(0o755)
        sleep = binary_directory / "sleep"
        sleep.write_text('#!/bin/sh\necho "$1" >> "$SLEEP_CALLS"\n')
        sleep.chmod(0o755)
        sudo = binary_directory / "sudo"
        sudo.write_text("#!/usr/bin/env python3\n" + textwrap.dedent('''\
            import json
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            with open(os.environ["SUDO_CALLS"], "a") as calls:
                calls.write(json.dumps(args) + "\\n")
            assert args[0] == "-n"
            args = [arg.replace("/etc/", os.environ["FAKE_ETC"] + "/", 1) for arg in args[1:]]
            if args[:4] == ["install", "-D", "-m", "0644"]:
                source, target = Path(args[4]), Path(args[5])
                target.parent.mkdir(parents=True)
                target.write_bytes(source.read_bytes())
                sys.exit(0)
            os.execvp(args[0], args)
            '''))
        sudo.chmod(0o755)
        self.certs_d = self.root / "etc/docker/certs.d/127.0.0.1:5443"
        self.environment = os.environ | {
            "PATH": f"{binary_directory}{os.pathsep}{os.environ['PATH']}",
            "RUNNER_TEMP": str(self.runner_temp),
            "IMAGE_REF": "local-build:123-1",
            "GITHUB_RUN_ID": "123",
            "GITHUB_RUN_ATTEMPT": "1",
            "REMOTE_NAME": "registry.example/team-example/application",
            "REGISTRY_IMAGE": "example/registry@sha256:" + "b" * 64,
            "TRIVY_IMAGE": "example/trivy@sha256:" + "a" * 64,
            "VEX_CONFIG": str(self.config),
            "DOCKER_CALLS": str(self.calls),
            "SLEEP_CALLS": str(self.root / "sleep-calls.txt"),
            "SUDO_CALLS": str(self.root / "sudo-calls.jsonl"),
            "FAKE_ETC": str(self.root / "etc"),
            "FAIL_PHASE": "",
            "GITHUB_TOKEN": "unrelated-caller-token-must-not-be-forwarded",
            "EXPECTED_VEX_TOKEN": self.token,
        }
        self.script = next(
            block for block in run_blocks(WORKFLOW.read_text())
            if "trivy_args=(" in block
        )
        self.cleanup = next(
            block for block in run_blocks(WORKFLOW.read_text())
            if 'rm -f -- "$VEX_CONFIG"' in block
        )

    def run_scan(self, **overrides: str) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                ["bash", "-c", self.script],
                cwd=self.root,
                env=self.environment | overrides,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
        finally:
            subprocess.run(
                ["bash", "-c", self.cleanup], env=self.environment,
                capture_output=True, text=True, timeout=10, check=True,
            )

    def docker_calls(self) -> list[list[str]]:
        return [json.loads(line) for line in self.calls.read_text().splitlines()]

    def trivy_calls(self) -> list[list[str]]:
        return [call for call in self.docker_calls() if call[0] == "run" and "--detach" not in call]

    def test_scan_pulls_the_image_under_its_registry_name_from_a_temporary_registry(self) -> None:
        result = self.run_scan()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.docker_calls()
        scan_id = "trivy-scan-123-1"
        local_ref = "127.0.0.1:5443/team-example/application:scan"
        trivy_dir = self.runner_temp / "trivy"
        registry = next(call for call in calls if "--detach" in call)
        self.assertEqual(registry[-1], self.environment["REGISTRY_IMAGE"])
        self.assertEqual(registry[registry.index("--network") + 1], scan_id)
        self.assertEqual(registry[registry.index("--network-alias") + 1], "registry.example")
        self.assertEqual(registry[registry.index("--publish") + 1], "127.0.0.1::443")
        self.assertIn(["tag", "local-build:123-1", local_ref], calls)
        self.assertIn(["push", "--quiet", local_ref], calls)
        certs_d = "/etc/docker/certs.d/127.0.0.1:5443"
        self.assertEqual(
            [json.loads(line) for line in (self.root / "sudo-calls.jsonl").read_text().splitlines()],
            [["-n", "install", "-D", "-m", "0644", f"{trivy_dir}/tls/tls.crt", f"{certs_d}/ca.crt"],
             ["-n", "rm", "-rf", "--", certs_d]],
        )
        self.assertFalse(self.certs_d.exists())

        download, scan = self.trivy_calls()
        common_mounts = {
            f"{trivy_dir}/cache:/cache",
            f"{trivy_dir}/reports:/reports",
            f"{self.config}:/root/.trivy/vex/repository.yaml:ro",
        }
        for args, expected_mounts in (
            (download, common_mounts),
            (scan, common_mounts | {f"{trivy_dir}/tls/tls.crt:/tls/registry.crt:ro"}),
        ):
            mounts = {args[index + 1] for index, value in enumerate(args) if value == "--volume"}
            self.assertEqual(mounts, expected_mounts)
            self.assertIn("TRIVY_CACHE_DIR=/cache", args)
        self.assertEqual(download[-4:], [self.environment["TRIVY_IMAGE"], "vex", "repo", "download"])
        self.assertNotIn("--network", download)
        self.assertEqual(scan[scan.index("--network") + 1], scan_id)
        self.assertEqual(scan[-1], "registry.example/team-example/application@sha256:" + "c" * 64)
        self.assertEqual(scan[scan.index("--image-src") + 1], "remote")
        self.assertEqual(scan[scan.index("--cacert") + 1], "/tls/registry.crt")
        self.assertNotIn("--insecure", scan)
        self.assertEqual(scan[scan.index("--output") + 1], "/reports/trivy-report.json")
        self.assertIn("--skip-vex-repo-update", scan)
        self.assertTrue((trivy_dir / "reports/trivy-report.json").is_file())
        self.assertFalse(self.config.exists())

    def test_temporary_registry_is_removed_after_success_and_failure(self) -> None:
        for phase, returncode, trivy_runs in (("", 0, 2), ("push", 1, 0), ("vex", 23, 1), ("scan", 23, 2)):
            with self.subTest(phase=phase):
                self.calls.write_text("")
                self.environment["VEX_CONFIG"] = prepare_trivy({
                    "RUNNER_TEMP": str(self.runner_temp), "VEX_REPO_TOKEN": self.token,
                })["vex_config"]
                result = self.run_scan(FAIL_PHASE=phase)
                self.assertEqual(result.returncode, returncode, result.stdout + result.stderr)
                self.assertEqual(len(self.trivy_calls()), trivy_runs)
                calls = self.docker_calls()
                logs = ["logs", "--tail", "50", "trivy-scan-123-1"]
                self.assertEqual(logs in calls, phase != "")
                self.assertIn(["rm", "--force", "--volumes", "trivy-scan-123-1"], calls)
                self.assertIn(["network", "rm", "trivy-scan-123-1"], calls)
                self.assertIn(["rmi", "127.0.0.1:5443/team-example/application:scan"], calls)
                self.assertFalse((self.runner_temp / "trivy/tls").exists())
                self.assertFalse(self.certs_d.exists())

    def test_vex_token_is_read_from_config_without_global_token_or_secret_arguments(self) -> None:
        result = self.run_scan()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn(self.token, result.stdout + result.stderr + self.calls.read_text())
        self.assertFalse(self.config.exists())

    def test_failed_push_to_the_temporary_registry_does_not_start_trivy(self) -> None:
        result = self.run_scan(FAIL_PHASE="push")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        pushes = [call for call in self.docker_calls() if call[0] == "push"]
        self.assertEqual(len(pushes), 5)
        self.assertEqual((self.root / "sleep-calls.txt").read_text().split(), ["1", "2", "3", "4"])
        self.assertEqual(self.trivy_calls(), [])
        self.assertFalse(self.config.exists())
        self.assertFalse((self.runner_temp / "trivy/reports/trivy-report.json").exists())

    def test_missing_digest_does_not_start_trivy(self) -> None:
        result = self.run_scan(FAIL_PHASE="digest")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("Could not find the digest of the pushed image", result.stdout)
        self.assertEqual(self.trivy_calls(), [])
        self.assertFalse(self.certs_d.exists())

    def test_failed_vex_download_does_not_start_image_scan(self) -> None:
        result = self.run_scan(FAIL_PHASE="vex")
        self.assertEqual(result.returncode, 23, result.stdout + result.stderr)
        self.assertEqual(len(self.trivy_calls()), 1)
        self.assertFalse(self.config.exists())
        self.assertFalse((self.runner_temp / "trivy/reports/trivy-report.json").exists())

    def test_failed_scan_is_not_reported_as_success(self) -> None:
        result = self.run_scan(FAIL_PHASE="scan")
        self.assertEqual(result.returncode, 23, result.stdout + result.stderr)
        self.assertEqual(len(self.trivy_calls()), 2)
        self.assertFalse(self.config.exists())
        self.assertFalse((self.runner_temp / "trivy/reports/trivy-report.json").exists())


if __name__ == "__main__":
    unittest.main()
