import os
import re
import shutil
import subprocess
import textwrap
import unittest
from pathlib import Path


REPOSITORY_ROOT = Path(__file__).resolve().parents[4]
WORKFLOW = REPOSITORY_ROOT / ".github/workflows/k8s-build-push-harbor.yml"
HELPER_SHA = "7ffc0136e460b5c66d8c9f84b2f2a89dedd0366a"
HELPER_REFERENCE = "lidofinance/actions/.github/actions/k8s-harbor-helper"
SETUP_PYTHON_SHA = "5fda3b95a4ea91299a34e894583c3862153e4b97"
SOCKET_WORKFLOW = REPOSITORY_ROOT / ".github/workflows/socketdev-release-scan.yml"


def run_blocks(workflow: str) -> list[str]:
    lines = workflow.splitlines()
    blocks = []
    index = 0
    while index < len(lines):
        if lines[index] != "        run: |":
            index += 1
            continue
        index += 1
        block = []
        while index < len(lines):
            line = lines[index]
            indentation = len(line) - len(line.lstrip())
            if line and indentation <= 8:
                break
            block.append(line)
            index += 1
        blocks.append(textwrap.dedent("\n".join(block)))
    return blocks


class WorkflowContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.workflow = WORKFLOW.read_text()

    def test_helper_is_pinned_to_bootstrap_commit(self) -> None:
        references = re.findall(
            rf"uses: {re.escape(HELPER_REFERENCE)}@([0-9a-f]{{40}})", self.workflow
        )
        self.assertEqual(len(references), 14)
        self.assertEqual(set(references), {HELPER_SHA})

    def test_concurrency_is_scoped_to_image_and_queues_all_runs(self) -> None:
        self.assertIn(
            "group: harbor-${{ github.repository_id }}-${{ inputs.target }}-"
            "${{ inputs.harbor_project }}-${{ inputs.image }}",
            self.workflow,
        )
        self.assertIn("  cancel-in-progress: false\n  queue: max", self.workflow)

    def test_rollback_uses_only_the_target_secret(self) -> None:
        self.assertIn(
            "if: ${{ needs.validate.outputs.is_release == 'true' && "
            "inputs.target == 'prod' }}",
            self.workflow,
        )
        self.assertIn(
            "if: ${{ needs.validate.outputs.is_release == 'true' && "
            "inputs.target == 'critical' }}",
            self.workflow,
        )
        self.assertEqual(
            self.workflow.count(
                "HARBOR_TOKEN: ${{ secrets.HARBOR_PROD_TOKEN }}"
            ),
            2,
        )
        self.assertEqual(
            self.workflow.count(
                "HARBOR_TOKEN: ${{ secrets.HARBOR_CRIT_TOKEN }}"
            ),
            2,
        )
        self.assertNotIn(
            "secrets.HARBOR_PROD_TOKEN || secrets.HARBOR_CRIT_TOKEN",
            self.workflow,
        )

    def test_all_helper_commands_are_wired(self) -> None:
        commands = set(re.findall(r"          command: ([a-z-]+)", self.workflow))
        self.assertEqual(
            commands,
            {
                "check-dhi",
                "check-rollback",
                "configure",
                "populate-build-info",
                "prepare-context",
                "prepare-dhi-policy",
                "prepare-trivy",
                "revalidate-release",
                "summarize-trivy",
                "validate-release",
                "validate-source",
            },
        )

    def test_source_validation_receives_event_and_upstream_sha(self) -> None:
        block = re.search(
            r"(?ms)^      - name: Validate source\n.*?(?=^      - name:)", self.workflow,
        )
        self.assertIsNotNone(block)
        self.assertIn("GITHUB_EVENT_NAME: ${{ github.event_name }}", block.group())
        self.assertIn("UPSTREAM_SHA: ${{ github.event.workflow_run.head_sha }}", block.group())

    def test_harbor_preflight_runs_before_build_without_docker_login(self) -> None:
        for target, token in (("production", "PROD"), ("critical", "CRIT")):
            block = re.search(
                rf"(?ms)^      - name: Preflight {target} Harbor release.*?(?=^      - name:)",
                self.workflow,
            )
            self.assertIsNotNone(block)
            self.assertIn("command: check-rollback", block.group())
            self.assertIn(f"HARBOR_TOKEN: ${{{{ secrets.HARBOR_{token}_TOKEN }}}}", block.group())
            self.assertNotIn("continue-on-error:", block.group())
            self.assertNotIn("docker/login-action", block.group())
            self.assertLess(block.start(), self.workflow.index("name: Prepare isolated build context"))
        self.assertLess(
            self.workflow.index("command: revalidate-release"),
            self.workflow.index("name: Preflight production Harbor release"),
        )
        self.assertEqual(self.workflow.count("command: check-rollback"), 4)
        self.assertLess(
            self.workflow.index("name: Login to critical Harbor"),
            self.workflow.index("name: Prevent production release rollback"),
        )
        self.assertLess(
            self.workflow.index("name: Prevent critical release rollback"),
            self.workflow.index("name: Push Docker image"),
        )

    def test_vex_is_loaded_from_the_pinned_helper_and_downloaded_before_scanning(self) -> None:
        scan = re.search(
            r"(?ms)^      - name: Scan Docker image with Trivy.*?(?=^      - name:)",
            self.workflow,
        ).group()
        self.assertNotIn("VEX_REPO_READ_TOKEN", self.workflow)
        self.assertIn("--env GITHUB_TOKEN=", scan)
        self.assertNotIn("secrets.", scan)
        self.assertNotIn("outputs.token", scan)
        self.assertIn(
            "VEX_CONFIG: ${{ steps.trivy-config.outputs.vex_config }}", self.workflow
        )
        self.assertIn('"$VEX_CONFIG:/root/.trivy/vex/repository.yaml:ro"', self.workflow)
        self.assertIn('"$TRIVY_IMAGE" vex repo download', self.workflow)
        self.assertIn("--vex repo", self.workflow)
        self.assertIn("--skip-vex-repo-update", self.workflow)
        self.assertIn("--show-suppressed", self.workflow)
        self.assertLess(
            self.workflow.index("vex repo download"),
            self.workflow.index("--vex repo"),
        )

    def test_vex_app_token_is_scoped_and_used_in_the_publish_job(self) -> None:
        mint = re.search(
            r"(?ms)^      - name: Create Lido VEX repository token.*?(?=^      - name:)",
            self.workflow,
        ).group()
        for setting in (
            "uses: actions/create-github-app-token@64ab729a6294000f5aa4a4bc0b73d1f32bc45510",
            "client-id: ${{ secrets.VEX_APP_ID }}",
            "private-key: ${{ secrets.VEX_APP_PRIVATE_KEY }}",
            "owner: lidofinance", "repositories: vex", "permission-contents: read",
        ):
            self.assertIn(setting, mint)
        self.assertNotIn("skip-token-revoke:", mint)
        prepare = re.search(
            r"(?ms)^      - name: Prepare trusted Trivy VEX configuration.*?(?=^      - name:)",
            self.workflow,
        ).group()
        self.assertIn("if: ${{ steps.vex-token.outcome == 'success' }}", prepare)
        self.assertIn("RUNNER_TEMP: ${{ runner.temp }}", prepare)
        self.assertIn("VEX_REPO_TOKEN: ${{ steps.vex-token.outputs.token }}", prepare)
        self.assertLess(self.workflow.index("  publish:"), self.workflow.index(mint))
        self.assertLess(self.workflow.index(mint), self.workflow.index(prepare))
        cleanup = re.search(
            r"(?ms)^      - name: Remove temporary VEX credentials.*?(?=^      - name:)",
            self.workflow,
        ).group()
        self.assertIn("always() && steps.trivy-config.outputs.vex_config != ''", cleanup)
        self.assertLess(self.workflow.index("      - name: Scan Docker image with Trivy"), self.workflow.index(cleanup))
        self.assertLess(self.workflow.index(cleanup), self.workflow.index("      - name: Upload Trivy vulnerability report"))

    def test_vulnerability_report_runs_after_upload_and_before_harbor_login(self) -> None:
        self.assertLess(
            self.workflow.index("name: Upload Trivy vulnerability report"),
            self.workflow.index("command: summarize-trivy"),
        )
        self.assertLess(
            self.workflow.index("command: summarize-trivy"),
            self.workflow.index("name: Login to development Harbor"),
        )
        gate = re.search(
            r"(?ms)^      - name: Summarize vulnerability report.*?(?=^      - name:)",
            self.workflow,
        )
        self.assertIsNotNone(gate)
        self.assertIn("TARGET: ${{ inputs.target }}", gate.group())
        self.assertNotIn("continue-on-error:", gate.group())
        self.assertIn("TRIVY_REPORT_ONLY: ${{ inputs.target == 'dev' }}", gate.group())
        self.assertIn("TRIVY_SCAN_OUTCOME: ${{ steps.trivy-scan.outcome }}", gate.group())
        self.assertNotIn("if:", gate.group())

    def test_push_returns_image_ref_without_post_push_digest_lookup(self) -> None:
        self.assertNotIn("image_digest", self.workflow)
        self.assertNotIn("command: resolve-image-digest", self.workflow)
        self.assertIn("      - name: Push Docker image\n        id: push", self.workflow)
        self.assertIn('docker push "$remote_ref"\n          echo "image_ref=${remote_ref}" >> "$GITHUB_OUTPUT"', self.workflow)
        self.assertIn("image_ref: ${{ steps.push.outputs.image_ref }}", self.workflow)

    def test_python_runtime_is_pinned(self) -> None:
        self.assertEqual(
            self.workflow.count(f"uses: actions/setup-python@{SETUP_PYTHON_SHA}"),
            2,
        )
        self.assertEqual(self.workflow.count('python-version: "3.13.15"'), 2)

    def test_both_jobs_use_ubuntu_24_04(self) -> None:
        self.assertEqual(
            re.findall(r"(?m)^    runs-on: (.+)$", self.workflow),
            ["ubuntu-24.04", "ubuntu-24.04"],
        )

    def test_socket_job(self) -> None:
        job = re.search(r"(?ms)^  socket:\n.*?(?=^  publish:)", self.workflow)
        self.assertIsNotNone(job)
        self.assertIn("    needs: validate\n", job.group())
        self.assertIn("    needs: [validate, socket]\n", self.workflow)
        self.assertIn(
            "      source_sha: ${{ needs.validate.outputs.source_sha }}\n", job.group()
        )
        self.assertEqual(
            re.findall(r"secrets\.([A-Z_]+)", job.group()), ["SOCKET_SECURITY_API_KEY"]
        )
        self.assertNotIn("secrets: inherit", job.group())

    def test_socket_scan_workflow(self) -> None:
        scan = SOCKET_WORKFLOW.read_text()
        self.assertIn("permissions:\n  contents: read\n\njobs:", scan)
        self.assertEqual(
            set(re.findall(r"secrets\.([A-Z_]+)", scan)), {"SOCKET_SECURITY_API_KEY"}
        )
        self.assertRegex(
            scan, r"repository: lidofinance/actions\n(?:          #.*\n)*          ref: [0-9a-f]{40}\n"
        )
        for block in run_blocks(scan):
            self.assertNotIn("${{", block)
        self.assertNotIn("vars.SOCKET_RELEASE_SCAN_PAUSED", scan)
        self.assertNotIn("custom_properties", scan)
        self.assertIn(
            "PROPERTIES_URL: https://api.github.com/repos/lidofinance/actions/properties/values\n",
            scan,
        )
        self.assertIn('.property_name == "socket_release_scan_skip"', scan)
        self.assertEqual(
            re.findall(r"(?m)^    if: (.*)$", scan),
            ["${{ needs.switch.outputs.skip != 'true' }}"],
        )

    def test_trivy_scans_from_a_temporary_registry_without_daemon_or_runner_temp_access(self) -> None:
        scan = re.search(
            r"(?ms)^      - name: Scan Docker image with Trivy.*?(?=^      - name:)",
            self.workflow,
        ).group()
        self.assertNotIn("docker.sock", self.workflow)
        self.assertNotIn('$RUNNER_TEMP:/', self.workflow)
        self.assertNotIn("--insecure", self.workflow)
        self.assertNotIn("/etc/hosts", self.workflow)
        self.assertEqual(re.findall(r"/etc/docker\S*", self.workflow), ['/etc/docker/certs.d/$registry"'])
        self.assertIn('sudo -n rm -rf -- "$certs_d"', scan)
        self.assertIn("REMOTE_NAME: ${{ needs.validate.outputs.remote_name }}", scan)
        self.assertRegex(scan, r"REGISTRY_IMAGE: docker\.io/library/registry@sha256:[0-9a-f]{64}  # ")
        self.assertIn('scan_host="harbor-core"', scan)
        self.assertIn('--network-alias "$scan_host"', scan)
        self.assertIn("--publish 127.0.0.1::80", scan)
        self.assertIn("--image-src remote", scan)
        self.assertIn('scan_ref="$scan_host:80/$repository@$digest"', scan)
        self.assertIn("trap cleanup EXIT", scan)
        self.assertIn("timeout-minutes: 20", scan)
        self.assertIn('"$trivy_dir/cache:/cache"', self.workflow)
        self.assertIn('"$trivy_dir/reports:/reports"', self.workflow)
        self.assertIn('TRIVY_CACHE_DIR=/cache', self.workflow)
        self.assertIn(
            'path: ${{ runner.temp }}/trivy/reports/trivy-report.json', self.workflow,
        )
        self.assertIn(
            'TRIVY_REPORT: ${{ runner.temp }}/trivy/reports/trivy-report.json',
            self.workflow,
        )
        self.assertLess(scan.index('docker push'), scan.index('vex repo download'))

    def test_dhi_validation_uses_exported_dockerfile_before_build_and_login(self) -> None:
        self.assertLess(
            self.workflow.index("command: prepare-context"),
            self.workflow.index("command: check-dhi"),
        )
        self.assertLess(
            self.workflow.index("command: check-dhi"),
            self.workflow.index("name: Build Docker image"),
        )
        check = re.search(
            r"(?ms)^      - name: Check DHI.*?(?=^      - name:)", self.workflow,
        )
        self.assertIsNotNone(check)
        self.assertIn("DOCKERFILE: ${{ steps.context.outputs.dockerfile }}", check.group())
        self.assertIn("TARGET: ${{ inputs.target }}", check.group())
        self.assertIn("DHI_POLICY: ${{ steps.dhi-policy.outputs.dhi_policy }}", check.group())
        for argument, output in (
            ("BUILD_VERSION", "image_tag"), ("BUILD_BRANCH", "source_branch"),
            ("BUILD_COMMIT", "source_sha"),
        ):
            self.assertIn(f"{argument}: ${{{{ needs.validate.outputs.{output} }}}}", check.group())
            self.assertIn(f"{argument}=${{{{ needs.validate.outputs.{output} }}}}", self.workflow)
        self.assertIn("continue-on-error: true", check.group())
        self.assertNotIn("if:", check.group())

    def test_policy_snapshot_is_archived_before_validation_even_when_check_blocks(self) -> None:
        self.assertLess(
            self.workflow.index("command: prepare-dhi-policy"),
            self.workflow.index("name: Upload effective DHI exceptions and source"),
        )
        self.assertLess(
            self.workflow.index("name: Upload effective DHI exceptions and source"),
            self.workflow.index("command: check-dhi"),
        )
        self.assertIn("path: ${{ steps.dhi-policy.outputs.dhi_policy_dir }}", self.workflow)
        self.assertIn("name: ${{ steps.dhi-policy.outputs.dhi_policy_id }}", self.workflow)
        prepare = re.search(
            r"(?ms)^      - name: Download trusted DHI exceptions.*?(?=^      - name:)",
            self.workflow,
        )
        self.assertIsNotNone(prepare)
        self.assertIn("RUNNER_TEMP: ${{ runner.temp }}", prepare.group())
        self.assertIn(
            "GITHUB_TOKEN: ${{ secrets.VEX_DB_READ_TOKEN || github.token }}",
            prepare.group(),
        )
        self.assertNotIn("inputs.", prepare.group())
        self.assertNotIn("secrets.HARBOR", prepare.group())

    def test_complex_runner_tools_are_not_used_by_workflow_shell(self) -> None:
        for command in ("curl", "gh api", "jq", "realpath"):
            self.assertNotIn(command, self.workflow)

    def test_only_advisory_security_steps_can_continue_on_error(self) -> None:
        advisory = {
            "Download trusted DHI exceptions",
            "Upload effective DHI exceptions and source",
            "Check DHI base images and approved exceptions",
            "Login to DHI registry",
            "Login to Docker Hub for Lido DHI",
            "Create Lido VEX repository token",
            "Prepare trusted Trivy VEX configuration",
            "Scan Docker image with Trivy",
            "Upload Trivy vulnerability report",
        }
        actual = set()
        for block in re.split(r"(?m)^      - name: ", self.workflow)[1:]:
            if "continue-on-error:" in block:
                name = block.splitlines()[0]
                if name in {"Create Lido VEX repository token", "Prepare trusted Trivy VEX configuration", "Scan Docker image with Trivy"}:
                    self.assertIn("continue-on-error: ${{ inputs.target == 'dev' }}", block)
                else:
                    self.assertIn("continue-on-error: true", block)
                actual.add(name)
        self.assertEqual(actual, advisory)
        self.assertNotIn("\n    continue-on-error:", self.workflow)

    def test_dhi_login_is_separate_from_harbor_credentials(self) -> None:
        login = re.search(
            r"(?ms)^      - name: Login to DHI registry.*?(?=^      - name:)",
            self.workflow,
        )
        self.assertIsNotNone(login)
        self.assertIn("registry: dhi.io", login.group())
        self.assertIn("username: ${{ secrets.DHI_USERNAME }}", login.group())
        self.assertIn("password: ${{ secrets.DHI_TOKEN }}", login.group())
        self.assertNotIn("HARBOR_", login.group())
        self.assertLess(
            self.workflow.index("name: Login to DHI registry"),
            self.workflow.index("name: Build Docker image"),
        )
        lido_dhi_login = re.search(
            r"(?ms)^      - name: Login to Docker Hub for Lido DHI.*?(?=^      - name:)",
            self.workflow,
        )
        self.assertIsNotNone(lido_dhi_login)
        self.assertIn("uses: docker/login-action@c94ce9fb468520275223c153574b00df6fe4bcc9", lido_dhi_login.group())
        self.assertIn("registry: docker.io", lido_dhi_login.group())
        self.assertIn("username: ${{ secrets.DHI_USERNAME }}", lido_dhi_login.group())
        self.assertIn("password: ${{ secrets.DHI_TOKEN }}", lido_dhi_login.group())
        self.assertNotIn("HARBOR_", lido_dhi_login.group())
        self.assertLess(lido_dhi_login.start(), self.workflow.index("name: Build Docker image"))
        self.assertEqual(self.workflow.count("secrets.DHI_TOKEN"), 2)
        self.assertEqual(self.workflow.count("secrets.DHI_USERNAME"), 2)

    def test_build_secrets_reach_only_the_mask_and_build_steps(self) -> None:
        mask = re.search(
            r"(?ms)^      - name: Mask optional build secrets.*?(?=^      - name:)",
            self.workflow,
        )
        build = re.search(
            r"(?ms)^      - name: Build Docker image without Harbor credentials.*?(?=^      - name:)",
            self.workflow,
        )
        self.assertIsNotNone(mask)
        self.assertIsNotNone(build)
        self.assertIn("BUILD_SECRETS: ${{ secrets.BUILD_SECRETS }}", mask.group())
        self.assertIn("secrets: ${{ secrets.BUILD_SECRETS }}", build.group())
        self.assertNotIn("HARBOR_", build.group())
        self.assertLess(mask.start(), build.start())
        self.assertLess(build.start(), self.workflow.index("name: Login to development Harbor"))
        self.assertEqual(self.workflow.count("secrets.BUILD_SECRETS"), 2)
        # Env name, two expressions, two error messages and the shell variable.
        self.assertEqual(self.workflow.count("BUILD_SECRETS"), 6)
        self.assertNotRegex(self.workflow, r"secrets\s*\[|toJSON\(\s*secrets")
        self.assertIn("::add-mask::", mask.group())
        self.assertIn("set -euo pipefail", mask.group())
        self.assertNotIn("if:", mask.group().split("run: |")[0])
        self.assertNotIn("continue-on-error", mask.group())
        self.assertIn('DOCKER_BUILD_RECORD_UPLOAD: "false"', build.group())
        self.assertIn("provenance: false", build.group())
        self.assertNotRegex(build.group(), r"(?m)^\s*cache-to:")
        self.assertIn("push: false", build.group())
        self.assertNotRegex(build.group(), r"(?m)^\s*(sbom|attests|outputs|secret-envs|secret-files):")
        self.assertIn("--scanners vuln", self.workflow)

    def test_build_secrets_mask_loop_masks_every_value(self) -> None:
        bash = shutil.which("bash")
        if bash is None:
            if os.environ.get("CI"):
                self.fail("bash is required in CI")
            self.skipTest("bash is not available")
        blocks = [b for b in run_blocks(self.workflow) if "BUILD_SECRETS" in b]
        self.assertEqual(len(blocks), 1)
        secrets = "api_key=abc%0Adef\r\n\r\nurl=https://x.example/?a=b=c\n"
        result = subprocess.run(
            [bash, "-c", blocks[0]],
            env={**os.environ, "BUILD_SECRETS": secrets},
            capture_output=True, text=True, check=True,
        )
        self.assertEqual(
            result.stdout.splitlines(),
            ["::add-mask::abc%250Adef", "::add-mask::https://x.example/?a=b=c"],
        )
        bad = subprocess.run(
            [bash, "-c", blocks[0]],
            env={**os.environ, "BUILD_SECRETS": "no_value_here\n"},
            capture_output=True, text=True,
        )
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("::error::BUILD_SECRETS lines must be id=value", bad.stdout)
        for value in ("tok   ", " tok", 'x,"y",z'):
            rejected = subprocess.run(
                [bash, "-c", blocks[0]],
                env={**os.environ, "BUILD_SECRETS": f"a={value}\n"},
                capture_output=True, text=True,
            )
            self.assertNotEqual(rejected.returncode, 0, value)
            self.assertIn("::error::BUILD_SECRETS values must not", rejected.stdout)

    def test_trivy_version_is_digest_pinned(self) -> None:
        self.assertIn(
            "TRIVY_IMAGE: docker.io/aquasec/trivy@sha256:"
            "8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb  # v0.76.2",
            self.workflow,
        )
        self.assertIn("--pkg-types os,library", self.workflow)
        self.assertNotIn("--vuln-type", self.workflow)

    def test_missing_reports_do_not_block_the_advisory_pipeline(self) -> None:
        for name in (
            "Upload Trivy vulnerability report",
            "Upload effective DHI exceptions and source",
        ):
            block = re.search(
                rf"(?ms)^      - name: {re.escape(name)}.*?(?=^      - name:)",
                self.workflow,
            )
            self.assertIsNotNone(block)
            self.assertIn("continue-on-error: true", block.group())
            self.assertIn("if-no-files-found: warn", block.group())
        scan = re.search(
            r"(?ms)^      - name: Scan Docker image with Trivy.*?(?=^      - name:)",
            self.workflow,
        )
        self.assertIn("if: ${{ steps.trivy-config.outcome == 'success' }}", scan.group())

    def test_expressions_are_not_interpolated_inside_shell(self) -> None:
        blocks = run_blocks(self.workflow)
        self.assertEqual(len(blocks), 4)
        for block in blocks:
            self.assertNotIn("${{", block)


if __name__ == "__main__":
    unittest.main()
