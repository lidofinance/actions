import io
import shlex
import subprocess
import sys
import tempfile
import unittest
from contextlib import chdir, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import yaml

import main

REPO = "lidofinance/helm-charts-demo"


def ingress(*hosts, ingress_class="nginx-apps"):
    return {
        "kind": "Ingress",
        "metadata": {"name": "api"},
        "spec": {
            "ingressClassName": ingress_class,
            "rules": [{"host": h} for h in hosts],
        },
    }


def probe(target, module="http_2xx", **labels):
    labels = {"job": "http_api", "sensitivity": "medium", **labels}
    return {
        "apiVersion": "monitoring.coreos.com/v1alpha1",
        "kind": "ScrapeConfig",
        "spec": {
            "metricsPath": "/probe",
            "fileSDConfigs": [{"files": ["/sensors/http-*.yml"]}],
            "params": {"module": [module], "target": [target]},
            "relabelings": [
                {"targetLabel": key, "replacement": value}
                for key, value in labels.items()
            ],
        },
    }


class CoverageTests(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(chdir(tmp))
        Path("apps").mkdir()
        self.helm = self.enterContext(patch.object(subprocess, "check_output"))
        # Store Helm output in the chosen values file so a wrong selection matters.
        self.helm.side_effect = lambda cmd, **kw: Path(
            cmd[cmd.index("--values") + 1]
        ).read_bytes()

    def add_app(
        self, chart, *objects, env="prod", external=False, values=None, **options
    ):
        app = dict(
            name=chart,
            chartPath=chart,
            repoURL=f"https://github.com/{REPO}.git",
            revision="main",
        )
        app.update(options)
        prefix = "apps-external" if external else "apps"
        with Path(f"apps/{prefix}-{env}.yaml").open("a") as out:
            yaml.safe_dump([app], out)
        Path(chart).mkdir(exist_ok=True)
        (Path(chart) / (values or f"values-k8s-{env}.yaml")).write_text(
            yaml.safe_dump_all(objects)
        )

    def run_lint(self, *args):
        output = io.StringIO()
        with (
            patch.object(sys, "argv", ["main.py", "--repository", REPO, *args]),
            redirect_stdout(output),
            redirect_stderr(output),
        ):
            status = main.main()
        return status, output.getvalue()

    def test_public_hosts_across_team_namespaces(self):
        self.add_app(
            "api",
            ingress("a.example", "b.example"),
            external=True,
            namespace="team-demo-api",
            values="values-k8s-prod.api.yaml",
        )
        self.add_app(
            "checks",
            probe("https://A.example/health?ready=1"),
            probe("https://b.example:443/status"),
        )
        self.add_app(
            "internal", ingress("private.example", ingress_class="nginx-internal")
        )
        self.add_app("development", ingress("dev.example"), env="dev")
        status, log = self.run_lint("--mode", "enforce")
        self.assertEqual(status, 0)
        self.assertIn("prod: 2/2", log)

    def test_only_checks_registered_for_this_environment_and_source_count(self):
        target = probe("https://api.example")
        self.add_app("api", ingress("api.example"), env="prod-critical")
        self.add_app("checks", target)
        Path("checks/values-k8s-prod-critical.yaml").write_text(yaml.safe_dump(target))
        self.add_app("other", target, env="prod-critical", revision="dev")
        self.add_app(
            "wrong", target, env="prod-critical", repoURL="https://github.com/x/y.git"
        )
        status, log = self.run_lint()
        self.assertEqual(status, 0)
        self.assertIn("::warning file=api/values-k8s-prod-critical.yaml", log)
        self.assertIn("api.example", log)

    def test_enforce_only_accepts_active_https_checks_for_the_exact_host(self):
        self.add_app("api", ingress("api.example", "ok.example"))
        no_sensors = probe("https://api.example")
        no_sensors["spec"].pop("fileSDConfigs")
        self.add_app(
            "checks",
            probe("https://ok.example"),
            no_sensors,
            probe("http://api.example"),
            probe("https://api.example.bad/"),
            probe("https://api.example@elsewhere.example"),
            probe("https://api.example", module="tcp_connect"),
            probe("https://api.example", job="dns_api"),
            probe("https://api.example", sensitivity="none"),
            probe("https://api.example", alerts="disabled"),
        )
        status, log = self.run_lint("--mode", "enforce")
        self.assertEqual(status, 1)
        self.assertEqual(log.count("::error"), 1)
        self.assertIn("api.example", log)
        self.assertNotIn("ok.example", log)

    def test_helm_error_includes_reusable_command_without_private_output(self):
        self.add_app("my chart", name="api")
        self.helm.side_effect = subprocess.CalledProcessError(
            7, "helm", output=b"private-values", stderr=b"private-error"
        )
        status, log = self.run_lint()
        self.assertEqual(status, 2)
        self.assertIn("exit code 7", log)
        self.assertNotIn("private", log)
        command = shlex.split(log[log.index("helm template") :])
        self.assertEqual(command, self.helm.call_args.args[0])
        self.assertIn("./my chart", command)

    def test_bad_output_reports_location_or_structure_without_private_content(self):
        self.add_app("api")
        self.helm.side_effect = None
        for data, reason in [
            (b"secret: private-content\n]", "line 2, column 1"),
            (b"kind: Ingress\nspec: private-content", "manifest structure"),
        ]:
            with self.subTest(reason=reason):
                self.helm.return_value = data
                status, log = self.run_lint()
                self.assertEqual(status, 2)
                self.assertIn(reason, log)
                self.assertNotIn("private-content", log)
