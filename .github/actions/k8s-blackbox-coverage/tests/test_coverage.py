import io
import subprocess
import sys
import tempfile
import unittest
from contextlib import chdir, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import yaml

import main

REPO = "lidofinance/helm-charts-demo"


def ingress(*hosts, ingress_class="nginx-apps"):
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "Ingress",
        "metadata": {"name": "api"},
        "spec": {
            "ingressClassName": ingress_class,
            "rules": [{"host": h} for h in hosts],
        },
    }


def probe(target, module="http_2xx", **labels):
    return {
        "apiVersion": "monitoring.coreos.com/v1alpha1",
        "kind": "ScrapeConfig",
        "spec": {
            "metricsPath": "/probe",
            "fileSDConfigs": [
                {"files": ["/etc/prometheus/configmaps/blackbox-sensors/http-*.yml"]}
            ],
            "params": {"module": [module], "target": [target]},
            "relabelings": [
                {"targetLabel": key, "replacement": value}
                for key, value in {
                    "job": "http_api",
                    "sensitivity": "medium",
                    **labels,
                }.items()
            ],
        },
    }


class CoverageTests(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(chdir(tmp))
        Path("apps").mkdir()
        self.renders = {}

    def add_app(self, chart, *objects, env="prod", external=False, **overrides):
        path = Path("apps") / f"apps-{'external-' if external else ''}{env}.yaml"
        app = dict(
            name=chart,
            chartPath=chart,
            repoURL=f"https://github.com/{REPO}.git",
            revision="main",
        )
        app.update(overrides)
        with path.open("a") as out:
            yaml.safe_dump([app], out)
        Path(chart).mkdir(exist_ok=True)
        suffix = (
            "." + app["namespace"].removeprefix("team-demo-")
            if "namespace" in app
            else ""
        )
        values = Path(chart) / f"values-k8s-{env}{suffix}.yaml"
        values.touch()
        self.renders[str(values)] = yaml.safe_dump_all(objects).encode()

    def run_lint(self, *args):
        def helm(command, **kwargs):
            return self.renders[command[command.index("--values") + 1]]

        output = io.StringIO()
        with (
            patch.object(sys, "argv", ["main.py", "--repository", REPO, *args]),
            patch.object(subprocess, "check_output", side_effect=helm),
            redirect_stdout(output),
        ):
            status = main.main()
        return status, output.getvalue()

    def test_registered_checks_cover_each_public_host_across_team_namespaces(self):
        self.add_app(
            "api",
            ingress("a.example", "b.example"),
            external=True,
            namespace="team-demo-api",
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

    def test_environment_isolation_and_modes(self):
        self.add_app("api", ingress("api.example"), env="prod-critical")
        self.add_app("checks", probe("https://api.example"))
        Path("checks/values-k8s-prod-critical.yaml").touch()  # No Argo CD registration.
        status, log = self.run_lint()
        self.assertEqual(status, 0)
        self.assertIn("::warning file=api/values-k8s-prod-critical.yaml", log)
        self.assertIn("api.example", log)
        status, log = self.run_lint("--mode", "enforce")
        self.assertEqual(status, 1)
        self.assertIn("::error", log)

    def test_wrong_protocol_disabled_alerts_and_lookalikes_do_not_count(self):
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
        status, log = self.run_lint()
        self.assertEqual(status, 0)
        self.assertEqual(log.count("::warning"), 1)
        self.assertIn("api.example", log)
        self.assertNotIn("ok.example", log)

    def test_unrelated_sources_cannot_provide_coverage(self):
        self.add_app("api", ingress("api.example"))
        self.add_app("other", probe("https://api.example"), revision="dev")
        self.add_app(
            "wrong", probe("https://api.example"), repoURL="https://github.com/x/y.git"
        )
        status, log = self.run_lint("--mode", "enforce")
        self.assertEqual(status, 1)
        self.assertIn("api.example", log)

    def test_invalid_render_fails_even_in_warning_mode_without_dumping_values(self):
        self.add_app("api")
        self.renders["api/values-k8s-prod.yaml"] = b"secret: [private-content"
        status, log = self.run_lint()
        self.assertEqual(status, 2)
        self.assertIn("::error", log)
        self.assertNotIn("private-content", log)
