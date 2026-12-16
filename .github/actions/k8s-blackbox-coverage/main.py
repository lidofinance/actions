"""Compare registered team Ingress hosts with Blackbox checks in the same environment."""

import argparse
import re
import shlex
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

import yaml


def probe_host(spec):
    """Match the HTTP probes and alert labels emitted by lido.blackbox.render."""
    if spec.get("metricsPath") != "/probe" or not any(
        Path(path).name.startswith("http-")
        for config in spec.get("fileSDConfigs", [])
        for path in config.get("files", [])
    ):
        return None
    params = spec.get("params", {})
    targets = params.get("target", [])
    modules = params.get("module", [])
    if (
        len(targets) != 1
        or len(modules) != 1
        or not re.match(r"^http(?:[._]|$)", modules[0])
    ):
        return None

    labels = {
        r.get("targetLabel"): r.get("replacement") for r in spec.get("relabelings", [])
    }
    if not re.fullmatch(r"http_.+", labels.get("job") or ""):
        return None
    if (
        labels.get("sensitivity") not in {"low", "medium", "high"}
        or labels.get("alerts") == "disabled"
    ):
        return None

    try:
        url = urlsplit(targets[0])
        if url.scheme == "https" and url.username is None and url.port in (None, 443):
            return url.hostname
    except ValueError:
        pass  # A malformed URL cannot cover a host.
    return None


def render(name, namespace, values):
    # Match the ApplicationSet's release and namespace, which may differ from
    # the generic chart smoke test. Dependencies were built by the lint step.
    command = [
        "helm",
        "template",
        "--namespace",
        namespace,
        "--values",
        str(values),
        "--skip-tests",
        "--",
        name,
        f"./{values.parent}",
    ]
    # Neither Helm stderr nor YAML error excerpts are safe to print in CI.
    try:
        output = subprocess.check_output(command, stderr=subprocess.PIPE)
        yield from yaml.safe_load_all(output)
    except subprocess.CalledProcessError as exc:
        raise ValueError(
            f"Helm render failed for {name} (exit code {exc.returncode}). "
            f"Reproduce from the repository root: {shlex.join(command)}"
        ) from None
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        location = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        raise ValueError(
            f"Invalid rendered YAML{location} for {name} with {values}"
        ) from None


def applications(env):
    for prefix in ("apps", "apps-external"):
        path = Path("apps") / f"{prefix}-{env}.yaml"
        if not path.exists():
            continue
        apps = yaml.safe_load(path.read_text())
        if apps is None:
            continue
        if not isinstance(apps, list):
            raise ValueError(f"{path} must contain a list of applications")
        for index, app in enumerate(apps, start=1):
            fields = ("name", "chartPath", "repoURL", "revision")
            if not isinstance(app, dict) or not all(
                isinstance(app.get(key), str) and app[key] for key in fields
            ):
                raise ValueError(f"Invalid application #{index} in {path}")
            yield path, app


def values_path(app, env, default_namespace):
    namespace = app.get("namespace", default_namespace)
    suffix = ""
    if namespace != default_namespace:
        if not namespace.startswith(default_namespace + "-"):
            raise ValueError(f"Unexpected team namespace {namespace}")
        suffix = "." + namespace.removeprefix(default_namespace + "-")
    chart = Path(app["chartPath"])
    values = chart / f"values-k8s-{env}{suffix}.yaml"
    if (
        chart.is_absolute()
        or ".." in values.parts
        or not values.resolve().is_relative_to(Path.cwd())
    ):
        raise ValueError(f"Invalid values path {values}")
    if not values.is_file():
        raise ValueError(f"Missing registered values file {values}")
    return namespace, values


def check_environment(env, repository, branch):
    default_namespace = "team-" + repository.split("/")[-1].removeprefix("helm-charts-")
    hosts = {}
    covered = set()
    findings = []
    for path, app in applications(env):
        name = app["name"]
        source = app["repoURL"].removesuffix(".git")
        if source != f"https://github.com/{repository}" or app["revision"] != branch:
            findings.append(
                (
                    path,
                    f"{env}: cannot verify {name} from another repository or revision",
                )
            )
            continue

        namespace, values = values_path(app, env, default_namespace)
        try:
            for obj in render(name, namespace, values):
                if not obj:
                    continue
                spec = obj.get("spec") or {}
                if (
                    obj.get("kind") == "Ingress"
                    and spec.get("ingressClassName") == "nginx-apps"
                ):
                    for rule in spec.get("rules") or [{}]:
                        host = rule.get("host")
                        if host:
                            hosts[host.lower()] = (values, obj["metadata"]["name"])
                        else:
                            findings.append(
                                (
                                    values,
                                    f"{env}: {name} has a public Ingress rule without a host",
                                )
                            )
                elif obj.get("kind") == "ScrapeConfig" and obj.get(
                    "apiVersion", ""
                ).startswith("monitoring.coreos.com/"):
                    if target := probe_host(spec):
                        covered.add(target)
        except (TypeError, AttributeError, KeyError):
            raise ValueError(
                f"Invalid rendered manifest structure for {name} with {values}"
            ) from None

    for host in sorted(hosts.keys() - covered):
        values, ingress = hosts[host]
        findings.append(
            (
                values,
                f"{env}: Ingress {ingress} exposes {host} without an active HTTPS Blackbox check. "
                f"Register a check for {host} in this environment.",
            )
        )
    if hosts:
        print(
            f"{env}: {len(hosts.keys() & covered)}/{len(hosts)} nginx-apps hosts covered"
        )
    else:
        print(f"{env}: no registered nginx-apps hosts found")
    return findings


def annotate(level, message, path=None):
    # Escape caller-controlled data for GitHub workflow commands.
    def escape(value):
        return str(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")

    location = ""
    if path:
        location = " file=" + escape(path).replace(",", "%2C").replace(":", "%3A")
    print(f"::{level}{location}::{escape(message)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", required=True, help="owner/helm-charts-team")
    parser.add_argument("--branch", default="main")
    parser.add_argument("--mode", choices=("warning", "enforce"), default="warning")
    args = parser.parse_args()
    enforce = args.mode == "enforce"
    failed = False
    for env in ("prod", "prod-critical"):
        try:
            findings = check_environment(env, args.repository, args.branch)
        except yaml.YAMLError:
            annotate("error", f"Cannot parse {env} Argo CD application lists")
            return 2
        except ValueError as exc:
            annotate("error", str(exc))
            return 2
        for path, message in findings:
            annotate("error" if enforce else "warning", message, path)
        if findings and enforce:
            failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
