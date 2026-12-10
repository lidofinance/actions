"""A local stand-in for the Socket API and the GitHub API, for the tests of the Socket CLI.

It answers the requests the CLI makes during a scan and records every request.
A comparison is built the way Socket builds it: a package with a new version is
"updated", and its alerts that were already present on the old version are left
out. All alerts of a scan are available from the scan itself.
"""
import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ORG = "test-org"
SUPPORTED_FILES = {"npm": {"packagejson": {"pattern": "package.json"}}}


def package(name, version, *alerts):
    """A scanned package. Each alert is (type, action); action is "error" (Block) or "warn"."""
    return {
        "id": f"{name}-{version}", "type": "npm", "name": name, "version": version,
        "direct": True, "manifestFiles": [{"file": "package.json"}], "topLevelAncestors": [],
        "author": [], "licenseDetails": [], "score": {
            "supplyChain": 1, "quality": 1, "maintenance": 1, "vulnerability": 1, "license": 1, "overall": 1,
        },
        "alerts": [{
            "key": f"{name}-{kind}", "type": kind, "severity": "high", "category": "vulnerability",
            "action": action, "props": {},
        } for kind, action in alerts],
    }


class SocketStub:
    def __init__(self):
        self.scans = {}          # scan ID -> packages
        self.next_scan = []      # packages of the scan the CLI is about to create
        self.head_scan_id = None  # the newest scan on the default branch, if there is one
        self.default_branch = "main"  # the default branch of the repository in Socket
        self.requests = []       # (method, path, query as a dict)
        self.fail = set()        # path fragments answered with HTTP 500
        self.comparison_ready = True
        self.comments = []       # bodies of the PR comments the CLI posted
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.url = f"http://127.0.0.1:{self._server.server_port}"
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def close(self):
        self._server.shutdown()
        self._server.server_close()

    def created_scans(self):
        """Query parameters of every scan the CLI created."""
        return [query for method, path, query in self.requests
                if method == "POST" and path == f"/v0/orgs/{ORG}/full-scans"]

    def compare(self, before, after, all_alerts=False):
        old = {p["name"]: p for p in self.scans[before]}
        new = {p["name"]: p for p in self.scans[after]}
        result = {"added": [], "removed": [], "unchanged": [], "replaced": [], "updated": []}
        for name, pkg in new.items():
            if name not in old:
                result["added"].append({**pkg, "diffType": "added"})
            elif all_alerts:
                kind = "unchanged" if old[name]["version"] == pkg["version"] else "updated"
                result[kind].append({**pkg, "diffType": kind})
            elif old[name]["version"] == pkg["version"]:
                result["unchanged"].append({**pkg, "diffType": "unchanged", "alerts": []})
            else:
                known = {alert["key"] for alert in old[name]["alerts"]}
                fresh = [alert for alert in pkg["alerts"] if alert["key"] not in known]
                result["updated"].append({**pkg, "diffType": "updated", "alerts": fresh})
                result["replaced"].append({**old[name], "diffType": "replaced", "alerts": []})
        for name, pkg in old.items():
            if name not in new:
                result["removed"].append({**pkg, "diffType": "removed"})
        return result

    def _handler(stub):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, status, body, ndjson=False):
                if ndjson:
                    data = "\n".join(json.dumps(item) for item in body).encode()
                else:
                    data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("content-type", "application/x-ndjson" if ndjson else "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def handle_request(self):
                url = urllib.parse.urlsplit(self.path)
                query = dict(urllib.parse.parse_qsl(url.query))
                body = self.rfile.read(int(self.headers.get("content-length") or 0))
                stub.requests.append((self.command, url.path, query))
                if any(fragment in url.path for fragment in stub.fail):
                    return self.reply(500, {"error": {"message": "stub failure"}})
                parts = url.path.strip("/").split("/")
                method = self.command

                if parts[:1] == ["repos"]:  # GitHub API
                    if method == "GET":
                        return self.reply(200, [])
                    stub.comments.append(json.loads(body or b"{}").get("body", ""))
                    return self.reply(201, {"id": len(stub.comments)})
                if parts == ["v0", "python-cli-runs"]:
                    return self.reply(200, {})
                if parts == ["v0", "organizations"]:
                    return self.reply(200, {"organizations": {"1": {
                        "id": "1", "name": ORG, "slug": ORG, "plan": "enterprise", "image": "",
                    }}})
                if parts == ["v0", "report", "supported"]:
                    return self.reply(200, SUPPORTED_FILES)
                if parts[:3] != ["v0", "orgs", ORG]:
                    return self.reply(404, {"error": {"message": f"stub: {url.path}"}})
                rest = parts[3:]

                if rest == ["full-scans"] and method == "POST":
                    scan_id = f"scan-{len(stub.scans) + 1}"
                    # tmp=true is the empty scan the CLI creates when it finds no baseline.
                    stub.scans[scan_id] = [] if query.get("tmp", "").lower() == "true" else stub.next_scan
                    return self.reply(201, self.scan_metadata(scan_id, query))
                if rest == ["full-scans"] and method == "GET":
                    # The CLI looks for its baseline here: the newest scan of the same
                    # type on the default branch of the repository.
                    found = stub.head_scan_id and query.get("branch") == stub.default_branch
                    results = [{**self.scan_metadata(stub.head_scan_id, query), "tmp": False}] if found else []
                    return self.reply(200, {"results": results, "nextPage": None})
                if rest == ["full-scans", "diff"]:  # the older comparison, which keeps every alert
                    before, after = query["before"], query["after"]
                    artifacts = stub.compare(before, after, all_alerts=True)
                    return self.reply(200, {
                        "before": self.scan_metadata(before, {}), "after": self.scan_metadata(after, {}),
                        "diff_report_url": f"https://socket.dev/dashboard/org/{ORG}/diff/{before}/{after}",
                        "artifacts": artifacts,
                    })
                if rest[:1] == ["full-scans"] and len(rest) == 3 and rest[2] == "metadata":
                    return self.reply(200, self.scan_metadata(rest[1], {}))
                if rest[:1] == ["full-scans"] and len(rest) == 2 and method == "GET":
                    return self.reply(200, stub.scans[rest[1]], ndjson=True)
                if rest[:1] == ["repos"] and method == "GET":
                    return self.reply(200, {
                        "id": "repo-1", "slug": rest[1], "name": rest[1], "default_branch": stub.default_branch,
                        "head_full_scan_id": stub.head_scan_id, "visibility": "private", "archived": False,
                    })
                if rest[:1] == ["repos"]:
                    return self.reply(200, {"id": "repo-1", "slug": "test-repo", "head_full_scan_id": None})
                if rest == ["diff-scans", "from-ids"]:
                    diff_id = f"{query['before']}..{query['after']}"
                    return self.reply(201, {"diff_scan": {"id": diff_id}})
                if rest[:1] == ["diff-scans"] and len(rest) == 2 and method == "GET":
                    if not stub.comparison_ready:
                        return self.reply(202, {"status": "processing"})
                    before, after = rest[1].split("..")
                    return self.reply(200, {"diff_scan": {
                        "id": rest[1], "artifacts": stub.compare(before, after),
                    }})
                if rest[:2] == ["settings", "security-policy"]:
                    return self.reply(200, {"securityPolicyRules": {}})
                return self.reply(404, {"error": {"message": f"stub: {method} {url.path}"}})

            def scan_metadata(self, scan_id, query):
                return {
                    "id": scan_id, "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z",
                    "organization_id": "1", "organization_slug": ORG, "repository_id": "repo-1",
                    "repo": query.get("repo", "test-repo"), "branch": query.get("branch", "main"),
                    "html_report_url": f"https://socket.dev/dashboard/org/{ORG}/sbom/{scan_id}",
                    "commit_hash": query.get("commit_hash"), "scan_state": "resolve",
                    "committers": [], "commit_message": "", "pull_request": None,
                }

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = handle_request

        return Handler
