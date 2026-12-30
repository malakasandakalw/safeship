"""End-to-end tests. They run the real scanners, so run `safeship.py install` first.

Fake secrets are generated at run time, so this repository never contains one.
"""
import contextlib
import importlib.util
import io
import json
import os
import random
import string
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).parents[1] / "plugins/safeship/scripts/safeship.py"
spec = importlib.util.spec_from_file_location("safeship", SCRIPT)
safeship = importlib.util.module_from_spec(spec)
spec.loader.exec_module(safeship)


def fake_token():
    return "ghp_" + "".join(random.choices(string.ascii_letters + string.digits, k=36))


def git(root, *args, check=True):
    return subprocess.run(["git", "-c", "user.name=test", "-c", "user.email=test@example.com", "-C", str(root), *args],
                          check=check, capture_output=True, text=True)


def write(root, name, text):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = safeship.main([str(a) for a in args])
    return code, out.getvalue() + err.getvalue()


class Project(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        git(self.root, "init", "-q")

    def commit(self, message="x"):
        git(self.root, "add", "-A")
        git(self.root, "commit", "-qm", message)

    def findings(self):
        return json.loads((self.root / ".safeship/findings.json").read_text(encoding="utf-8"))["findings"]


class VulnerableApp(Project):
    def test_every_scanner_finds_its_planted_problem(self):
        old, new, ignored = fake_token(), fake_token(), fake_token()
        write(self.root, "old.js", f'const t = "{old}";\n')
        self.commit("add")
        (self.root / "old.js").unlink()
        write(self.root, "server.js", "const express = require('express');\nconst cp = require('child_process');\n"
              "const app = express();\napp.get('/ping', (req, res) => {\n"
              "  cp.exec('ping ' + req.query.host, (e, out) => res.send(out));\n});\n")
        write(self.root, "Dockerfile", 'FROM node:22\nCOPY . .\nCMD ["node", "server.js"]\n')
        write(self.root, ".env", "MODE=demo\n")
        write(self.root, ".env.example", "MODE=\n")
        write(self.root, "package.json", '{"name":"a","version":"1.0.0","dependencies":{"lodash":"4.17.15"}}')
        write(self.root, "package-lock.json", json.dumps({
            "name": "a", "version": "1.0.0", "lockfileVersion": 3, "packages": {
                "": {"name": "a", "version": "1.0.0", "dependencies": {"lodash": "4.17.15"}},
                "node_modules/lodash": {"version": "4.17.15"}}}))
        self.commit("app")
        write(self.root, "new.js", f'const t = "{new}";\n')
        write(self.root, ".gitignore", "local.js\n")
        write(self.root, "local.js", f'const t = "{ignored}";\n')

        code, output = cli("scan", self.root)
        self.assertEqual(code, 1, output)
        found = self.findings()
        paths = {(f["tool"], f["path"]) for f in found}
        self.assertIn(("gitleaks", "old.js"), paths, "secret deleted from the code but still in history")
        self.assertIn(("gitleaks", "new.js"), paths, "secret not committed yet")
        self.assertNotIn(("gitleaks", "local.js"), paths, "git-ignored file")
        self.assertIn(("semgrep", "server.js"), paths)
        self.assertIn(("safeship", ".env"), paths)
        self.assertIn(("trivy", "Dockerfile"), paths, "container runs as root")
        self.assertNotIn(("safeship", ".env.example"), paths)
        lodash = [f for f in found if f["tool"] == "osv-scanner"]
        self.assertEqual(len(lodash), 1)
        self.assertIn("lodash 4.17.15", lodash[0]["title"])
        self.assertIn("Upgrade to 4.", lodash[0]["detail"])

        for report in (self.root / ".safeship").iterdir():
            text = report.read_text(encoding="utf-8")
            for secret in (old, new, ignored):
                self.assertNotIn(secret, text)
        self.assertNotIn(".safeship", git(self.root, "status", "--porcelain").stdout)

        write(self.root, "safeship-ignore.txt", "".join(f"{f['id']}  # test\n" for f in found))
        code, output = cli("scan", self.root)
        self.assertEqual(code, 0, output)
        self.assertEqual(self.findings(), [])


class CleanApp(Project):
    def test_clean_app_passes(self):
        write(self.root, "add.py", "def add(a, b):\n    return a + b\n")
        self.commit()
        code, output = cli("scan", self.root)
        self.assertEqual((code, self.findings()), (0, []), output)

    def test_folder_without_git_or_commits(self):
        write(self.root, "a.js", f'const t = "{fake_token()}";\n')
        code, output = cli("scan", self.root, "--only", "secrets")
        self.assertEqual(code, 1, output)
        with tempfile.TemporaryDirectory() as plain:
            write(Path(plain), "a.js", f'const t = "{fake_token()}";\n')
            self.assertEqual(cli("scan", plain, "--only", "secrets")[0], 1)


class NoLockfile(Project):
    def test_unchecked_packages_are_reported(self):
        deps = '{"dependencies": {"express": "^4.0.0"}}'
        write(self.root, "web/package.json", deps)
        write(self.root, "api/pyproject.toml", '[project]\nname = "a"\ndependencies = [\n  "fastapi",\n]\n')
        write(self.root, "empty/package.json", '{"name": "a", "dependencies": {}}')
        write(self.root, "mono/package-lock.json", '{"name": "m", "lockfileVersion": 3, "packages": {}}')
        write(self.root, "mono/packages/ui/package.json", deps)
        with tempfile.TemporaryDirectory() as plain:
            write(Path(plain), "package.json", deps)
            write(Path(plain), "node_modules/x/package.json", deps)
            found = safeship.unlocked_manifests(Path(plain), False)
            self.assertEqual([f["path"] for f in found], ["package.json"])
        code, output = cli("scan", self.root, "--only", "dependencies", "--fail-on", "medium")
        self.assertEqual(code, 1, output)
        self.assertEqual({f["path"] for f in self.findings()}, {"web/package.json", "api/pyproject.toml"})


class BrokenScanner(Project):
    def test_missing_scanner_is_not_clean(self):
        with tempfile.TemporaryDirectory() as empty, mock.patch.object(safeship, "HOME", Path(empty)):
            code, output = cli("scan", self.root)
        self.assertEqual(code, 2)
        self.assertEqual(output.count("FAILED"), 4)
        self.assertIn("INCOMPLETE", output)

    def test_crashing_scanner_is_not_clean(self):
        crashed = subprocess.CompletedProcess([], 7, "", "boom")
        real = safeship.run
        with mock.patch.object(safeship, "run", lambda cmd, **k: real(cmd, **k) if cmd[0] == "git" else crashed):
            code, output = cli("scan", self.root)
        self.assertEqual(code, 2)
        self.assertEqual(output.count("FAILED"), 4)

    def test_ignore_without_reason_is_rejected(self):
        write(self.root, "safeship-ignore.txt", "0123456789ab\n")
        code, output = cli("scan", self.root)
        self.assertEqual(code, 2)
        self.assertIn("reason", output)

    def test_wrong_checksum_is_rejected(self):
        with mock.patch.object(safeship.urllib.request, "urlopen", lambda *a, **k: io.BytesIO(b"tampered")):
            with self.assertRaisesRegex(safeship.ScanError, "checksum mismatch"):
                safeship.download("https://example.com/x", "0" * 64)


class FakeSite(BaseHTTPRequestHandler):
    """careless=True leaks .env and trusts every origin; otherwise unknown paths get the app's HTML page."""
    careless = True

    def do_GET(self):
        leak = self.careless and self.path == "/.env"
        self.send_response(200)
        if self.careless and self.headers.get("Origin"):
            self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.end_headers()
        self.wfile.write(b"DB_PASSWORD=x\n" if leak else b"<html>app</html>")

    def log_message(self, *_args):
        pass


class Live(Project):
    def serve(self, careless):
        handler = type("Handler", (FakeSite,), {"careless": careless})
        server = HTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}"

    def test_exposed_file_and_open_cors(self):
        rules = {f["rule"]: f["severity"] for f in safeship.check_exposure(self.serve(True), {})}
        self.assertEqual(rules, {"exposed-file": "critical", "cors-any-origin": "high"})
        self.assertEqual(safeship.check_exposure(self.serve(False), {}), [])

    def test_other_computers_need_explicit_permission(self):
        for url in ("https://example.com", "http://192.168.1.5", "http://localhost.example.com", "http://127.0.0.1@example.com"):
            with mock.patch.object(safeship, "fetch", side_effect=AssertionError("sent a request")):
                code, output = cli("live", url)
            self.assertEqual(code, 2, url)
            self.assertIn("--allow-host", output)

    def test_openapi_on_another_site_is_rejected(self):
        code, output = cli("live", "http://localhost:1", "--openapi", "https://example.com/openapi.json")
        self.assertEqual(code, 2)
        self.assertIn("same site", output)

    def test_broken_zap_is_not_clean(self):
        url = self.serve(False)
        crashed = subprocess.CompletedProcess([], 1, "", "docker: cannot connect")
        real = safeship.run
        ports = []

        def fake_run(cmd, **kwargs):
            if cmd[0] != "docker":
                return real(cmd, **kwargs)
            ports.append(cmd[cmd.index("-port") + 1])
            self.assertIn("--memory", cmd)
            return crashed

        with mock.patch.object(safeship, "free_memory_gb", lambda: 8), mock.patch.object(safeship, "run", fake_run), mock.patch.object(safeship.shutil, "which", lambda _name: "docker"):
            code, output = cli("live", url, "--out", self.root / "report")
        self.assertEqual(code, 2)
        self.assertIn("INCOMPLETE", output)
        self.assertNotEqual(ports, [8080], "8080 is often in use")

    def test_zap_does_not_start_when_memory_is_low(self):
        with mock.patch.object(safeship, "free_memory_gb", lambda: 2.0), \
                mock.patch.object(safeship.shutil, "which", lambda _name: "docker"), \
                mock.patch.object(safeship, "run", side_effect=AssertionError("started a container")):
            with self.assertRaisesRegex(safeship.ScanError, "memory"):
                safeship.check_zap("http://localhost:1", {}, True, 5, None)

    def test_read_only_plan_sends_no_attacks(self):
        jobs = {j["type"]: j for j in safeship.zap_plan("http://localhost:1", {}, False, 5, "http://localhost:1/openapi.json")["jobs"]}
        self.assertFalse({"activeScan", "spiderAjax", "openapi"} & set(jobs))
        self.assertIs(jobs["spider"]["parameters"]["postForm"], False)
        active = {j["type"] for j in safeship.zap_plan("http://localhost:1", {}, True, 5, None)["jobs"]}
        self.assertIn("activeScan", active)


class Coverage(Project):
    def answers(self, **changes):
        write(self.root, "app.py", "one\ntwo\n")
        items = json.loads(safeship.CHECKLIST.read_text(encoding="utf-8"))["requirements"]
        data = {i["id"]: {"verdict": "not_applicable", "evidence": "no such feature"} for i in items}
        data.update({key.replace("_", "."): value for key, value in changes.items()})
        write(self.root, "answers.json", json.dumps(data))
        code, output = cli("coverage", self.root, "--answers", self.root / "answers.json")
        return code, output, (self.root / ".safeship/coverage.md").read_text(encoding="utf-8")

    def test_new_answers_file_claims_nothing(self):
        self.assertEqual(cli("coverage", self.root)[0], 0)
        path = self.root / ".safeship/coverage-answers.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual((len(data), {a["verdict"] for a in data.values()}), (70, {"not_checked"}))
        self.assertEqual(cli("coverage", self.root, "--answers", path)[0], 2)

    def test_claims_need_evidence_that_exists(self):
        for evidence in ("", "looks good", "app.py:99", "missing.py:1", "../../etc/passwd:1"):
            code, output, _ = self.answers(**{"1_2_4": {"verdict": "pass", "evidence": evidence}})
            self.assertEqual(code, 2, evidence)
            self.assertIn("1.2.4 counted as not checked", output)
        self.assertEqual(self.answers(**{"1_2_4": {"verdict": "pass", "evidence": "app.py:2 uses parameters"}})[0], 0)

    def test_https_cannot_pass_from_reading_code(self):
        _, _, report = self.answers(**{"12_1_1": {"verdict": "pass", "evidence": "app.py:1"}})
        self.assertIn("Needs a person (1)", report)

    def test_failures_and_mistakes(self):
        self.assertEqual(self.answers(**{"8_2_2": {"verdict": "fail", "evidence": "app.py:1 no owner check"}})[0], 1)
        self.assertEqual(self.answers(**{"8_2_2": {"verdict": "perfect"}})[0], 2)
        self.assertEqual(self.answers(**{"99_1": {"verdict": "pass", "evidence": "app.py:1"}})[0], 2)


class Init(Project):
    def test_hook_blocks_secrets_and_allows_normal_commits(self):
        self.assertEqual(cli("init", self.root)[0], 0)
        write(self.root, "ok.js", "const a = 1;\n")
        self.commit("the hook lets normal code and the kit's own files through")
        token = fake_token()
        write(self.root, "bad.js", f'const t = "{token}";\n')
        git(self.root, "add", "-A")
        blocked = git(self.root, "commit", "-qm", "bad", check=False)
        self.assertNotEqual(blocked.returncode, 0)
        self.assertNotIn(token, blocked.stdout + blocked.stderr)
        self.assertEqual(git(self.root, "log", "--format=%s").stdout.count("\n"), 1)

    def test_existing_files_are_kept(self):
        write(self.root, ".git/hooks/pre-commit", "#!/bin/sh\necho mine\n")
        write(self.root, ".github/workflows/safeship.yml", "mine\n")
        _, output = cli("init", self.root)
        self.assertEqual(output.count("SKIPPED"), 2)
        self.assertIn("mine", (self.root / ".git/hooks/pre-commit").read_text())
        self.assertEqual((self.root / ".github/workflows/safeship.yml").read_text(), "mine\n")

    def test_husky_is_respected(self):
        git(self.root, "config", "core.hooksPath", ".husky")
        _, output = cli("init", self.root, "--no-ci")
        self.assertIn("husky", output)
        self.assertFalse((self.root / ".git/hooks/pre-commit").exists())


class Versions(unittest.TestCase):
    def test_lowest_version_that_fixes_everything(self):
        def vuln(*fixes):
            return {"affected": [{"package": {"name": "p"}, "ranges": [{"type": "SEMVER", "events": [{"fixed": f}]} for f in fixes]}]}
        package = {"name": "p", "version": "2.1.0"}
        self.assertEqual(safeship.fixed_version(package, [vuln("1.9.9", "2.2.0"), vuln("2.10.0", "3.0.0")]), "2.10.0")
        self.assertIsNone(safeship.fixed_version(package, [vuln("2.2.0"), vuln()]))


if __name__ == "__main__":
    unittest.main()
