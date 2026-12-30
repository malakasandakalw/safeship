#!/usr/bin/env python3
"""safeship: run free security scanners on a project and merge the results.

  install   download pinned, checksum-verified scanners into ~/.safeship
  doctor    show what is installed
  scan      scan a project's files, write .safeship/report.md and findings.json
  live      check a running local or staging site, write .safeship/live-report.md
  coverage  show which OWASP ASVS Level 1 requirements were checked, and which were not
  init      add a pre-commit secret check and a GitHub Actions workflow

Exit codes of scan and live: 0 = nothing at or above --fail-on, 1 = findings,
2 = a scanner did not run properly (never treat that as "clean").
Standard library only. Python 3.10+.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from ipaddress import ip_address
from pathlib import Path

HOME = Path(os.environ.get("SAFESHIP_HOME") or Path.home() / ".safeship")
WINDOWS = os.name == "nt"
EXE = ".exe" if WINDOWS else ""
SEVERITIES = ["low", "medium", "high", "critical"]
IGNORE_FILE = "safeship-ignore.txt"

# To upgrade a tool: change the version and every checksum, then run the tests.
GITLEAKS = "8.30.1"
GITLEAKS_SHA256 = {
    "linux_x64.tar.gz": "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
    "linux_arm64.tar.gz": "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080",
    "darwin_x64.tar.gz": "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709",
    "darwin_arm64.tar.gz": "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5",
    "windows_x64.zip": "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e",
    "windows_arm64.zip": "b95f5e4f5c425cedca7ee203d9afd29597e692c4924a12ed42f970537c72cc0f",
}
OSV = "2.8.1"
OSV_SHA256 = {
    "linux_amd64": "57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f",
    "linux_arm64": "883a9bd165b837e92a745ec87d7a307d663420009f553d1a78415a399a7d63fc",
    "darwin_amd64": "a4c9f489224ef5e0696fb7bb4d85bacdf24b668107af0c072f91298d68662c45",
    "darwin_arm64": "93c32a5854767fe0d99a5065ee082d9d9f62a20499b3dae2d0d7d21e62d84fe5",
    "windows_amd64.exe": "aa70d283726977941ff7a0f227601f763b359b68d81f24e8514e7fe7b90809af",
    "windows_arm64.exe": "b69ad6146847a06e01047dd1f67512745fd725289b67394235608943f6a087d9",
}
TRIVY = "0.77.0"  # 0.69.4 to 0.69.6 were malicious releases, never use those
TRIVY_SHA256 = {
    "Linux-64bit.tar.gz": "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6",
    "Linux-ARM64.tar.gz": "fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595",
    "macOS-64bit.tar.gz": "80418b41b3371b2013a28d438f6051e0d430ba6619a71efb4bcb423b367fdfd7",
    "macOS-ARM64.tar.gz": "83a0ed9b360e31c07b9bdfed3dadea01136f83fbe3b7f6f57112b2aa033783c5",
    "windows-64bit.zip": "a9edb7f1fa8cc1617368dc9012a949448f37e0649f3995028bf15d0915115ceb",
}
SCHEMATHESIS = "4.36.5"
ZAP_IMAGE = "ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"
ZAP_MEMORY_GB = 3  # hard limit, so that a scan cannot freeze the computer
SEMGREP = "1.190.0"
SEMGREP_CONFIGS = ["p/default", "p/owasp-top-ten"]


class ScanError(Exception):
    pass


def tool_path(name: str) -> Path:
    if name in ("semgrep", "schemathesis"):
        return HOME / f"{name}-venv" / ("Scripts" if WINDOWS else "bin") / f"{name}{EXE}"
    return HOME / "bin" / f"{name}{EXE}"


def run(cmd, cwd=None, timeout=900, env=None):
    return subprocess.run([str(c) for c in cmd], cwd=cwd, timeout=timeout, env=env,
                          capture_output=True, text=True, encoding="utf-8", errors="replace")


# ---------------------------------------------------------------- install

def installed_versions() -> dict:
    try:
        return json.loads((HOME / "versions.json").read_text())
    except (OSError, ValueError):
        return {}


def download(url: str, sha256: str) -> bytes:
    with urllib.request.urlopen(url, timeout=120) as response:
        data = response.read()
    actual = hashlib.sha256(data).hexdigest()
    if actual != sha256:
        raise ScanError(f"checksum mismatch for {url}\n  expected {sha256}\n  got      {actual}")
    return data


def place(name: str, data: bytes) -> None:
    target = tool_path(name)
    target.parent.mkdir(parents=True, exist_ok=True)
    partial = target.with_name(target.name + ".new")
    partial.write_bytes(data)
    partial.chmod(0o755)
    os.replace(partial, target)


def platform_key() -> tuple[str, bool]:
    system = platform.system().lower()
    machine = platform.machine().lower()
    if system not in ("linux", "darwin", "windows") or machine not in ("x86_64", "amd64", "arm64", "aarch64"):
        raise ScanError(f"no prebuilt scanners for {system}/{machine}")
    return system, machine in ("arm64", "aarch64")


def install_gitleaks() -> None:
    system, arm = platform_key()
    asset = f"{system}_{'arm64' if arm else 'x64'}.{'zip' if system == 'windows' else 'tar.gz'}"
    data = download(f"https://github.com/gitleaks/gitleaks/releases/download/v{GITLEAKS}/gitleaks_{GITLEAKS}_{asset}",
                    GITLEAKS_SHA256[asset])
    place("gitleaks", unpack(data, asset, "gitleaks"))


def unpack(data: bytes, asset: str, name: str) -> bytes:
    if asset.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            return archive.read(f"{name}.exe")
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        return archive.extractfile(name).read()


def install_trivy() -> None:
    system, arm = platform_key()
    asset = {"linux": f"Linux-{'ARM64' if arm else '64bit'}.tar.gz",
             "darwin": f"macOS-{'ARM64' if arm else '64bit'}.tar.gz",
             "windows": "windows-64bit.zip"}[system]
    data = download(f"https://github.com/aquasecurity/trivy/releases/download/v{TRIVY}/trivy_{TRIVY}_{asset}",
                    TRIVY_SHA256[asset])
    place("trivy", unpack(data, asset, "trivy"))


def install_osv() -> None:
    system, arm = platform_key()
    asset = f"{system}_{'arm64' if arm else 'amd64'}{'.exe' if system == 'windows' else ''}"
    place("osv-scanner", download(
        f"https://github.com/google/osv-scanner/releases/download/v{OSV}/osv-scanner_{asset}", OSV_SHA256[asset]))


def install_python_tool(name: str, version: str) -> None:
    venv = HOME / f"{name}-venv"
    python = tool_path(name).with_name(f"python{EXE}")
    uv = shutil.which("uv")
    if uv:
        steps = [[uv, "venv", "--clear", "--python", sys.executable, venv],
                 [uv, "pip", "install", "--python", python, f"{name}=={version}"]]
    else:
        steps = [[sys.executable, "-m", "venv", "--clear", venv],
                 [python, "-m", "pip", "install", "--disable-pip-version-check", f"{name}=={version}"]]
    for step in steps:
        result = run(step)
        if result.returncode:
            hint = "\nOn Debian/Ubuntu try: sudo apt install python3-venv" if "ensurepip" in result.stdout + result.stderr else ""
            raise ScanError((result.stderr or result.stdout).strip()[-800:] + hint)


TOOLS = {"gitleaks": (GITLEAKS, install_gitleaks),
         "osv-scanner": (OSV, install_osv),
         "trivy": (TRIVY, install_trivy),
         "semgrep": (SEMGREP, lambda: install_python_tool("semgrep", SEMGREP))}
LIVE_TOOLS = {"schemathesis": (SCHEMATHESIS, lambda: install_python_tool("schemathesis", SCHEMATHESIS))}


def missing_tools(tools=TOOLS) -> list[str]:
    have = installed_versions()
    return [n for n, (version, _) in tools.items() if have.get(n) != version or not tool_path(n).exists()]


def cmd_install(args) -> int:
    tools = {**TOOLS, **LIVE_TOOLS} if args.live else TOOLS
    todo = missing_tools(tools)
    if not todo:
        print(f"All scanners are already installed in {HOME}")
        return 0
    print(f"Installing {', '.join(todo)} into {HOME} ...", flush=True)
    versions, failed = installed_versions(), False
    with ThreadPoolExecutor() as pool:
        jobs = {name: pool.submit(tools[name][1]) for name in todo}
    for name, job in jobs.items():
        error = job.exception()
        if error:
            failed = True
            print(f"  FAILED {name}: {error}")
        else:
            versions[name] = tools[name][0]
            print(f"  ok     {name} {tools[name][0]}")
    HOME.mkdir(parents=True, exist_ok=True)
    (HOME / "versions.json").write_text(json.dumps(versions, indent=2))
    return 2 if failed else 0


def cmd_doctor(_args) -> int:
    missing = missing_tools()
    for name, (version, _) in TOOLS.items():
        print(f"{'MISSING' if name in missing else 'ok     '} {name} {version}")
    if missing:
        print("Run the install command to fix this.")
    return 2 if missing else 0


# ---------------------------------------------------------------- scanners

def finding(tool, severity, rule, path, line, title, detail="", key="") -> dict:
    digest = hashlib.sha256("|".join([tool, rule, path, key]).encode()).hexdigest()[:12]
    return {"id": digest, "tool": tool, "severity": severity, "rule": rule, "path": path,
            "line": line, "title": title, "detail": detail}


def git_root(path: Path) -> Path | None:
    result = run(["git", "-C", path, "rev-parse", "--show-toplevel"])
    return Path(result.stdout.strip()) if result.returncode == 0 else None


def git_files(root: Path, *flags) -> list[str]:
    result = run(["git", "-C", root, "ls-files", "-z", *flags])
    if result.returncode:
        raise ScanError(result.stderr.strip())
    return [f for f in result.stdout.split("\0") if f]


def load_report(path: Path, result) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise ScanError(f"no readable report (exit {result.returncode}): {(result.stderr or result.stdout).strip()[-600:]}")


def scan_secrets(root: Path, is_git: bool, tmp: Path) -> list[dict]:
    def gitleaks(mode: str) -> list[dict]:
        report = tmp / f"gitleaks-{mode}.json"
        result = run([tool_path("gitleaks"), mode, ".", "--redact", "--no-banner", "--no-color", "--exit-code", "0",
                      "--max-target-megabytes", "5", "--report-format", "json", "--report-path", report], cwd=root)
        if result.returncode:
            raise ScanError(f"gitleaks {mode} exit {result.returncode}: {result.stderr.strip()[-600:]}")
        return load_report(report, result) or []

    has_commits = is_git and run(["git", "-C", root, "rev-parse", "--verify", "HEAD"]).returncode == 0
    with ThreadPoolExecutor() as pool:
        current_job = pool.submit(gitleaks, "dir")
        history_job = pool.submit(gitleaks, "git") if has_commits else None
    current, history = current_job.result(), history_job.result() if history_job else []

    out, seen = [], set()
    visible = set(git_files(root, "-co", "--exclude-standard")) if is_git else None
    for leak in history + current:
        path = Path(leak["File"]).as_posix()
        commit = leak.get("Commit", "")
        # Files git ignores (a local .env, build output) are not going to be published.
        if not commit and visible is not None and path not in visible:
            continue
        spot = (leak["RuleID"], path, leak["StartLine"])
        if spot in seen:
            continue
        seen.add(spot)
        where = f"in git history, commit {commit[:10]}" if commit else "not committed yet"
        out.append(finding("gitleaks", "high", leak["RuleID"], path, leak["StartLine"],
                           f"Possible secret: {leak['RuleID']}",
                           f"{where}. If it is real, revoke and replace it; deleting the line is not enough.",
                           key=f"{commit}|{leak['StartLine']}"))
    if is_git:
        for path in git_files(root):
            name = path.rsplit("/", 1)[-1]
            if re.fullmatch(r"\.env(\..+)?", name) and not re.search(r"example|sample|template|dist", name):
                out.append(finding("safeship", "high", "env-file-in-git", path, 1, "Environment file is tracked by git",
                                   "Run `git rm --cached` on it, add it to .gitignore, and replace any real secrets in it."))
    return out


def source_line(root: Path, path: str, line: int) -> str:
    try:
        return (root / path).read_text(encoding="utf-8", errors="replace").splitlines()[line - 1].strip()
    except (OSError, IndexError):
        return ""


def scan_code(root: Path, _is_git: bool, tmp: Path) -> list[dict]:
    report = tmp / "semgrep.json"
    venv_bin = tool_path("semgrep").parent
    env = {**os.environ, "SEMGREP_ENABLE_VERSION_CHECK": "0", "PYTHONUTF8": "1",
           "PATH": f"{venv_bin}{os.pathsep}{os.environ.get('PATH', '')}"}
    configs = [part for c in SEMGREP_CONFIGS for part in ("--config", c)]
    result = run([tool_path("semgrep"), "scan", *configs, "--metrics=off", "--quiet", "--json",
                  "--exclude", "safeship.py", "--exclude", ".safeship", "--output", report, "."], cwd=root, env=env)
    data = load_report(report, result)
    if result.returncode:
        raise ScanError(f"exit {result.returncode}: {(result.stderr or result.stdout).strip()[-600:]}")
    levels = {"CRITICAL": "critical", "ERROR": "high", "HIGH": "high", "WARNING": "medium", "MEDIUM": "medium"}
    out = []
    for hit in data["results"]:
        extra, meta = hit["extra"], hit["extra"].get("metadata", {})
        path, line = Path(hit["path"]).as_posix(), hit["start"]["line"]
        classes = meta.get("vulnerability_class") or []
        title = classes[0] if isinstance(classes, list) and classes else hit["check_id"].rsplit(".", 1)[-1]
        out.append(finding("semgrep", levels.get(extra["severity"], "low"), hit["check_id"], path, line, title,
                           " ".join(extra["message"].split()), key=source_line(root, path, line)))
    return out


def version_key(version: str) -> tuple:
    return tuple(int(n) for n in re.findall(r"\d+", version.split("+")[0].split("-")[0]))


def fixed_version(package: dict, vulns: list[dict]) -> str | None:
    """Lowest version that fixes every advisory, or None if one has no known fix."""
    current, needed = version_key(package["version"]), []
    for vuln in vulns:
        fixes = [event["fixed"] for affected in vuln.get("affected", [])
                 if affected.get("package", {}).get("name", "").lower() == package["name"].lower()
                 for rng in affected.get("ranges", []) if rng.get("type") != "GIT"
                 for event in rng.get("events", []) if "fixed" in event and version_key(event["fixed"]) > current]
        if not fixes:
            return None
        needed.append(min(fixes, key=version_key))
    return max(needed, key=version_key) if needed else None


LOCKFILES = {
    "package.json": ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"),
    "pyproject.toml": ("uv.lock", "poetry.lock", "pdm.lock", "pylock.toml", "requirements.txt"),
}


def unlocked_manifests(root: Path, is_git: bool) -> list[dict]:
    """Projects whose packages OSV-Scanner cannot check, which would otherwise look clean."""
    if is_git:
        files = git_files(root, "-co", "--exclude-standard")
    else:
        files = []
        for folder, folders, names in os.walk(root):
            folders[:] = [d for d in folders if d not in ("node_modules", "vendor", "site-packages") and not d.startswith(".")]
            files += [(Path(folder) / n).relative_to(root).as_posix() for n in names if n in LOCKFILES]
    out = []
    for path in files:
        manifest = root / path
        if manifest.name not in LOCKFILES or "node_modules" in manifest.parts or not manifest.is_file():
            continue
        text = manifest.read_text(encoding="utf-8", errors="replace")
        if not re.search(r'"(devD|d)ependencies"\s*:\s*\{\s*"|^dependencies\s*=\s*\[\s*["\']|^\[tool\.poetry\.dependencies\]', text, re.M):
            continue
        # A lockfile in a parent folder covers workspaces.
        folders = [f for f in manifest.parents if f == root or root in f.parents]
        if not any((folder / lock).exists() for folder in folders for lock in LOCKFILES[manifest.name]):
            out.append(finding("safeship", "medium", "no-lockfile", path, 1, "Packages were not checked: no lockfile",
                               f"Create one of these and scan again: {', '.join(LOCKFILES[manifest.name])}."))
    return out


def scan_dependencies(root: Path, is_git: bool, tmp: Path) -> list[dict]:
    report = tmp / "osv.json"
    result = run([tool_path("osv-scanner"), "scan", "source", "-r", "--allow-no-lockfiles",
                  "--format", "json", "--output-file", report, "."], cwd=root)
    if result.returncode not in (0, 1):
        raise ScanError(f"exit {result.returncode}: {result.stderr.strip()[-600:]}")
    data = load_report(report, result)
    out = unlocked_manifests(root, is_git)
    for source in data.get("results") or []:
        path = Path(os.path.relpath(source["source"]["path"], root)).as_posix()
        for entry in source["packages"]:
            package, vulns = entry["package"], entry.get("vulnerabilities") or []
            if not vulns:
                continue
            ids = sorted(v["id"] for v in vulns)
            scores = [float(g["max_severity"]) for g in entry.get("groups", []) if g.get("max_severity")]
            top = max(scores, default=None)
            if any(i.startswith("MAL-") for i in ids):
                severity = "critical"
            elif top is None:
                severity = "medium"
            else:
                severity = "critical" if top >= 9 else "high" if top >= 7 else "medium" if top >= 4 else "low"
            fix = fixed_version(package, vulns)
            dev = " (dev only)" if "dev" in (entry.get("dependency_groups") or []) else ""
            out.append(finding("osv-scanner", severity, ids[0], path, 1,
                               f"{package['name']} {package['version']}{dev}: {len(ids)} known "
                               f"{'vulnerability' if len(ids) == 1 else 'vulnerabilities'}",
                               f"{'Upgrade to ' + fix + ' or later' if fix else 'No single fixed version known'}. {', '.join(ids)}",
                               key=f"{package['name']}@{package['version']}|{','.join(ids)}"))
    return out


def scan_config(root: Path, _is_git: bool, tmp: Path) -> list[dict]:
    report = tmp / "trivy.json"
    result = run([tool_path("trivy"), "config", "--quiet", "--format", "json", "--output", report,
                  "--disable-telemetry", "--skip-version-check", "--skip-dirs", "**/node_modules", "."], cwd=root)
    if result.returncode:
        raise ScanError(f"exit {result.returncode}: {result.stderr.strip()[-600:]}")
    grouped = {}
    for target in load_report(report, result).get("Results") or []:
        for issue in target.get("Misconfigurations") or []:
            line = issue.get("CauseMetadata", {}).get("StartLine") or 1
            grouped.setdefault((target["Target"], issue["ID"]), (issue, []))[1].append(line)
    out = []
    for (path, rule), (issue, lines) in grouped.items():
        severity = issue["Severity"].lower()
        also = f" Also on lines {', '.join(map(str, sorted(set(lines))[1:]))}." if len(set(lines)) > 1 else ""
        out.append(finding("trivy", severity if severity in SEVERITIES else "low", rule, Path(path).as_posix(), min(lines),
                           issue["Title"].split(". ")[0][:150], f"{issue.get('Resolution', '')}.{also}"))
    return out


SCANNERS = {"secrets": ("gitleaks", scan_secrets), "code": ("semgrep", scan_code),
            "dependencies": ("osv-scanner", scan_dependencies), "config": ("trivy", scan_config)}


# ---------------------------------------------------------------- scan

def load_ignores(root: Path) -> dict[str, str]:
    path, ignores = root / IGNORE_FILE, {}
    if not path.exists():
        return ignores
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        ident, _, reason = raw.partition("#")
        if not re.fullmatch(r"[0-9a-f]{12}", ident.strip()) or not reason.strip():
            raise ScanError(f"{IGNORE_FILE}:{number} must look like: <12-character id>  # reason")
        ignores[ident.strip()] = reason.strip()
    return ignores


def write_report(out: Path, root: Path, status: dict, findings: list[dict], ignored: int, prefix: str = "") -> None:
    covered = ("the running site only, not its code" if prefix else "files only, not the running site")
    out.mkdir(parents=True, exist_ok=True)
    (out / ".gitignore").write_text("*\n")
    (out / f"{prefix}findings.json").write_text(json.dumps(
        {"project": str(root), "scanners": status, "ignored": ignored, "findings": findings}, indent=2), encoding="utf-8")
    text = ["# safeship report", "", "| Check | Status |", "| --- | --- |"]
    text += [f"| {name} | {state} |" for name, state in status.items()]
    text += ["", f"{len(findings)} findings, {ignored} ignored through `{IGNORE_FILE}`.",
             f"This covers {covered}. These are candidates from automated tools, so check each one before acting on it.",
             "Missing permission checks between users are **not** covered here; use the access-check skill for those.", ""]
    for severity in reversed(SEVERITIES):
        group = [f for f in findings if f["severity"] == severity]
        if group:
            text += [f"## {severity.capitalize()} ({len(group)})", ""]
            text += [f"- **{f['title']}** `{f['path']}{'' if prefix else ':' + str(f['line'])}` ({f['tool']}, id `{f['id']}`)  \n  {f['detail']}" for f in group]
            text.append("")
    (out / f"{prefix}report.md").write_text("\n".join(text), encoding="utf-8")


def cmd_scan(args) -> int:
    target = Path(args.path).resolve()
    if not target.is_dir():
        raise ScanError(f"not a folder: {target}")
    top = git_root(target)
    root = top or target
    if root != target:
        print(f"Scanning the whole repository: {root}")
    missing = missing_tools()

    def one(name):
        tool, scanner = SCANNERS[name]
        if tool in missing:
            raise ScanError("not installed, run the install command")
        with tempfile.TemporaryDirectory(prefix="safeship-") as tmp:
            return scanner(root, top is not None, Path(tmp))

    return run_checks({name: lambda name=name: one(name) for name in args.only or SCANNERS}, root, args)


def run_checks(checks: dict, root: Path, args, prefix: str = "") -> int:
    ignores = load_ignores(root)
    with ThreadPoolExecutor() as pool:
        jobs = {name: pool.submit(check) for name, check in checks.items()}
    status, findings = {}, []
    for name, job in jobs.items():
        error = job.exception()
        if error:
            status[name] = "FAILED: " + " ".join(str(error).split())
        else:
            status[name] = "ok"
            findings += job.result()
    kept = [f for f in findings if f["id"] not in ignores]
    kept.sort(key=lambda f: (-SEVERITIES.index(f["severity"]), f["tool"], f["path"], f["line"]))
    out = Path(args.out).resolve() if args.out else root / ".safeship"
    write_report(out, root, status, kept, len(findings) - len(kept), prefix)

    for name, state in status.items():
        print(f"{name:13} {state}")
    print("Findings: " + ", ".join(f"{sum(f['severity'] == s for f in kept)} {s}" for s in reversed(SEVERITIES))
          + f" ({len(findings) - len(kept)} ignored)")
    print(f"Report: {out / (prefix + 'report.md')}")
    if any(state != "ok" for state in status.values()):
        print("INCOMPLETE: at least one check did not run, so this is not a clean result.")
        return 2
    limit = SEVERITIES.index(args.fail_on)
    return int(any(SEVERITIES.index(f["severity"]) >= limit for f in kept))


# ---------------------------------------------------------------- live

def is_local(host: str) -> bool:
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


def fetch(url: str, headers=None) -> tuple[int, dict, str]:
    request = urllib.request.Request(url, headers={"User-Agent": "safeship", **(headers or {})})
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            code, answer = response.status, response
            body = response.read(200_000)
    except urllib.error.HTTPError as error:
        code, answer, body = error.code, error, error.read(200_000)
    except (OSError, ValueError) as error:
        raise ScanError(f"cannot reach {url}: {error}")
    return code, {k.lower(): v for k, v in answer.headers.items()}, body.decode("utf-8", "replace")


def check_exposure(url: str, header: dict) -> list[dict]:
    """Quick read-only requests for mistakes that should never be public."""
    base, out = url.rstrip("/"), []
    leaks = {"/.env": r"(?m)^[A-Z][A-Z0-9_]+\s*=", "/.git/HEAD": r"^(ref: refs/|[0-9a-f]{40}$)",
             "/.git/config": r"(?m)^\[core\]"}
    for path, pattern in leaks.items():
        code, _, body = fetch(base + path)
        if code == 200 and re.search(pattern, body) and "<html" not in body.lower():
            out.append(finding("safeship", "critical", "exposed-file", path, 1, f"{path} can be downloaded by anyone",
                               "Block it on the web server, and replace every secret it contains."))
    evil = "https://evil.example"
    _, headers, _ = fetch(base + "/", {"Origin": evil, **header})
    if headers.get("access-control-allow-origin") == evil:
        cookies = headers.get("access-control-allow-credentials", "").lower() == "true"
        out.append(finding("safeship", "high" if cookies else "low", "cors-any-origin", "/", 1,
                           "Any website can read this site's responses" + (" as the logged-in user" if cookies else ""),
                           "The server repeats back whatever Origin it is sent. Allow only your own domains."))
    return out


def zap_plan(url: str, header: dict, active: bool, minutes: int, openapi: str | None) -> dict:
    parts = urllib.parse.urlsplit(url)
    scope = re.escape(f"{parts.scheme}://{parts.netloc}") + "(/.*)?"
    jobs = []
    if header:
        jobs.append({"type": "replacer", "parameters": {"deleteAllRules": True}, "rules": [
            {"description": name, "url": scope, "matchType": "req_header", "matchString": name, "matchRegex": False,
             "replacementString": value} for name, value in header.items()]})
    jobs.append({"type": "passiveScan-config", "parameters": {"maxAlertsPerRule": 10, "scanOnlyInScope": True}})
    if openapi and active:
        jobs.append({"type": "openapi", "parameters": {"apiUrl": openapi, "targetUrl": url, "context": "app"}})
    jobs.append({"type": "spider", "parameters": {"context": "app", "url": url, "maxDuration": 2, "threadCount": 2, "postForm": False}})
    if active:
        jobs.append({"type": "spiderAjax", "parameters": {"context": "app", "url": url, "maxDuration": 2,
                                                          "browserId": "firefox-headless", "numberOfBrowsers": 1,
                                                          "inScopeOnly": True}})
    jobs.append({"type": "passiveScan-wait", "parameters": {"maxDuration": 5}})
    if active:
        jobs.append({"type": "activeScan", "parameters": {"context": "app", "maxScanDurationInMins": minutes, "threadPerHost": 2,
                                                          "maxRuleDurationInMins": max(1, minutes // 4)}})
    jobs.append({"type": "report", "parameters": {"template": "traditional-json", "reportDir": "/zap/wrk",
                                                  "reportFile": "zap.json"}})
    return {"env": {"contexts": [{"name": "app", "urls": [url], "includePaths": [scope]}],
                    "parameters": {"failOnError": True, "progressToStdout": True}}, "jobs": jobs}


def free_memory_gb() -> float | None:
    """Memory available right now, or None where it is not easy to tell."""
    try:
        return int(re.search(r"MemAvailable:\s+(\d+) kB", Path("/proc/meminfo").read_text())[1]) / 1024 ** 2
    except (OSError, TypeError):
        return None


def check_zap(url: str, header: dict, active: bool, minutes: int, openapi: str | None) -> list[dict]:
    if not shutil.which("docker"):
        raise ScanError("Docker is not installed")
    free = free_memory_gb()
    if free is not None and free < ZAP_MEMORY_GB + 1:
        raise ScanError(f"only {free:.1f} GB of memory is free and ZAP needs {ZAP_MEMORY_GB + 1}. Close some programs and try again")
    # Linux containers can share the host network; Docker Desktop reaches the host through a special name.
    network = ["--network", "host"] if platform.system() == "Linux" else []
    def inside(address):
        if network or not address:
            return address
        parts = urllib.parse.urlsplit(address)
        if not is_local(parts.hostname or ""):
            return address
        return parts._replace(netloc="host.docker.internal" + (f":{parts.port}" if parts.port else "")).geturl()
    name = f"safeship-zap-{os.getpid()}"
    with socket.socket() as probe:  # ZAP's usual port 8080 is often taken by the app itself
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="safeship-", ignore_cleanup_errors=True) as folder:
        work = Path(folder) / "wrk"
        work.mkdir()
        work.chmod(0o777)  # the container runs as its own user; the parent folder stays private
        (work / "plan.yaml").write_text(json.dumps(zap_plan(inside(url), header, active, minutes, inside(openapi))))
        try:
            result = run(["docker", "run", "--rm", "--name", name, *network, "--cpus", "2",
                          "--memory", f"{ZAP_MEMORY_GB}g", "--memory-swap", f"{ZAP_MEMORY_GB}g", "--shm-size", "512m", "-v", f"{work}:/zap/wrk:rw", ZAP_IMAGE,
                          "zap.sh", "-Xmx1g", "-cmd", "-silent", "-host", "127.0.0.1", "-port", port, "-autorun", "/zap/wrk/plan.yaml"], timeout=(minutes + 15) * 60)
        except subprocess.TimeoutExpired:
            run(["docker", "rm", "-f", name])
            raise ScanError("ZAP took too long and was stopped")
        log = result.stdout + result.stderr
        if result.returncode not in (0, 2):
            problems = [line for line in log.splitlines() if re.search(r"error|fail|denied|cannot", line, re.I)]
            raise ScanError(f"ZAP exit {result.returncode}: {' '.join(problems[-4:]) or log.strip()[-500:]}")
        data = load_report(work / "zap.json", result)
    visited = sum(int(n) for n in re.findall(r"Job (?:spider|spiderAjax|openapi) (?:found|added) (\d+) URL", log))
    print(f"ZAP visited {visited} URLs", flush=True)
    if not visited:
        raise ScanError("ZAP could not open any page")
    out, levels = [], {"3": "high", "2": "medium", "1": "low"}
    for site in data.get("site", []):
        for alert in site["alerts"]:
            if alert["riskcode"] not in levels or alert.get("confidence") == "0":
                continue
            places = alert.get("instances") or [{"uri": site["@name"], "method": "", "param": ""}]
            first = places[0]
            path = urllib.parse.urlsplit(first["uri"]).path or "/"
            detail = " ".join(re.sub(r"<[^>]+>", " ", alert.get("solution", "")).split())[:300]
            shown = sorted({f"{p['method']} {urllib.parse.urlsplit(p['uri']).path or '/'}"
                            + (f" ({p['param']})" if p.get("param") else "") for p in places})[:6]
            out.append(finding("zap", levels[alert["riskcode"]], alert.get("alertRef", alert["pluginid"]), path, 1,
                               alert["name"], f"Seen at {', '.join(shown)}. {detail}"))
    return out


API_CHECKS = {  # Schemathesis check: (failure type, severity)
    "not_a_server_error": ("ServerError", "medium"),
    "ignored_auth": ("IgnoredAuth", "high"),
    "use_after_free": ("UseAfterFree", "medium"),
}


def check_api(openapi: str, url: str, header: dict, minutes: int) -> list[dict]:
    if missing_tools(LIVE_TOOLS):
        raise ScanError("Schemathesis is not installed, run `install --live`")
    with tempfile.TemporaryDirectory(prefix="safeship-", ignore_cleanup_errors=True) as folder:
        report = Path(folder) / "api.json"
        headers = [part for name, value in header.items() for part in ("-H", f"{name}: {value}")]
        result = run([tool_path("schemathesis"), "run", openapi, "--url", url, *headers, "--no-color",
                      "--checks", ",".join(API_CHECKS), "--continue-on-failure", "--max-time", minutes * 60,
                      "--report-json-path", report, "--generation-database", "none"],
                     cwd=folder, timeout=(minutes + 5) * 60, env={**os.environ, "PYTHONUTF8": "1"})
        data = load_report(report, result)
    tested = data["operations"]["tested"]
    print(f"Schemathesis tested {tested} of {data['operations']['total']} API operations", flush=True)
    if not tested or data["errors"]:
        raise ScanError(f"the API was not fully tested: {json.dumps(data['errors'])[:500]}")
    refused = data["warnings"].get("missing_auth") or []
    if refused:
        print(f"  {len(refused)} of them only answered 'not logged in', so they were barely tested. Pass --header with a test user's login.")
    severities = dict(API_CHECKS.values())
    out = []
    for failure in data["failures"]:
        for operation in failure["operations"]:
            out.append(finding("schemathesis", severities.get(failure["type"], "medium"), failure["code"], operation, 1,
                               failure["title"], "Sent generated input to this API operation. Reproduce it before fixing."))
    return out


def cmd_live(args) -> int:
    url = args.url.rstrip("/")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ScanError("give a full address, for example http://localhost:3000")
    if not is_local(parts.hostname) and args.allow_host != parts.hostname:
        raise ScanError(f"{parts.hostname} is not this computer. If it is a staging site that you own, "
                        f"add: --allow-host {parts.hostname}")
    header = {}
    for raw in args.header or []:
        name, colon, value = raw.partition(":")
        if not colon or not value.strip():
            raise ScanError('--header must look like "Authorization: Bearer <token>"')
        header[name.strip()] = value.strip()
    openapi = args.openapi
    if openapi and not re.match(r"https?://", openapi):
        openapi = url + "/" + openapi.lstrip("/")
    if openapi and urllib.parse.urlsplit(openapi).netloc != parts.netloc:
        raise ScanError("--openapi must be on the same site as the address being checked")
    fetch(url)
    checks = {"exposure": lambda: check_exposure(url, header),
              "website": lambda: check_zap(url, header, args.active, args.minutes, openapi)}
    if args.active and openapi:
        checks["api"] = lambda: check_api(openapi, url, header, max(1, args.minutes // 2))
    root = git_root(Path.cwd()) or Path.cwd()
    code = run_checks(checks, root, args, "live-")
    if not args.active:
        print("This was the read-only check. Add --active to send attack requests (test data only).")
    elif not openapi:
        print("API inputs were not tested: pass --openapi, for example --openapi /openapi.json")
    return code


# ---------------------------------------------------------------- coverage

CHECKLIST = Path(__file__).resolve().parents[1] / "data" / "asvs-level1.json"
VERDICTS = {"fail": "Problem found", "not_checked": "Not checked", "needs_human": "Needs a person", "pass": "Looks fine",
            "not_applicable": "Does not apply"}


def judge(item: dict, answer: dict, root: Path) -> tuple[str, str]:
    """Return (verdict, note). A claim without evidence that can be opened becomes "not checked"."""
    verdict, evidence = answer.get("verdict", "not_checked"), str(answer.get("evidence") or "").strip()
    if verdict not in VERDICTS:
        raise ScanError(f"{item['id']}: verdict must be one of {', '.join(VERDICTS)}")
    if verdict in ("not_checked", "needs_human"):
        return verdict, evidence
    if not evidence:
        return "not_checked", f"claimed '{verdict}' without evidence"
    if verdict == "not_applicable":
        return verdict, evidence
    if item["kind"] == "site" and verdict == "pass" and not re.search(r"https://[^\s/]+", evidence):
        return "needs_human", "only the published https site can show this"
    if item["kind"] == "site" and re.search(r"https?://[^\s/]+", evidence):
        return verdict, evidence
    for name, line in re.findall(r"([\w./\[\]()@-]+\.\w+|[\w./-]*Dockerfile):(\d+)", evidence):
        path = (root / name).resolve()
        if path.is_relative_to(root) and path.is_file():
            if 1 <= int(line) <= len(path.read_text(encoding="utf-8", errors="replace").splitlines()):
                return verdict, evidence
    return "not_checked", f"claimed '{verdict}', but the evidence names no existing file and line: {evidence}"


def cmd_coverage(args) -> int:
    try:
        checklist = json.loads(CHECKLIST.read_text(encoding="utf-8"))
    except OSError:
        raise ScanError("the checklist is missing. Run this command from the installed plugin")
    items, root = checklist["requirements"], Path(args.path).resolve()
    root = git_root(root) or root
    out = Path(args.out).resolve() if args.out else root / ".safeship"
    out.mkdir(parents=True, exist_ok=True)
    (out / ".gitignore").write_text("*\n")
    if not args.answers:
        path = out / "coverage-answers.json"
        path.write_text(json.dumps({i["id"]: {"requirement": i["text"], "kind": i["kind"], "verdict": "not_checked", "evidence": ""}
                                    for i in items}, indent=1), encoding="utf-8")
        print(f"Fill in: {path}")
        return 0
    try:
        answers = json.loads(Path(args.answers).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise ScanError(f"cannot read the answers: {error}")
    unknown = set(answers) - {i["id"] for i in items}
    if unknown:
        raise ScanError(f"unknown requirements: {', '.join(sorted(unknown))}")
    results = [(i, *judge(i, answers.get(i["id"], {}), root)) for i in items]
    count = {v: sum(r[1] == v for r in results) for v in VERDICTS}
    text = ["# Security coverage", "", "Measured against OWASP ASVS 5.0 Level 1, the minimum for any web app.", "",
            "| Result | Requirements |", "| --- | --- |", *(f"| {VERDICTS[v]} | {n} |" for v, n in count.items()), "",
            "\"Looks fine\" means that someone read the code named as evidence. It is not proof. Most apps should aim for Level 2,",
            "which has many more requirements, and apps with payments or private data also need a professional test.", ""]
    for verdict, label in VERDICTS.items():
        group = [r for r in results if r[1] == verdict]
        if group:
            text += [f"## {label} ({len(group)})", "", "| ID | Requirement | Evidence or reason |", "| --- | --- | --- |"]
            text += [f"| {i['id']} | {i['text']} | {' '.join(note.split()).replace('|', '/') or '-'} |" for i, _, note in group] + [""]
    text += [f"Checklist: {checklist['source']} {checklist['license']}", ""]
    (out / "coverage.md").write_text("\n".join(text), encoding="utf-8")
    print("\n".join(f"{VERDICTS[v]:15} {n}" for v, n in count.items()))
    for i, verdict, note in results:
        if note.startswith("claimed"):
            print(f"  {i['id']} counted as not checked: {note}")
    print(f"Report: {out / 'coverage.md'}")
    if count["not_checked"]:
        print("INCOMPLETE: some requirements were not checked, so this is not a clean result.")
        return 2
    return int(count["fail"] > 0)


# ---------------------------------------------------------------- init

PRE_COMMIT = """#!/bin/sh
# safeship: stop secrets from being committed
gitleaks="${SAFESHIP_HOME:-$HOME/.safeship}/bin/gitleaks"
if [ ! -x "$gitleaks" ]; then
  echo "safeship: gitleaks is not installed, skipping the secret check" >&2
  exit 0
fi
exec "$gitleaks" git --pre-commit --staged --redact --no-banner --verbose .
"""

WORKFLOW = """name: safeship

on:
  pull_request:
  push:
    branches: [main, master]
  schedule:
    - cron: "17 4 * * 1" # weekly, because new vulnerabilities appear in old packages

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0 # full history, to find secrets in old commits
          persist-credentials: false
      - run: python3 .github/safeship.py install
      - run: python3 .github/safeship.py scan --fail-on high
      - name: Show the report (private repositories only)
        if: always() && github.event.repository.private
        run: cat .safeship/report.md >> "$GITHUB_STEP_SUMMARY"
"""


def cmd_init(args) -> int:
    root = git_root(Path(args.path).resolve())
    if not root:
        raise ScanError("this folder is not a git repository, run `git init` first")

    def create(path: Path, text: str, label: str) -> None:
        if path.exists():
            same = path.read_text(encoding="utf-8", errors="replace") == text
            print(f"  {'already set up' if same else 'SKIPPED, a different file exists'}: {label}")
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        print(f"  created: {label}")

    if run(["git", "-C", root, "config", "core.hooksPath"]).stdout.strip():
        print("  SKIPPED: this project manages its own git hooks (for example husky). Add this line to its pre-commit hook:\n"
              '    "$HOME/.safeship/bin/gitleaks" git --pre-commit --staged --redact --no-banner .')
    else:
        hook = root / run(["git", "-C", root, "rev-parse", "--git-path", "hooks/pre-commit"]).stdout.strip()
        create(hook, PRE_COMMIT, "pre-commit hook")
        if hook.read_text(encoding="utf-8", errors="replace") == PRE_COMMIT:
            hook.chmod(0o755)
    if not args.no_ci:
        create(root / ".github" / "safeship.py", Path(__file__).read_text(encoding="utf-8"), ".github/safeship.py")
        create(root / ".github" / "workflows" / "safeship.yml", WORKFLOW, ".github/workflows/safeship.yml")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="safeship", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    install = commands.add_parser("install")
    install.add_argument("--live", action="store_true", help="also install what `live --active` needs")
    install.set_defaults(run=cmd_install)
    commands.add_parser("doctor").set_defaults(run=cmd_doctor)
    scan = commands.add_parser("scan")
    scan.add_argument("path", nargs="?", default=".")
    scan.add_argument("--only", action="append", choices=list(SCANNERS), help="run just this check (repeatable)")
    scan.add_argument("--fail-on", choices=SEVERITIES, default="high")
    scan.add_argument("--out", help="report folder (default: .safeship in the project)")
    scan.set_defaults(run=cmd_scan)
    live = commands.add_parser("live")
    live.add_argument("url")
    live.add_argument("--active", action="store_true", help="send attack requests; this changes data and, if the app is vulnerable, files it can write, so run the app in a container")
    live.add_argument("--openapi", help="address of the API description, for example /openapi.json")
    live.add_argument("--header", action="append", help='login of a test user, e.g. "Authorization: Bearer ..."')
    live.add_argument("--allow-host", help="host name of a staging site that you own")
    live.add_argument("--minutes", type=int, default=5, help="time limit for the active scan (default 5)")
    live.add_argument("--fail-on", choices=SEVERITIES, default="high")
    live.add_argument("--out", help="report folder (default: .safeship in the current project)")
    live.set_defaults(run=cmd_live)
    coverage = commands.add_parser("coverage")
    coverage.add_argument("path", nargs="?", default=".")
    coverage.add_argument("--answers", help="filled-in answers file; without it, an empty one is created")
    coverage.add_argument("--out", help="report folder (default: .safeship in the project)")
    coverage.set_defaults(run=cmd_coverage)
    init = commands.add_parser("init")
    init.add_argument("path", nargs="?", default=".")
    init.add_argument("--no-ci", action="store_true", help="only add the pre-commit hook")
    init.set_defaults(run=cmd_init)
    args = parser.parse_args(argv)
    try:
        return args.run(args)
    except ScanError as error:
        print(f"safeship: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
