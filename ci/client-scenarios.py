#!/usr/bin/env python3
"""Real format clients against a built rustryx node.

The CI job installs the pinned clients, then runs this script. A missing tool
is an error here: the default cargo test may still skip, this job may not.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

ROOT = Path(__file__).resolve().parent.parent
REQUIRED = ("mvn", "java", "npm", "pip", "helm", "dart", "skopeo", "curl", "docker", "go")
TWINE_VERSION = "7.0.0"
REDACT: list[str] = []


def redact(text: str) -> str:
    for secret in REDACT:
        if secret:
            text = text.replace(secret, "***")
    return text


class MissingTool(Exception):
    """A client the job requires is not on PATH."""


def require_tools(names: list[str] | tuple[str, ...] = REQUIRED) -> None:
    missing = [name for name in names if shutil.which(name) is None]
    if missing:
        raise MissingTool("missing tools: " + ", ".join(missing))


def ensure_skopeo_policy(
    system: Path = Path("/etc/containers/policy.json"),
    user: Path | None = None,
) -> None:
    """skopeo refuses to copy when neither policy file exists. The CI image has neither."""
    if user is None:
        user = Path.home() / ".config" / "containers" / "policy.json"
    if system.is_file() or user.is_file():
        return
    user.parent.mkdir(parents=True, exist_ok=True)
    user.write_text(
        '{\n  "default": [{"type": "insecureAcceptAnything"}]\n}\n',
        encoding="utf-8",
    )


def run(args: list[str], cwd: Path | None = None, env: dict[str, str] | None = None, timeout: int = 300) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    result = subprocess.run(
        args,
        cwd=cwd,
        env=merged,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(
            redact(f"{' '.join(args)} exited {result.returncode}\n{result.stdout}\n{result.stderr}")
        )
    return result


def non_loopback_ip() -> str:
    # `hostname -I` is missing on some runners. A connected UDP socket names the
    # address the default route would use, and sends nothing.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect(("1.1.1.1", 80))
        ip = sock.getsockname()[0]
    if ip.count(".") == 3 and not ip.startswith("127."):
        return ip
    raise RuntimeError("no non-loopback IPv4 address for the proxy upstream")


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class Api:
    def __init__(self, base: str, user: str, password: str) -> None:
        self.base = base.rstrip("/")
        token = base64.b64encode(f"{user}:{password}".encode()).decode()
        self.auth = f"Basic {token}"

    def request(self, method: str, path: str, body: dict | None = None) -> tuple[int, str]:
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, method=method)
        req.add_header("Authorization", self.auth)
        if body is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as err:
            return err.code, err.read().decode()

    def json(self, method: str, path: str, body: dict | None = None) -> dict:
        status, text = self.request(method, path, body)
        if status >= 300:
            raise RuntimeError(f"{method} {path} -> {status}: {text}")
        return json.loads(text) if text else {}


def wait_http(url: str, timeout: float = 60) -> None:
    deadline = time.time() + timeout
    last = ""
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as resp:
                if resp.status < 500:
                    return
        except Exception as err:  # noqa: BLE001 - readiness poll
            last = str(err)
        time.sleep(0.4)
    raise RuntimeError(f"timed out waiting for {url}: {last}")


def start_postgres(password: str) -> tuple[str, str]:
    name = "rustryx-client-pg-" + secrets.token_hex(4)
    network = os.environ.get("RUSTRYX_IT_NETWORK", "").strip()
    cmd = [
        "docker",
        "run",
        "-d",
        "--rm",
        "--name",
        name,
        "-e",
        f"POSTGRES_PASSWORD={password}",
        "postgres:16-alpine",
    ]
    if network:
        cmd[3:3] = ["--network", network]
    else:
        cmd[3:3] = ["-p", "127.0.0.1::5432"]
    run(cmd)
    if network:
        ip = run(
            ["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name]
        ).stdout.strip()
        host, port = ip, "5432"
    else:
        mapped = run(["docker", "port", name, "5432/tcp"]).stdout.strip().split(":")[-1]
        host, port = "127.0.0.1", mapped
    url = f"postgres://postgres:{password}@{host}:{port}/postgres"
    deadline = time.time() + 60
    while time.time() < deadline:
        probe = subprocess.run(
            ["docker", "exec", name, "pg_isready", "-U", "postgres"],
            capture_output=True,
            text=True,
            check=False,
        )
        if probe.returncode == 0:
            try:
                with socket.create_connection((host, int(port)), timeout=2):
                    return name, url
            except OSError:
                pass
        time.sleep(0.5)
    raise RuntimeError("postgres did not become ready")


def build_node() -> Path:
    preset = os.environ.get("RUSTRYX_BIN", "").strip()
    if preset:
        binary = Path(preset)
        if not binary.is_file():
            raise RuntimeError(f"RUSTRYX_BIN is missing at {binary}")
        return binary
    dist = ROOT / "ui" / "dist"
    dist.mkdir(parents=True, exist_ok=True)
    (dist / "index.html").write_text(
        '<!doctype html><html><body><div id="root"></div></body></html>\n', encoding="utf-8"
    )
    (dist / "theme-init.js").write_text("", encoding="utf-8")
    (dist / "favicon.svg").write_text('<svg xmlns="http://www.w3.org/2000/svg"/>\n', encoding="utf-8")
    run(["cargo", "build", "-p", "rustryx-server", "--locked", "--bin", "rustryx"], cwd=ROOT, timeout=1800)
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    binary = target / "debug" / "rustryx"
    if not binary.is_file():
        raise RuntimeError(f"built node is missing at {binary}")
    return binary


def start_node(binary: Path, db_url: str, admin_password: str, blob_dir: Path, upstream_ip: str, port: int, log_path: Path) -> subprocess.Popen[str]:
    env = os.environ.copy()
    # The node rejects unknown RUSTRYX_ keys. These belong to the scenario runner.
    for key in ("RUSTRYX_BIN", "RUSTRYX_CLIENT_PREFIX", "RUSTRYX_IT_NETWORK"):
        env.pop(key, None)
    env["RUSTRYX_DATABASE_SEALING_KEY"] = os.environ["RUSTRYX_DATABASE_SEALING_KEY"]
    env.update(
        {
            "RUSTRYX_ENVIRONMENT": "development",
            "RUSTRYX_DATABASE_URL": db_url,
            "RUSTRYX_SERVER_LISTEN_ADDR": f"0.0.0.0:{port}",
            "RUSTRYX_SERVER_REQUIRE_HTTPS": "false",
            "RUSTRYX_AUTH_BOOTSTRAP_ADMIN_PASSWORD": admin_password,
            "RUSTRYX_BLOB_LOCAL_PATH": str(blob_dir),
            # The runner disk is often above the default 10% free-space floor.
            # This node exists only for the client scenarios.
            "RUSTRYX_BLOB_LOCAL_MIN_FREE_PERCENT": "0",
            "RUSTRYX_OBSERVABILITY_METRICS_PUBLIC": "true",
            "RUSTRYX_UPSTREAM_ALLOWED_SCHEMES": "https,http",
            "RUSTRYX_UPSTREAM_ALLOW_INSECURE_HTTP_HOSTS": upstream_ip,
            "RUSTRYX_UPSTREAM_ALLOW_PRIVATE_CIDRS": f"{upstream_ip}/32",
            # Anonymous pull needs the global switch and the repository flag.
            # Create ignores proxy auth, so the OCI upstream is an anonymous repository.
            "RUSTRYX_AUTH_ANONYMOUS_ENABLED": "true",
            # The conformance suite sends more requests than the default burst.
            "RUSTRYX_LIMITS_RATE_LIMIT_ENABLED": "false",
        }
    )
    run([str(binary), "migrate"], env=env, timeout=120)
    log = log_path.open("w", encoding="utf-8")
    proc = subprocess.Popen(
        [str(binary), "serve"],
        env=env,
        stdout=log,
        stderr=subprocess.STDOUT,
        text=True,
    )
    proc.log_file = log  # type: ignore[attr-defined]
    wait_http(f"http://127.0.0.1:{port}/readyz", timeout=90)
    return proc


def npm_tarball(name: str, version: str) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        payload = json.dumps({"name": name, "version": version}).encode()
        info = tarfile.TarInfo("package/package.json")
        info.size = len(payload)
        tar.addfile(info, io.BytesIO(payload))
    return buf.getvalue()


def helm_chart(name: str = "web", version: str = "1.0.0") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        chart = f"apiVersion: v2\nname: {name}\nversion: {version}\n".encode()
        info = tarfile.TarInfo(f"{name}/Chart.yaml")
        info.size = len(chart)
        tar.addfile(info, io.BytesIO(chart))
    return buf.getvalue()


def pypi_wheel(dist: str = "demo-pkg", module: str = "demo_pkg") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            f"{module}-1.0.dist-info/METADATA",
            f"Metadata-Version: 2.1\nName: {dist}\nVersion: 1.0\n",
        )
        zf.writestr(
            f"{module}-1.0.dist-info/WHEEL",
            "Wheel-Version: 1.0\nGenerator: client-scenarios\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        )
        zf.writestr(f"{module}/__init__.py", "")
        zf.writestr(f"{module}-1.0.dist-info/RECORD", "")
    return buf.getvalue()


class Upstream(BaseHTTPRequestHandler):
    files: dict[str, tuple[bytes, str]] = {}

    def log_message(self, fmt: str, *args: object) -> None:
        return

    def do_GET(self) -> None:  # noqa: N802
        self._send(False)

    def do_HEAD(self) -> None:  # noqa: N802
        self._send(True)

    def _send(self, head: bool) -> None:
        item = self.files.get(self.path.split("?", 1)[0])
        if item is None:
            self.send_response(404)
            self.end_headers()
            return
        body, content_type = item
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not head:
            self.wfile.write(body)


def start_upstream(ip: str) -> tuple[ThreadingHTTPServer, int]:
    port = free_port()
    server = ThreadingHTTPServer((ip, port), Upstream)
    Thread(target=server.serve_forever, daemon=True).start()
    return server, port


def seed_upstream(base: str) -> None:
    pom = b"""<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>io.rustryx.it</groupId>
  <artifactId>remote</artifactId>
  <version>2.0</version>
</project>
"""
    tarball = npm_tarball("demo-pkg", "1.0.0")
    remote_tarball = npm_tarball("remote-pkg", "1.0.0")
    integrity = "sha512-" + base64.b64encode(hashlib.sha512(tarball).digest()).decode()
    remote_integrity = "sha512-" + base64.b64encode(hashlib.sha512(remote_tarball).digest()).decode()
    packument = {
        "name": "demo-pkg",
        "dist-tags": {"latest": "1.0.0"},
        "versions": {
            "1.0.0": {
                "name": "demo-pkg",
                "version": "1.0.0",
                "dist": {
                    "tarball": f"{base}/npm/demo-pkg/-/demo-pkg-1.0.0.tgz",
                    "shasum": hashlib.sha1(tarball).hexdigest(),
                    "integrity": integrity,
                },
            }
        },
    }
    remote_packument = {
        "name": "remote-pkg",
        "dist-tags": {"latest": "1.0.0"},
        "versions": {
            "1.0.0": {
                "name": "remote-pkg",
                "version": "1.0.0",
                "dist": {
                    "tarball": f"{base}/npm/remote-pkg/-/remote-pkg-1.0.0.tgz",
                    "shasum": hashlib.sha1(remote_tarball).hexdigest(),
                    "integrity": remote_integrity,
                },
            }
        },
    }
    wheel = pypi_wheel()
    remote_wheel = pypi_wheel("remote-pkg", "remote_pkg")
    chart = helm_chart()
    remote_chart = helm_chart("upstream", "1.0.0")
    remote_digest = hashlib.sha256(remote_chart).hexdigest()
    index = (
        "apiVersion: v1\n"
        "entries:\n"
        "  upstream:\n"
        "    - name: upstream\n"
        "      version: 1.0.0\n"
        f"      digest: {remote_digest}\n"
        "      urls:\n"
        "        - charts/upstream-1.0.0.tgz\n"
    )
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w:gz") as tar:
        pubspec = b"name: demo\nversion: 1.0.0\nenvironment:\n  sdk: ^3.0.0\n"
        info = tarfile.TarInfo("pubspec.yaml")
        info.size = len(pubspec)
        tar.addfile(info, io.BytesIO(pubspec))
    pub_archive = archive.getvalue()
    listing = {
        "name": "demo",
        "latest": {
            "version": "1.0.0",
            "archive_url": f"{base}/pub/packages/demo/versions/1.0.0.tar.gz",
            "archive_sha256": hashlib.sha256(pub_archive).hexdigest(),
            "pubspec": {
                "name": "demo",
                "version": "1.0.0",
                "environment": {"sdk": "^3.0.0"},
            },
        },
        "versions": [],
    }
    listing["versions"] = [listing["latest"]]
    remote_buf = io.BytesIO()
    with tarfile.open(fileobj=remote_buf, mode="w:gz") as tar:
        pubspec = b"name: remote\nversion: 1.0.0\nenvironment:\n  sdk: ^3.0.0\n"
        info = tarfile.TarInfo("pubspec.yaml")
        info.size = len(pubspec)
        tar.addfile(info, io.BytesIO(pubspec))
    remote_archive = remote_buf.getvalue()
    remote_listing = {
        "name": "remote",
        "latest": {
            "version": "1.0.0",
            "archive_url": f"{base}/pub/packages/remote/versions/1.0.0.tar.gz",
            "archive_sha256": hashlib.sha256(remote_archive).hexdigest(),
            "pubspec": {
                "name": "remote",
                "version": "1.0.0",
                "environment": {"sdk": "^3.0.0"},
            },
        },
        "versions": [],
    }
    remote_listing["versions"] = [remote_listing["latest"]]
    pom_sha1 = hashlib.sha1(pom).hexdigest().encode()
    Upstream.files = {
        "/maven/io/rustryx/it/remote/2.0/remote-2.0.pom": (pom, "text/xml"),
        "/maven/io/rustryx/it/remote/2.0/remote-2.0.pom.sha1": (pom_sha1, "text/plain"),
        "/npm/demo-pkg": (json.dumps(packument).encode(), "application/json"),
        "/npm/demo-pkg/-/demo-pkg-1.0.0.tgz": (tarball, "application/octet-stream"),
        "/npm/remote-pkg": (json.dumps(remote_packument).encode(), "application/json"),
        "/npm/remote-pkg/-/remote-pkg-1.0.0.tgz": (remote_tarball, "application/octet-stream"),
        "/pypi/simple/demo-pkg/": (
            b'<html><body><a href="../../packages/demo-pkg/demo_pkg-1.0-py3-none-any.whl">demo_pkg-1.0-py3-none-any.whl</a></body></html>',
            "text/html",
        ),
        "/pypi/packages/demo-pkg/demo_pkg-1.0-py3-none-any.whl": (wheel, "application/octet-stream"),
        "/pypi/simple/remote-pkg/": (
            b'<html><body><a href="../../packages/remote-pkg/remote_pkg-1.0-py3-none-any.whl">remote_pkg-1.0-py3-none-any.whl</a></body></html>',
            "text/html",
        ),
        "/pypi/packages/remote-pkg/remote_pkg-1.0-py3-none-any.whl": (remote_wheel, "application/octet-stream"),
        "/helm/index.yaml": (index.encode(), "text/yaml"),
        "/helm/charts/upstream-1.0.0.tgz": (remote_chart, "application/gzip"),
        "/pub/api/packages/demo": (json.dumps(listing).encode(), "application/vnd.pub.v2+json"),
        "/pub/packages/demo/versions/1.0.0.tar.gz": (pub_archive, "application/octet-stream"),
        "/pub/api/packages/remote": (json.dumps(remote_listing).encode(), "application/vnd.pub.v2+json"),
        "/pub/packages/remote/versions/1.0.0.tar.gz": (remote_archive, "application/octet-stream"),
        "/raw/hello.txt": (b"hello from upstream\n", "text/plain"),
        "/raw/only-proxy.txt": (b"only on the proxy\n", "text/plain"),
    }


def create_repo(api: Api, blob: str, name: str, fmt: str, kind: str, **extra: object) -> None:
    body: dict = {"name": name, "format": fmt, "repo_type": kind, "blob_store_id": blob}
    body.update(extra)
    status, text = api.request("POST", "/api/v1/repositories", body)
    if status not in (201, 409):
        raise RuntimeError(f"create {name}: {status} {text}")


def curl_auth(user: str, password: str) -> list[str]:
    return ["curl", "-fsS", "--noproxy", "*", "-u", f"{user}:{password}"]


def scenario_maven(work: Path, base: str, user: str, password: str) -> None:
    project = work / "maven"
    project.mkdir()
    (project / "pom.xml").write_text(
        f"""<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>io.rustryx.it</groupId>
  <artifactId>demo</artifactId>
  <version>1.0</version>
  <distributionManagement><repository><id>rustryx</id><url>{base}/repository/maven-hosted</url></repository></distributionManagement>
</project>
""",
        encoding="utf-8",
    )
    (project / "settings.xml").write_text(
        f"<settings><servers><server><id>rustryx</id><username>{user}</username><password>{password}</password></server></servers></settings>\n",
        encoding="utf-8",
    )
    deploy_repo = work / "m2-deploy"
    run(
        ["mvn", "-B", "-ntp", "-s", "settings.xml", f"-Dmaven.repo.local={deploy_repo}", "deploy"],
        cwd=project,
        timeout=600,
    )
    pulls = (
        ("maven-hosted", "io.rustryx.it:demo:1.0:pom", "demo", "1.0"),
        ("maven-proxy", "io.rustryx.it:remote:2.0:pom", "remote", "2.0"),
        ("maven-group", "io.rustryx.it:demo:1.0:pom", "demo", "1.0"),
        ("maven-group", "io.rustryx.it:remote:2.0:pom", "remote", "2.0"),
    )
    for repo, artifact, name, version in pulls:
        local = work / f"m2-{repo}-{name}"
        # Run outside the deployed project. dependency:get treats a matching
        # reactor artifact as already resolved and never asks the node.
        run(
            [
                "mvn",
                "-B",
                "-ntp",
                "-s",
                str(project / "settings.xml"),
                f"-Dmaven.repo.local={local}",
                "dependency:get",
                f"-Dartifact={artifact}",
                f"-DremoteRepositories=rustryx::default::{base}/repository/{repo}",
            ],
            cwd=work,
            timeout=300,
        )
        pom = local / "io" / "rustryx" / "it" / name / version / f"{name}-{version}.pom"
        if not pom.is_file():
            raise RuntimeError(f"maven {repo} did not download {artifact}")


def scenario_npm(work: Path, base: str, user: str, password: str) -> None:
    project = work / "npm"
    project.mkdir()
    host = base.removeprefix("http:")
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    (project / ".npmrc").write_text(
        f"registry={base}/repository/npm-hosted/\n{host}/repository/npm-hosted/:_auth={token}\n",
        encoding="utf-8",
    )
    (project / "package.json").write_text('{"name":"demo-pkg","version":"1.0.0"}\n', encoding="utf-8")
    run(["npm", "publish"], cwd=project, env={"npm_config_cache": str(work / "npm-cache-publish")})
    pulls = (
        ("npm-hosted", "demo-pkg"),
        ("npm-proxy", "demo-pkg"),
        ("npm-proxy", "remote-pkg"),
        ("npm-group", "demo-pkg"),
        ("npm-group", "remote-pkg"),
    )
    for repo, pkg in pulls:
        dest = work / f"npm-install-{repo}-{pkg}"
        dest.mkdir()
        (dest / ".npmrc").write_text(
            f"registry={base}/repository/{repo}/\n{host}/repository/{repo}/:_auth={token}\n",
            encoding="utf-8",
        )
        (dest / "package.json").write_text('{"name":"consumer","version":"1.0.0"}\n', encoding="utf-8")
        run(["npm", "install", pkg], cwd=dest, env={"npm_config_cache": str(work / f"npm-cache-{repo}-{pkg}")})
        installed = dest / "node_modules" / pkg / "package.json"
        if not installed.is_file():
            raise RuntimeError(f"npm {repo} did not install {pkg}")


def scenario_pip(work: Path, base: str, user: str, password: str) -> None:
    run(["pip", "install", f"twine=={TWINE_VERSION}"], timeout=180)
    dist = work / "pypi-dist"
    dist.mkdir()
    wheel = dist / "demo_pkg-1.0-py3-none-any.whl"
    wheel.write_bytes(pypi_wheel())
    run(
        [
            "python3",
            "-m",
            "twine",
            "upload",
            "--non-interactive",
            "--repository-url",
            f"{base}/repository/pypi-hosted/",
            "-u",
            user,
            "-p",
            password,
            str(wheel),
        ]
    )
    host = base.removeprefix("http://")
    pulls = (
        ("pypi-hosted", "demo-pkg", "demo_pkg"),
        ("pypi-proxy", "demo-pkg", "demo_pkg"),
        ("pypi-proxy", "remote-pkg", "remote_pkg"),
        ("pypi-group", "demo-pkg", "demo_pkg"),
        ("pypi-group", "remote-pkg", "remote_pkg"),
    )
    for repo, dist, module in pulls:
        target = work / f"pip-{repo}-{module}"
        index = f"http://{user}:{password}@{host}/repository/{repo}/simple/"
        run(
            [
                "pip",
                "install",
                "--no-deps",
                "--no-cache-dir",
                "--target",
                str(target),
                "--index-url",
                index,
                "--trusted-host",
                host.split(":")[0],
                f"{dist}==1.0",
            ]
        )
        if not (target / module / "__init__.py").is_file():
            raise RuntimeError(f"pip {repo} did not install {dist}")


def scenario_helm(work: Path, base: str, user: str, password: str) -> None:
    chart = work / "web-1.0.0.tgz"
    chart.write_bytes(helm_chart())
    run(curl_auth(user, password) + ["-T", str(chart), f"{base}/repository/helm-hosted/charts/web-1.0.0.tgz"])
    pulls = (
        ("helm-hosted", "web"),
        ("helm-proxy", "upstream"),
        ("helm-group", "web"),
        ("helm-group", "upstream"),
    )
    for repo, chart_name in pulls:
        dest = work / f"helm-{repo}-{chart_name}"
        dest.mkdir()
        run(
            [
                "helm",
                "pull",
                chart_name,
                "--version",
                "1.0.0",
                "--repo",
                f"{base}/repository/{repo}",
                "--username",
                user,
                "--password",
                password,
                "--destination",
                str(dest),
            ]
        )
        if not (dest / f"{chart_name}-1.0.0.tgz").is_file():
            raise RuntimeError(f"helm {repo} did not download {chart_name}")


def scenario_pub(work: Path, base: str, token: str) -> None:
    package = work / "pub-demo"
    (package / "lib").mkdir(parents=True)
    (package / "pubspec.yaml").write_text(
        "name: demo\nversion: 1.0.0\ndescription: client scenario package\nhomepage: https://example.invalid/demo\nenvironment:\n  sdk: ^3.0.0\n",
        encoding="utf-8",
    )
    (package / "lib" / "demo.dart").write_text("int answer() => 42;\n", encoding="utf-8")
    (package / "README.md").write_text("demo\n", encoding="utf-8")
    (package / "CHANGELOG.md").write_text("1.0.0\n", encoding="utf-8")
    (package / "LICENSE").write_text("MIT\n", encoding="utf-8")
    url = f"{base}/repository/pub-hosted"
    run(["dart", "pub", "token", "add", url, "--env-var", "PUB_TOKEN"], cwd=package, env={"PUB_TOKEN": token})
    run(["dart", "pub", "publish", "--force"], cwd=package, env={"PUB_HOSTED_URL": url, "PUB_TOKEN": token})
    pulls = (
        ("pub-hosted", "demo"),
        ("pub-proxy", "demo"),
        ("pub-proxy", "remote"),
        ("pub-group", "demo"),
        ("pub-group", "remote"),
    )
    for repo, package in pulls:
        consumer = work / f"pub-{repo}-{package}"
        consumer.mkdir()
        hosted = f"{base}/repository/{repo}"
        (consumer / "pubspec.yaml").write_text(
            f"name: probe\nenvironment:\n  sdk: ^3.0.0\ndependencies:\n  {package}:\n    hosted: {hosted}\n    version: 1.0.0\n",
            encoding="utf-8",
        )
        cache = work / f"pub-cache-{repo}-{package}"
        env = {"PUB_TOKEN": token, "PUB_CACHE": str(cache)}
        run(["dart", "pub", "token", "add", hosted, "--env-var", "PUB_TOKEN"], cwd=consumer, env=env)
        run(["dart", "pub", "get"], cwd=consumer, env=env)
        config = consumer / ".dart_tool" / "package_config.json"
        if not config.is_file() or package not in config.read_text(encoding="utf-8"):
            raise RuntimeError(f"pub {repo} did not fetch {package}")


def write_oci_layout(directory: Path) -> None:
    directory.mkdir()
    config = json.dumps(
        {
            "architecture": "amd64",
            "os": "linux",
            "rootfs": {"type": "layers", "diff_ids": []},
            "config": {},
        }
    ).encode()
    layer = b"layer"
    blobs = directory / "blobs" / "sha256"
    blobs.mkdir(parents=True)
    config_digest = hashlib.sha256(config).hexdigest()
    layer_digest = hashlib.sha256(layer).hexdigest()
    (blobs / config_digest).write_bytes(config)
    (blobs / layer_digest).write_bytes(layer)
    manifest = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": f"sha256:{config_digest}",
                "size": len(config),
            },
            "layers": [
                {
                    "mediaType": "application/vnd.oci.image.layer.v1.tar",
                    "digest": f"sha256:{layer_digest}",
                    "size": len(layer),
                }
            ],
        }
    ).encode()
    manifest_digest = hashlib.sha256(manifest).hexdigest()
    (blobs / manifest_digest).write_bytes(manifest)
    (directory / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}\n', encoding="utf-8")
    (directory / "index.json").write_text(
        json.dumps(
            {
                "schemaVersion": 2,
                "manifests": [
                    {
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "digest": f"sha256:{manifest_digest}",
                        "size": len(manifest),
                        "annotations": {"org.opencontainers.image.ref.name": "1"},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )


def scenario_oci(work: Path, registry: str, user: str, password: str) -> None:
    layout = work / "oci-layout"
    write_oci_layout(layout)
    auth = work / "auth.json"
    run(
        [
            "skopeo",
            "login",
            "--tls-verify=false",
            "--authfile",
            str(auth),
            "-u",
            user,
            "-p",
            password,
            registry,
        ]
    )
    run(
        [
            "skopeo",
            "copy",
            "--dest-tls-verify=false",
            "--authfile",
            str(auth),
            f"oci:{layout}:1",
            f"docker://{registry}/oci-hosted/app:1",
        ]
    )
    # The proxy asks the upstream for the same image path the client used. The
    # upstream here is this node, where the image lives under repository oci-up.
    run(
        [
            "skopeo",
            "copy",
            "--dest-tls-verify=false",
            "--authfile",
            str(auth),
            f"oci:{layout}:1",
            f"docker://{registry}/oci-up/proxyonly:1",
        ]
    )
    pulls = (
        ("oci-hosted", "app"),
        ("oci-proxy", "oci-up/app"),
        ("oci-proxy", "oci-up/proxyonly"),
        ("oci-group", "app"),
        ("oci-group", "oci-up/proxyonly"),
    )
    for repo, image in pulls:
        dest = work / f"oci-{repo}-{image.replace('/', '-')}"
        run(
            [
                "skopeo",
                "copy",
                "--src-tls-verify=false",
                "--authfile",
                str(auth),
                f"docker://{registry}/{repo}/{image}:1",
                f"dir:{dest}",
            ]
        )
        if not any(dest.iterdir()):
            raise RuntimeError(f"oci {repo} did not copy {image}")


def scenario_raw(work: Path, base: str, user: str, password: str) -> None:
    payload = work / "hello.txt"
    payload.write_text("hello hosted\n", encoding="utf-8")
    run(curl_auth(user, password) + ["-T", str(payload), f"{base}/repository/raw-hosted/hello.txt"])
    for repo, path, needle in (
        ("raw-hosted", "hello.txt", "hello hosted"),
        ("raw-proxy", "hello.txt", "hello from upstream"),
        ("raw-proxy", "only-proxy.txt", "only on the proxy"),
        ("raw-group", "hello.txt", "hello hosted"),
        ("raw-group", "only-proxy.txt", "only on the proxy"),
    ):
        out = run(curl_auth(user, password) + [f"{base}/repository/{repo}/{path}"]).stdout
        if needle not in out:
            raise RuntimeError(f"raw {repo} returned {out!r}")


def run_conformance(work: Path, registry: str, user: str, password: str, report_dir: Path) -> None:
    source = Path(os.environ["RUSTRYX_CLIENT_PREFIX"]) / "opt" / "distribution-spec" / "conformance"
    binary = work / "conformance.test"
    run(["go", "test", "-c", "-o", str(binary)], cwd=source, timeout=600)
    report_dir.mkdir(parents=True, exist_ok=True)
    env = {
        "OCI_ROOT_URL": f"http://{registry}",
        "OCI_NAMESPACE": "confa/probe",
        "OCI_CROSSMOUNT_NAMESPACE": "confb/probe",
        "OCI_USERNAME": user,
        "OCI_PASSWORD": password,
        "OCI_TEST_PULL": "1",
        "OCI_TEST_PUSH": "1",
        "OCI_TEST_CONTENT_DISCOVERY": "1",
        "OCI_TEST_CONTENT_MANAGEMENT": "1",
        "OCI_REPORT_DIR": str(report_dir),
    }
    result = subprocess.run(
        [str(binary), "-test.v"],
        cwd=report_dir,
        env={**os.environ, **env},
        text=True,
        capture_output=True,
        timeout=900,
        check=False,
    )
    (report_dir / "conformance.log").write_text(result.stdout + "\n" + result.stderr, encoding="utf-8")
    failed = []
    plain = re.sub(r"\x1b\[[0-9;]*m", "", result.stdout + "\n" + result.stderr)
    for line in plain.splitlines():
        if "[FAIL]" in line:
            failed.append(line.strip())
    (ROOT / "oci-conformance-failed.txt").write_text(
        "\n".join(failed) + ("\n" if failed else "no failed checks\n"),
        encoding="utf-8",
    )
    if result.returncode not in (0, 1):
        raise RuntimeError(f"conformance suite did not run: exit {result.returncode}")


def issue_token(base: str, user: str, password: str) -> str:
    """A personal API token. Pub sends it as a bearer token; the password is not one."""
    login = urllib.request.Request(
        base + "/api/v1/auth/login",
        data=json.dumps({"username": user, "password": password}).encode(),
        method="POST",
    )
    login.add_header("Content-Type", "application/json")
    login.add_header("Origin", base)
    with urllib.request.urlopen(login, timeout=30) as resp:
        cookies = resp.headers.get_all("Set-Cookie") or []
    pairs = []
    csrf = ""
    for cookie in cookies:
        pair = cookie.split(";", 1)[0]
        pairs.append(pair)
        if pair.startswith("__Host-rustryx_csrf="):
            csrf = pair.split("=", 1)[1]
    if not csrf:
        raise RuntimeError("login did not return a CSRF cookie")
    create = urllib.request.Request(
        base + "/api/v1/me/tokens",
        data=json.dumps({"name": "client-scenarios", "expires_in_days": 1}).encode(),
        method="POST",
    )
    create.add_header("Content-Type", "application/json")
    create.add_header("Origin", base)
    create.add_header("Cookie", "; ".join(pairs))
    create.add_header("X-CSRF-Token", csrf)
    try:
        with urllib.request.urlopen(create, timeout=30) as resp:
            body = json.loads(resp.read().decode())
    except urllib.error.HTTPError as err:
        raise RuntimeError(redact(f"create token -> {err.code}: {err.read().decode()}")) from err
    secret = body.get("secret")
    if not secret:
        raise RuntimeError("token response had no secret")
    REDACT.append(secret)
    return secret


def main() -> int:
    try:
        require_tools()
    except MissingTool as err:
        print(err, file=sys.stderr)
        return 1
    ensure_skopeo_policy()

    prefix = Path(os.environ.get("RUSTRYX_CLIENT_PREFIX", ROOT / ".client-tools"))
    os.environ["RUSTRYX_CLIENT_PREFIX"] = str(prefix)
    work = Path(tempfile.mkdtemp(prefix="rustryx-clients-"))
    pg_password = secrets.token_urlsafe(18)
    admin_password = "Client-" + secrets.token_urlsafe(12)
    sealing_key = secrets.token_hex(32)
    REDACT.extend([pg_password, admin_password, sealing_key])
    pg_name = ""
    node: subprocess.Popen[str] | None = None
    upstream: ThreadingHTTPServer | None = None
    results: list[str] = []
    try:
        pg_name, db_url = start_postgres(pg_password)
        binary = build_node()
        os.environ["RUSTRYX_DATABASE_SEALING_KEY"] = sealing_key
        ip = non_loopback_ip()
        upstream, stub_port = start_upstream(ip)
        seed_upstream(f"http://{ip}:{stub_port}")
        port = free_port()
        node = start_node(binary, db_url, admin_password, work / "blobs", ip, port, work / "node.log")
        base = f"http://127.0.0.1:{port}"
        api = Api(base, "admin", admin_password)
        # The bootstrap task creates the administrator after the listener is ready.
        deadline = time.time() + 60
        stores = None
        last = ""
        while time.time() < deadline:
            status, text = api.request("GET", "/api/v1/blob-stores")
            if status == 200:
                stores = json.loads(text) if text else {}
                break
            last = f"{status}: {text}"
            time.sleep(0.5)
        if stores is None:
            raise RuntimeError(f"administrator was not ready: {last}")
        items = stores["items"] if isinstance(stores, dict) and "items" in stores else stores
        blob = next(item["id"] for item in items if item["name"] == "default")
        stub = f"http://{ip}:{stub_port}"
        node_upstream = f"http://{ip}:{port}"

        create_repo(api, blob, "maven-hosted", "maven2", "hosted", format_config={"version_policy": "mixed"})
        create_repo(api, blob, "maven-proxy", "maven2", "proxy", proxy={"remote_url": f"{stub}/maven"})
        create_repo(api, blob, "maven-group", "maven2", "group", group={"members": ["maven-hosted", "maven-proxy"]})
        create_repo(api, blob, "npm-hosted", "npm", "hosted")
        create_repo(api, blob, "npm-proxy", "npm", "proxy", proxy={"remote_url": f"{stub}/npm"})
        create_repo(api, blob, "npm-group", "npm", "group", group={"members": ["npm-hosted", "npm-proxy"]})
        create_repo(api, blob, "pypi-hosted", "pypi", "hosted")
        create_repo(api, blob, "pypi-proxy", "pypi", "proxy", proxy={"remote_url": f"{stub}/pypi"})
        create_repo(api, blob, "pypi-group", "pypi", "group", group={"members": ["pypi-hosted", "pypi-proxy"]})
        create_repo(api, blob, "helm-hosted", "helm", "hosted")
        create_repo(api, blob, "helm-proxy", "helm", "proxy", proxy={"remote_url": f"{stub}/helm"})
        create_repo(api, blob, "helm-group", "helm", "group", group={"members": ["helm-hosted", "helm-proxy"]})
        create_repo(api, blob, "pub-hosted", "pub", "hosted")
        create_repo(api, blob, "pub-proxy", "pub", "proxy", proxy={"remote_url": f"{stub}/pub"})
        create_repo(api, blob, "pub-group", "pub", "group", group={"members": ["pub-hosted", "pub-proxy"]})
        create_repo(api, blob, "raw-hosted", "raw", "hosted")
        create_repo(api, blob, "raw-proxy", "raw", "proxy", proxy={"remote_url": f"{stub}/raw"})
        create_repo(api, blob, "raw-group", "raw", "group", group={"members": ["raw-hosted", "raw-proxy"]})
        create_repo(api, blob, "oci-up", "docker", "hosted", allow_anonymous=True)
        create_repo(api, blob, "oci-hosted", "docker", "hosted")
        create_repo(
            api,
            blob,
            "oci-proxy",
            "docker",
            "proxy",
            proxy={"remote_url": node_upstream},
        )
        create_repo(api, blob, "oci-group", "docker", "group", group={"members": ["oci-hosted", "oci-proxy"]})
        create_repo(api, blob, "confa", "docker", "hosted")
        create_repo(api, blob, "confb", "docker", "hosted")

        # The proxy upstream for OCI is the hosted repository on this node. Push there first.
        layout = work / "oci-up-layout"
        write_oci_layout(layout)
        auth = work / "auth-up.json"
        registry = f"127.0.0.1:{port}"
        run(["skopeo", "login", "--tls-verify=false", "--authfile", str(auth), "-u", "admin", "-p", admin_password, registry])
        run(["skopeo", "copy", "--dest-tls-verify=false", "--authfile", str(auth), f"oci:{layout}:1", f"docker://{registry}/oci-up/app:1"])

        pub_token = issue_token(base, "admin", admin_password)
        checks = [
            ("maven", lambda: scenario_maven(work, base, "admin", admin_password)),
            ("npm", lambda: scenario_npm(work, base, "admin", admin_password)),
            ("pypi", lambda: scenario_pip(work, base, "admin", admin_password)),
            ("helm", lambda: scenario_helm(work, base, "admin", admin_password)),
            ("pub", lambda: scenario_pub(work, base, pub_token)),
            ("oci", lambda: scenario_oci(work, registry, "admin", admin_password)),
            ("raw", lambda: scenario_raw(work, base, "admin", admin_password)),
        ]
        failed = False
        for name, check in checks:
            try:
                check()
                results.append(f"{name}: hosted, proxy and group passed")
                print(results[-1])
            except Exception as err:  # noqa: BLE001 - one format must not hide the others
                failed = True
                results.append(f"{name}: FAILED: {err}")
                print(results[-1], file=sys.stderr)
        (ROOT / "client-scenarios-report.txt").write_text("\n".join(results) + "\n", encoding="utf-8")
        try:
            run_conformance(work, registry, "admin", admin_password, ROOT / "oci-conformance")
        except Exception:
            log_path = work / "node.log"
            if log_path.is_file():
                shutil.copy(log_path, ROOT / "client-scenarios-node.log")
            raise
        return 1 if failed else 0
    finally:
        if not (ROOT / "client-scenarios-report.txt").is_file() and results:
            (ROOT / "client-scenarios-report.txt").write_text("\n".join(results) + "\n", encoding="utf-8")
        log_path = work / "node.log"
        if log_path.is_file() and not (ROOT / "client-scenarios-node.log").is_file():
            shutil.copy(log_path, ROOT / "client-scenarios-node.log")
        if upstream is not None:
            upstream.shutdown()
        if node is not None:
            node.terminate()
            log = getattr(node, "log_file", None)
            if log is not None:
                log.close()
            try:
                node.wait(timeout=20)
            except subprocess.TimeoutExpired:
                node.kill()
        if pg_name:
            subprocess.run(["docker", "rm", "-f", pg_name], capture_output=True, check=False)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
