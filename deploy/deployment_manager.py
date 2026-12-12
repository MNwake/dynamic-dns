#!/usr/bin/env python3

import argparse
import json
import os
import shlex
import subprocess
from datetime import datetime
from pathlib import Path


class DeploymentManager:

    def __init__(self, host, remote_dir, branch):
        self.host = host
        self.remote_dir = remote_dir
        self.branch = branch

        self.project_dir = Path(__file__).resolve().parent.parent
        self.step = 0

        self.config_files = [
            ".env",
            "config/endpoints.json",
            "config/monitoring.json",
        ]

    # ==========================================
    # Utilities
    # ==========================================

    def log(self, message):
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        print(f"[{timestamp}] {message}", flush=True)

    def step_log(self, message):
        self.step += 1
        self.log(f"Step {self.step}: {message}")

    def run(self, command, capture=False, input_data=None):
        result = subprocess.run(
            command,
            cwd=self.project_dir,
            check=True,
            text=True,
            input=input_data,
            capture_output=capture,
        )

        if capture:
            return result.stdout.strip()

        return result.returncode

    def ssh(self, command, capture=False, input_data=None):
        return self.run(
            ["ssh", self.host, command],
            capture=capture,
            input_data=input_data,
        )

    def git(self, *args):
        return self.run(["git", *args], capture=True)

    # ==========================================
    # Local Validation
    # ==========================================

    def validate_repository(self):
        self.step_log("Validate local repository")

        if self.git("status", "--porcelain"):
            raise RuntimeError("Uncommitted changes detected")

        if self.git("branch", "--show-current") != self.branch:
            raise RuntimeError(
                f"Expected local branch: {self.branch}"
            )

        self.run(["git", "fetch", "origin", self.branch])

        local_commit = self.git("rev-parse", "HEAD")
        remote_commit = self.git(
            "rev-parse", f"origin/{self.branch}"
        )

        if local_commit != remote_commit:
            raise RuntimeError(
                "Local branch must match GitHub before deployment"
            )

        self.commit = local_commit
        self.repo_url = self.git("remote", "get-url", "origin")

        self.log(f"Deploying commit {self.commit[:8]}")

    def validate_configuration(self):
        self.step_log("Validate private configuration")

        for relative_path in self.config_files:

            path = self.project_dir / relative_path

            if not path.is_file():
                raise RuntimeError(
                    f"Missing configuration: {relative_path}"
                )

            if self.git("ls-files", relative_path):
                raise RuntimeError(
                    f"Private file tracked by Git: {relative_path}"
                )

            self.run(
                ["git", "check-ignore", "-q", relative_path]
            )

            if path.suffix == ".json":
                with path.open() as file:
                    json.load(file)

            path.chmod(0o600)

            self.log(f"Validated {relative_path}")

    # ==========================================
    # Configuration Transfer
    # ==========================================

    def create_staging_directory(self):
        self.step_log("Create secure remote staging directory")

        return self.ssh(
            "umask 077; mktemp -d",
            capture=True,
        )

    def transfer_configuration(self, staging):
        self.step_log("Transfer private configuration")

        for index, relative_path in enumerate(self.config_files):

            contents = (
                self.project_dir / relative_path
            ).read_text()

            destination = f"{staging}/{index}"

            self.ssh(
                f"umask 077; cat > {shlex.quote(destination)}",
                input_data=contents,
            )

            self.log(f"Transferred {relative_path}")

    # ==========================================
    # Remote Deployment
    # ==========================================

    def deploy_remote(self, staging):
        self.step_log("Deploy application to Raspberry Pi")

        command = shlex.join([
            "python3",
            "-",
            self.remote_dir,
            self.repo_url,
            self.branch,
            self.commit,
            staging,
        ])

        self.ssh(
            command,
            input_data=REMOTE_DEPLOYMENT,
        )

    # ==========================================
    # Deployment Workflow
    # ==========================================

    def deploy(self):

        staging = None

        try:
            self.validate_repository()
            self.validate_configuration()

            staging = self.create_staging_directory()

            self.transfer_configuration(staging)
            self.deploy_remote(staging)

            self.log("Deployment successful")
            self.log("Dynamic DNS collector: running")
            self.log("Infrastructure API: 127.0.0.1:8095")
            self.log("Nginx configuration unchanged")

        finally:
            if staging:
                try:
                    self.ssh(
                        f"rm -rf -- {shlex.quote(staging)}"
                    )
                except subprocess.CalledProcessError:
                    self.log(
                        "WARNING: Remote staging cleanup failed"
                    )


# ==========================================
# Remote Raspberry Pi Deployment
# ==========================================

REMOTE_DEPLOYMENT = r'''
import grp
import json
import os
import pwd
import shutil
import sqlite3
import subprocess
import sys
import time
import urllib.request

from datetime import datetime
from pathlib import Path


remote_dir = Path(sys.argv[1])
repo_url = sys.argv[2]
branch = sys.argv[3]
commit = sys.argv[4]
staging = Path(sys.argv[5])

services = [
    "dynamic-dns",
    "infrastructure-api",
]

config_files = [
    ".env",
    "config/endpoints.json",
    "config/monitoring.json",
]

service_user = pwd.getpwuid(os.getuid()).pw_name
service_group = grp.getgrgid(os.getgid()).gr_name

os.umask(0o077)

timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")

backup_dir = (
    remote_dir.parent
    / "dynamic-dns-backups"
    / timestamp
)


def log(message):
    print(f"[REMOTE] {message}", flush=True)


def run(command, capture=False, check=True, input_data=None):
    result = subprocess.run(
        command,
        check=check,
        text=True,
        capture_output=capture,
        input=input_data,
    )

    if capture:
        return result.stdout.strip()

    return result.returncode


def sudo(*args, input_data=None):
    return run(
        ["sudo", "-n", *args],
        input_data=input_data,
    )


def wait_for_service(service, timeout=30):

    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:

        result = run(
            [
                "systemctl",
                "is-active",
                "--quiet",
                f"{service}.service",
            ],
            check=False,
        )

        if result == 0:
            return

        time.sleep(2)

    raise RuntimeError(f"{service} failed to start")


def wait_for_api(timeout=30):

    deadline = time.monotonic() + timeout
    url = "http://127.0.0.1:8095/api/v1/health"

    while time.monotonic() < deadline:

        try:
            with urllib.request.urlopen(url, timeout=5) as response:
                if response.status == 200:
                    log("Infrastructure API health check passed")
                    return
        except (OSError, ValueError):
            pass

        time.sleep(2)

    raise RuntimeError("Infrastructure API health check failed")


def backup_database(path):

    if not path.exists():
        return

    destination = backup_dir / "monitoring.db"

    with sqlite3.connect(path) as source:
        with sqlite3.connect(destination) as target:
            source.backup(target)

    destination.chmod(0o600)

    log("SQLite database backup created")


# ==========================================
# Preflight
# ==========================================

log("Checking deployment permissions")

sudo("true")

for index, relative_path in enumerate(config_files):

    source = staging / str(index)

    if not source.is_file():
        raise RuntimeError(f"Missing staged file: {relative_path}")

    if relative_path.endswith(".json"):
        with source.open() as file:
            json.load(file)

existing_repository = (remote_dir / ".git").exists()

if existing_repository:

    os.chdir(remote_dir)

    if run(["git", "status", "--porcelain"], capture=True):
        raise RuntimeError("Remote repository has uncommitted changes")

    current_branch = run(
        ["git", "branch", "--show-current"],
        capture=True,
    )

    if current_branch != branch:
        raise RuntimeError("Unexpected remote Git branch")

    run(["git", "fetch", "origin", branch])

    remote_commit = run(
        ["git", "rev-parse", f"origin/{branch}"],
        capture=True,
    )

    if remote_commit != commit:
        raise RuntimeError("Remote branch changed during deployment")

    run(["git", "merge-base", "--is-ancestor", "HEAD", commit])

elif remote_dir.exists() and any(remote_dir.iterdir()):
    raise RuntimeError("Installation directory is not empty")


# ==========================================
# Configuration Backup
# ==========================================

backup_dir.mkdir(parents=True, exist_ok=False)

for relative_path in config_files:

    source = remote_dir / relative_path

    if source.exists():

        destination = backup_dir / relative_path

        destination.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        shutil.copy2(source, destination)
        destination.chmod(0o600)

log(f"Configuration backup: {backup_dir}")


# ==========================================
# Stop Existing Services
# ==========================================

log("Stopping existing monitoring services")

for service in reversed(services):

    unit = f"{service}.service"

    unit_state = run(
        ["systemctl", "show", unit, "-p", "LoadState", "--value"],
        capture=True,
        check=False,
    )

    if unit_state == "loaded":
        sudo("systemctl", "stop", unit)


# ==========================================
# Deploy
# ==========================================

try:

    # Clone or update repository
    log("Updating repository")

    if existing_repository:

        run(["git", "merge", "--ff-only", commit])

    else:

        remote_dir.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        run([
            "git",
            "clone",
            "--branch",
            branch,
            repo_url,
            str(remote_dir),
        ])

    os.chdir(remote_dir)

    if run(["git", "rev-parse", "HEAD"], capture=True) != commit:
        raise RuntimeError("Unexpected deployed Git commit")

    # Runtime directories
    for directory in ["config", "data"]:
        path = remote_dir / directory
        path.mkdir(exist_ok=True)
        path.chmod(0o700)

    # Install Python dependencies
    log("Installing Python dependencies")

    venv = remote_dir / ".venv"

    if not venv.exists():
        run(["python3", "-m", "venv", str(venv)])

    python = str(venv / "bin/python")

    run([
        python,
        "-m",
        "pip",
        "install",
        "-r",
        "requirements.txt",
    ])

    # Validate environment before replacing
    log("Validating staged environment")

    run([
        python,
        "-c",
        """
import sys
from dotenv import dotenv_values

config = dotenv_values(sys.argv[1])

required = [
    "CLOUDFLARE_API_TOKEN",
    "CLOUDFLARE_ZONE_ID",
    "CLOUDFLARE_RECORD_ID",
    "CLOUDFLARE_RECORD_NAME",
]

missing = [key for key in required if not config.get(key)]

if missing:
    raise SystemExit(
        "Missing configuration: " + ", ".join(missing)
    )

if config.get("INFRASTRUCTURE_API_HOST", "127.0.0.1") != "127.0.0.1":
    raise SystemExit("Infrastructure API must bind to localhost")

if config.get("INFRASTRUCTURE_API_PORT", "8095") != "8095":
    raise SystemExit("Infrastructure API must use port 8095")

if config.get("DATABASE_PATH", "data/monitoring.db") != "data/monitoring.db":
    raise SystemExit("Unexpected database path")

if config.get("HEALTH_CONFIG_PATH", "config/endpoints.json") != "config/endpoints.json":
    raise SystemExit("Unexpected endpoints configuration path")

if config.get("MONITORING_SETTINGS_PATH", "config/monitoring.json") != "config/monitoring.json":
    raise SystemExit("Unexpected monitoring settings path")

print("Environment configuration valid")
        """,
        str(staging / "0"),
    ])

    # SQLite backup
    backup_database(remote_dir / "data/monitoring.db")

    # Replace production configuration
    log("Updating private configuration files")

    for index, relative_path in enumerate(config_files):

        destination = remote_dir / relative_path
        temporary = destination.with_suffix(
            destination.suffix + ".deploy-tmp"
        )

        shutil.copyfile(staging / str(index), temporary)
        temporary.chmod(0o600)

        os.replace(temporary, destination)

        log(f"Updated {relative_path}")

    # Validate Python source
    log("Validating Python source")

    run([
        python,
        "-m",
        "compileall",
        "-q",
        "main.py",
        "infrastructure_api.py",
        "services/",
        "storage/",
        "api/",
    ])

    # SQLite migration
    log("Initializing SQLite database")

    run([
        python,
        "-c",
        """
from pathlib import Path
from storage import SQLiteStorage

storage = SQLiteStorage(Path("data/monitoring.db"))
storage.close()

print("SQLite schema ready")
        """,
    ])

    # Install systemd units
    log("Installing systemd units")

    for service in services:

        template = (
            remote_dir / "systemd" / f"{service}.service"
        ).read_text()

        template = (
            template
            .replace("__SERVICE_USER__", service_user)
            .replace("__SERVICE_GROUP__", service_group)
            .replace("__INSTALL_DIR__", str(remote_dir))
        )

        sudo(
            "tee",
            f"/etc/systemd/system/{service}.service",
            input_data=template,
        )

    sudo("systemctl", "daemon-reload")

    # Enable and restart services
    for service in services:

        log(f"Starting {service}")

        sudo("systemctl", "enable", f"{service}.service")
        sudo("systemctl", "restart", f"{service}.service")

        wait_for_service(service)

    # Verify Infrastructure API
    wait_for_api()

    # Display service status
    for service in services:

        run([
            "systemctl",
            "status",
            f"{service}.service",
            "--no-pager",
        ])

    log("Both services are running")
    log(f"Deployment backups: {backup_dir}")

except Exception:

    log("ERROR: Deployment failed")
    log(f"Recovery backups: {backup_dir}")
    log("Review service status before attempting recovery")

    for service in services:

        run([
            "systemctl",
            "status",
            f"{service}.service",
            "--no-pager",
        ], check=False)

    raise
'''


# Existing imports and DeploymentManager class unchanged.
# REMOTE_DEPLOYMENT unchanged.

def main():
    parser = argparse.ArgumentParser(
        description="Deploy infrastructure monitoring"
    )

    parser.add_argument(
        "--host",
        default=os.getenv("REMOTE_HOST", "raspi"),
    )

    parser.add_argument(
        "--remote-dir",
        default=os.getenv(
            "REMOTE_DIR",
            "/home/theokoester/dev/utils/dynamic-dns",
        ),
    )

    parser.add_argument(
        "--branch",
        default=os.getenv("BRANCH", "main"),
    )

    args = parser.parse_args()

    manager = DeploymentManager(
        host=args.host,
        remote_dir=args.remote_dir,
        branch=args.branch,
    )

    try:
        manager.deploy()
    except (
        RuntimeError,
        subprocess.CalledProcessError,
        OSError,
        ValueError,
    ) as error:
        manager.log(f"Deployment failed: {error}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()