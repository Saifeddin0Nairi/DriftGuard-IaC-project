"""Settings, and the lock that keeps DriftGuard away from a real AWS account."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import yaml

ROOT = Path(__file__).resolve().parents[2]

# The same rule is written in lab/terraform/variables.tf: two independent locks.
LOCAL_ENDPOINT = re.compile(r"^http://(127\.0\.0\.1|localhost):[0-9]{1,5}$")

# Nothing listens there. Terraform sends every request that is not local to this address,
# so an AWS service that somebody forgot to redirect fails instead of leaving the computer.
DEAD_PROXY = "http://127.0.0.1:9"

FAKE_CREDENTIALS = {"aws_access_key_id": "testing", "aws_secret_access_key": "testing"}


class DriftGuardError(Exception):
    """A problem the user can understand and fix. Shown without a traceback."""

    exit_code = 1


class ScanError(DriftGuardError):
    """The gate could not finish. Different from "blocked", so a pipeline can see the difference."""

    exit_code = 2


class UnsafeEndpoint(DriftGuardError):
    """The AWS address is not on this computer."""


def require_local(url: str) -> str:
    """Return the address if it is local. Stop everything if it is not."""
    if not LOCAL_ENDPOINT.fullmatch(url or ""):
        raise UnsafeEndpoint(
            f"REFUSED: the AWS endpoint is {url or 'not set'}.\nDriftGuard only works with an "
            "emulator on this computer, for example http://127.0.0.1:5000.\nNothing was done.")
    return url


def private_channel(url: str) -> str:
    """A secret only travels with HTTPS, or inside this computer."""
    address = urlsplit(url)
    if "\\" in url or "@" in address.netloc:  # two programs can read such an address in two ways
        raise DriftGuardError("REFUSED: the address of a server may not contain \\ or @")
    if address.scheme != "https" and (address.scheme != "http" or address.hostname not in ("127.0.0.1", "localhost")):
        raise DriftGuardError(f"REFUSED: a secret would travel without HTTPS to {address.hostname}.\n"
                              "Use HTTPS, or a port forwarded to 127.0.0.1.")
    return url


def find_program(name: str, root: Path = ROOT) -> str | None:
    """Full path of a tool: first .tools/bin, then the folders of PATH.

    shutil.which() is not used: on Windows it looks in the current folder first. A gitleaks.exe
    in the code that somebody scans would then run instead of the real one.
    """
    ending = ".exe" if os.name == "nt" else ""
    for folder in (root / ".tools" / "bin", *map(Path, os.environ.get("PATH", "").split(os.pathsep))):
        file = folder / (name + ending)
        if folder.is_absolute() and file.is_file() and os.access(file, os.X_OK):
            return str(file)
    return None


def read_rules(path: Path) -> dict:
    """Read a rule file. A mistake in it is an error, never an empty list of rules."""
    try:
        content = yaml.safe_load(path.read_text("utf-8"))
        if not isinstance(content, dict):
            raise ValueError("the file has no content")
        return content
    except (yaml.YAMLError, ValueError, OSError) as error:
        raise DriftGuardError(f"The rule file {path.name} cannot be used: {error}") from error


def read_env_file(path: Path) -> dict[str, str]:
    """Read KEY=value lines of a .env file. Comments and empty lines are ignored."""
    values = {}
    if path.exists():
        for line in path.read_text("utf-8-sig").splitlines():
            key, sign, value = line.partition("=")
            if sign and not line.lstrip().startswith("#"):
                values[key.strip()] = value.strip().strip("\"'")
    return values


@dataclass(frozen=True)
class Settings:
    """Everything that can change from one computer to another."""

    data: Path
    endpoint: str
    region: str = "eu-west-3"
    n8n_url: str = ""
    n8n_api_key: str = field(default="", repr=False)
    webhook_url: str = ""
    webhook_secret: str = field(default="", repr=False)
    vault_url: str = ""
    vault_token: str = field(default="", repr=False)

    root: Path = ROOT

    @property
    def code(self) -> Path:
        return self.root / "lab" / "terraform"

    @property
    def aws(self) -> dict:
        """Arguments for boto3. The address is checked every time."""
        return {"endpoint_url": require_local(self.endpoint), "region_name": self.region, **FAKE_CREDENTIALS}


def load_settings() -> Settings:
    """Environment variables win over the .env file, also when they are empty: this switches a service off."""
    os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1,localhost"  # never ask a proxy for local addresses
    values = {**read_env_file(ROOT / ".env"), **os.environ}
    n8n = values.get("N8N_URL", "").rstrip("/")
    webhook = values.get("DRIFTGUARD_WEBHOOK_URL") or (f"{n8n}/webhook/driftguard-alert" if n8n else "")
    return Settings(
        data=Path(values.get("DRIFTGUARD_DATA") or ROOT / "data").resolve(),
        endpoint=values.get("DRIFTGUARD_AWS_ENDPOINT") or "http://127.0.0.1:5000",
        n8n_url=n8n,
        n8n_api_key=values.get("N8N_API_KEY", ""),
        webhook_url=webhook,
        webhook_secret=values.get("DRIFTGUARD_WEBHOOK_SECRET", ""),
        vault_url=values.get("DRIFTGUARD_VAULT_URL", "").rstrip("/"),
        vault_token=values.get("DRIFTGUARD_VAULT_TOKEN", ""),
    )
