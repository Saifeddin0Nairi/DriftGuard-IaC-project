"""A small wrapper around the terraform command."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

from .settings import DEAD_PROXY, FAKE_CREDENTIALS, DriftGuardError, Settings, require_local


def safe_environment(settings: Settings, online: bool = False) -> dict[str, str]:
    """Environment for terraform: no real AWS profile, no real AWS address, no proxy of the user.

    Only "terraform init" is allowed to use the network, to download the provider.
    """
    dropped = ("AWS_", "TF_", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")
    env = {key: value for key, value in os.environ.items()
           if online or not key.upper().startswith(dropped)}
    env.update(
        AWS_ACCESS_KEY_ID=FAKE_CREDENTIALS["aws_access_key_id"],
        AWS_SECRET_ACCESS_KEY=FAKE_CREDENTIALS["aws_secret_access_key"],
        AWS_CONFIG_FILE=os.devnull,
        AWS_SHARED_CREDENTIALS_FILE=os.devnull,
        AWS_EC2_METADATA_DISABLED="true",
        TF_VAR_aws_endpoint=require_local(settings.endpoint),
        TF_VAR_region=settings.region,
        TF_DATA_DIR=str(settings.data / ".terraform"),
        TF_PLUGIN_CACHE_DIR=str(settings.root / ".tools" / "terraform-plugins"),
        TF_IN_AUTOMATION="1",
        TF_INPUT="0",
        CHECKPOINT_DISABLE="1",
    )
    if not online:
        env.update(HTTP_PROXY=DEAD_PROXY, HTTPS_PROXY=DEAD_PROXY, NO_PROXY="127.0.0.1,localhost")
    return env


class Terraform:
    def __init__(self, settings: Settings):
        require_local(settings.endpoint)
        self.settings = settings
        self.state_file = settings.data / "terraform.tfstate"
        self.plans = settings.data / "plans"

    def _run(self, *args: str, allowed: tuple[int, ...] = (0,), online: bool = False) -> subprocess.CompletedProcess:
        program = shutil.which("terraform", path=os.pathsep.join(
            [str(self.settings.root / ".tools" / "bin"), os.environ.get("PATH", "")]))
        if not program:
            raise DriftGuardError("terraform is not installed. Run: python tools/bootstrap.py")
        try:
            done = subprocess.run([program, f"-chdir={self.settings.code}", *args], capture_output=True, text=True,
                                  encoding="utf-8", env=safe_environment(self.settings, online), timeout=900)
        except subprocess.TimeoutExpired as error:
            raise DriftGuardError(f"terraform {args[0]} did not finish in 15 minutes") from error
        if done.returncode not in allowed:
            raise DriftGuardError(f"terraform {args[0]} failed:\n{(done.stderr or done.stdout).strip()[-1500:]}")
        return done

    def init(self) -> None:
        """Prepare the working folder. Skipped when the provider and the state path did not change."""
        sources = [self.settings.code / ".terraform.lock.hcl", self.settings.code / "providers.tf"]
        wanted = hashlib.sha256(b"".join(p.read_bytes() for p in sources) + str(self.state_file).encode()).hexdigest()
        marker = self.settings.data / ".terraform" / "driftguard-init"
        if marker.exists() and marker.read_text() == wanted:
            return
        (self.settings.root / ".tools" / "terraform-plugins").mkdir(parents=True, exist_ok=True)
        self._run("init", "-no-color", "-reconfigure", "-lockfile=readonly",
                  f"-backend-config=path={self.state_file.as_posix()}", online=True)
        marker.write_text(wanted)

    def plan(self, name: str, *options: str) -> tuple[bool, Path]:
        """Make a plan. Returns (there are changes, plan file)."""
        self.init()
        self.plans.mkdir(parents=True, exist_ok=True)
        file = self.plans / f"{name}.tfplan"
        done = self._run("plan", "-no-color", "-lock=false", "-detailed-exitcode", f"-out={file}", *options,
                         allowed=(0, 2))
        return done.returncode == 2, file

    def show(self, file: Path | None = None) -> dict:
        """JSON of a plan file, or of the current state."""
        return json.loads(self._run("show", "-json", *([str(file)] if file else [])).stdout)

    def apply(self, file: Path) -> None:
        """Apply a saved plan: exactly what was checked, nothing more."""
        self._run("apply", "-no-color", str(file))

    def destroy(self) -> None:
        self.init()
        self._run("destroy", "-no-color", "-auto-approve")

    def resources(self) -> dict[str, dict]:
        """The state as {address: {"type": ..., "values": {...}}}, read without starting terraform."""
        if not self.state_file.exists():
            return {}
        found = {}
        for item in json.loads(self.state_file.read_text("utf-8")).get("resources", []):
            if item["mode"] == "managed":
                for instance in item["instances"]:
                    module = f"{item['module']}." if item.get("module") else ""
                    index = f"[{json.dumps(instance['index_key'])}]" if "index_key" in instance else ""
                    found[f"{module}{item['type']}.{item['name']}{index}"] = {
                        "type": item["type"], "values": instance["attributes"]}
        return found
