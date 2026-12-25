import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from driftguard.settings import Settings  # noqa: E402


@pytest.fixture
def settings(tmp_path):
    return Settings(data=tmp_path / "data", endpoint="http://127.0.0.1:5000")


def finding(**changes) -> dict:
    """A finding like the detector makes it."""
    return {"rule": "DG-NET-01", "title": "Administration port open to the internet", "severity": "critical",
            "reason": "Anyone can try to log in.", "technique": "T1686.001", "resource": "aws_security_group.admin",
            "attribute": "ingress", "kind": "changed", "change": "added tcp 22 from 0.0.0.0/0",
            "before": [], "after": [{"from_port": 22}], "repairable": True, **changes}


@pytest.fixture
def drift():
    """A check result with one critical change."""
    from driftguard.detector import DRIFT, Check
    return Check(DRIFT, findings=[finding()], at="2026-01-01T00:00:00.000Z", restore=[
        {"address": "aws_security_group.admin", "type": "aws_security_group", "attribute": "ingress", "before": []}])
