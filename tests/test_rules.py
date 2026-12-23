"""Automated unit tests for Sigma detection rules using Chainsaw."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = REPO_ROOT / "rules"
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"
JSON_MAPPING = REPO_ROOT / "mappings" / "sigma-json-sysmon.yml"
EVTX_MAPPING = REPO_ROOT / "mappings" / "sigma-event-logs-all.yml"


def find_chainsaw() -> str:
    """Locate the Chainsaw binary from env, PATH, or local tools/ directory."""
    env_bin = os.environ.get("CHAINSAW_BIN")
    if env_bin and Path(env_bin).exists():
        return env_bin

    on_path = shutil.which("chainsaw")
    if on_path:
        return on_path

    local_candidates = [
        REPO_ROOT / "tools" / "chainsaw" / "chainsaw" / "chainsaw.exe",
        REPO_ROOT / "tools" / "chainsaw" / "chainsaw" / "chainsaw",
        REPO_ROOT / "tools" / "chainsaw" / "chainsaw.exe",
        REPO_ROOT / "tools" / "chainsaw" / "chainsaw",
    ]
    for candidate in local_candidates:
        if candidate.exists():
            return str(candidate)

    pytest.fail(
        "Chainsaw binary not found. Install Chainsaw on PATH, set CHAINSAW_BIN, "
        "or extract it into tools/chainsaw/."
    )


def hunt(artifact_path: Path, mapping_path: Path | None = None) -> list[dict]:
    """Run Chainsaw against a single JSON or EVTX test artifact."""
    chainsaw_bin = find_chainsaw()
    if mapping_path is None:
        mapping_path = EVTX_MAPPING if artifact_path.suffix.lower() == ".evtx" else JSON_MAPPING

    proc = subprocess.run(
        [
            chainsaw_bin,
            "hunt",
            str(artifact_path),
            "-s",
            str(RULES_DIR),
            "--mapping",
            str(mapping_path),
            "--json",
            "-q",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Chainsaw failed ({proc.returncode}): {proc.stderr}"
    return json.loads(proc.stdout or "[]")


def hit_names(hits: list[dict]) -> list[str]:
    return [str(h.get("name") or h.get("title") or h) for h in hits]


@pytest.mark.parametrize(
    ("fixture_name", "expected_rule"),
    [
        ("encoded_ps.json", "Encoded PowerShell Command Execution"),
        ("priv_recon.json", "Suspicious Privilege and Account Discovery Commands"),
        ("lsass_access.json", "Suspicious Process Access to LSASS Memory"),
        ("lsass_lolbin_rundll32.json", "Suspicious Process Access to LSASS Memory"),
        ("powershell_network.json", "PowerShell Initiated External Network Connection"),
    ],
)
def test_true_positive_fires(fixture_name: str, expected_rule: str) -> None:
    hits = hunt(FIXTURES_DIR / fixture_name)
    names = hit_names(hits)
    assert expected_rule in names, f"Expected '{expected_rule}' to fire on {fixture_name}, got: {names}"


def test_benign_stays_silent() -> None:
    hits = hunt(FIXTURES_DIR / "benign.json")
    assert hits == [], f"Benign fixture triggered false positives: {hit_names(hits)}"
