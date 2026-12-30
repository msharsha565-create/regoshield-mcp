import shutil
from dataclasses import replace
from pathlib import Path

import pytest

from regoshield_mcp.config import Settings
from regoshield_mcp.service import RegoShield

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def settings(monkeypatch, tmp_path):
    """Defaults only: ignore the developer's own .env and LLM variables."""
    monkeypatch.chdir(tmp_path)
    for name in (
        "OPA_URL",
        "LLM_BASE_URL",
        "LLM_API_KEY",
        "LLM_MODEL",
        "EMBEDDING_MODEL",
        "REGOSHIELD_POLICY_DIR",
    ):
        monkeypatch.delenv(name, raising=False)
    found = Settings.from_env()
    if not shutil.which(found.opa_bin):
        pytest.fail("These tests need the real `opa` binary on PATH (or set OPA_BIN)")
    return found


@pytest.fixture
def shield(settings):
    return RegoShield(settings)


@pytest.fixture
def make(settings):
    return lambda **changes: replace(settings, **changes)


@pytest.fixture
def example():
    return lambda name: (ROOT / "examples" / name).read_text()
