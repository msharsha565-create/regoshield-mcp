"""Settings from environment variables, with an optional .env in the working directory."""

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

_PACKAGE = Path(__file__).resolve().parent


def _data_dir(packaged: str, in_repo: str) -> Path:
    """Installed wheels carry the data inside the package; a checkout keeps it at the root."""
    installed = _PACKAGE / "_data" / packaged
    return installed if installed.is_dir() else _PACKAGE.parents[1] / in_repo


@dataclass(frozen=True)
class Settings:
    policy_dir: Path
    knowledge_dir: Path
    opa_bin: str = "opa"
    opa_url: str | None = None
    llm_base_url: str | None = None
    llm_api_key: str | None = None
    llm_model: str | None = None
    embedding_model: str | None = None

    @classmethod
    def from_env(cls) -> "Settings":
        load_dotenv(Path.cwd() / ".env")
        env = os.environ.get
        return cls(
            policy_dir=Path(env("REGOSHIELD_POLICY_DIR") or _data_dir("policies", "policies")),
            knowledge_dir=_data_dir("knowledge", "rag/knowledge"),
            opa_bin=env("OPA_BIN") or "opa",
            opa_url=env("OPA_URL") or None,
            llm_base_url=env("LLM_BASE_URL") or None,
            llm_api_key=env("LLM_API_KEY") or None,
            llm_model=env("LLM_MODEL") or None,
            embedding_model=env("EMBEDDING_MODEL") or None,
        )
