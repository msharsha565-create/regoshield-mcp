"""Minimal client for any OpenAI-compatible API (Groq, OpenAI, Gemini, Ollama, vLLM)."""

import asyncio
from typing import Any

import httpx

from .config import Settings
from .errors import RegoShieldError

RETRY_STATUS = {429, 500, 502, 503, 504}
ATTEMPTS = 3


class LlmClient:
    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None):
        self.settings = settings
        self._transport = transport

    @property
    def can_chat(self) -> bool:
        return bool(self.settings.llm_base_url and self.settings.llm_model)

    @property
    def can_embed(self) -> bool:
        return bool(self.settings.llm_base_url and self.settings.embedding_model)

    async def chat(self, system: str, user: str) -> str:
        body = {
            "model": self.settings.llm_model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        data = await self._post("chat/completions", body)
        try:
            text = data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise RegoShieldError("The LLM returned an unexpected response") from exc
        if not text:
            raise RegoShieldError("The LLM returned an empty answer")
        return text.strip()

    async def embed(self, texts: list[str]) -> list[list[float]]:
        body = {"model": self.settings.embedding_model, "input": texts}
        data = await self._post("embeddings", body)
        try:
            vectors = [item["embedding"] for item in data["data"]]
        except (KeyError, TypeError) as exc:
            raise RegoShieldError("The embedding API returned an unexpected response") from exc
        if len(vectors) != len(texts):
            raise RegoShieldError("The embedding API returned the wrong number of vectors")
        return vectors

    async def _post(self, path: str, body: dict[str, Any]) -> Any:
        url = f"{self.settings.llm_base_url.rstrip('/')}/{path}"
        key = self.settings.llm_api_key
        headers = {"Authorization": f"Bearer {key}"} if key else {}
        async with httpx.AsyncClient(timeout=30, transport=self._transport) as client:
            for attempt in range(1, ATTEMPTS + 1):
                try:
                    response = await client.post(url, json=body, headers=headers)
                    if response.status_code in RETRY_STATUS and attempt < ATTEMPTS:
                        await asyncio.sleep(attempt)
                        continue
                    if response.is_error:
                        raise RegoShieldError(
                            f"LLM API returned HTTP {response.status_code}: {response.text[:300]}"
                        )
                    return response.json()
                except (httpx.HTTPError, ValueError) as exc:
                    raise RegoShieldError(
                        f"LLM API request failed: {type(exc).__name__} {exc}"
                    ) from exc
        raise AssertionError("unreachable")
