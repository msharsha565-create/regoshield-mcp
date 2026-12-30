import json
import os

import httpx
import pytest

from regoshield_mcp import llm_client
from regoshield_mcp.config import Settings
from regoshield_mcp.llm_client import LlmClient
from regoshield_mcp.service import RegoShield


def fake(settings, handler):
    return RegoShield(settings, LlmClient(settings, httpx.MockTransport(handler)))


def chat_reply(text):
    return httpx.Response(200, json={"choices": [{"message": {"content": text}}]})


@pytest.mark.parametrize(
    ("query", "rule"),
    [
        ("privileged container", "RS001"),
        ("image latest tag", "RS009"),
        ("hostPath volume", "RS008"),
        ("host network", "RS007"),
        ("seccomp", "RS011"),
        ("memory limit OOMKilled", "RS010"),
        ("git cluster drift", "Policy"),
    ],
)
async def test_keyword_search_finds_the_right_section(shield, query, rule):
    result = await shield.rag.search(query)
    assert result["mode"] == "keyword"
    assert result["results"][0]["title"].split()[0] == rule


async def test_unrelated_query_returns_nothing(shield):
    assert (await shield.rag.search("zebra"))["results"] == []


async def test_every_rule_has_an_explanation(shield, settings):
    policy = (settings.policy_dir / "security_validation.rego").read_text()
    for number in range(12):
        rule = f"RS{number:03d}"
        assert f'"{rule}"' in policy
        assert shield.rag.rule(rule)


async def test_explain_without_llm_uses_knowledge_base(shield):
    result = await shield.explain("rs001", language="te")
    assert (result["source"], result["language"]) == ("knowledge_base", "en")
    assert "Telugu needs an LLM" in result["warning"]


async def test_explain_with_llm(make):
    seen = []

    def handler(request):
        seen.append(request)
        return chat_reply("వివరణ")

    settings = make(llm_base_url="https://llm.test/v1/", llm_model="m", llm_api_key="k")
    result = await fake(settings, handler).explain("RS001", "bad container", "te")
    assert (result["source"], result["explanation"]) == ("llm", "వివరణ")
    assert str(seen[0].url) == "https://llm.test/v1/chat/completions"
    assert seen[0].headers["authorization"] == "Bearer k"
    system, user = json.loads(seen[0].content)["messages"]
    assert "Telugu" in system["content"]
    assert "RS001" in user["content"] and "bad container" in user["content"]


async def test_llm_failure_falls_back(make):
    settings = make(llm_base_url="https://llm.test/v1", llm_model="m")
    result = await fake(settings, lambda r: httpx.Response(401, text="bad key")).explain("RS001")
    assert result["source"] == "knowledge_base"
    assert "401" in result["warning"]


async def test_rate_limit_is_retried(make, monkeypatch):
    async def no_wait(_):
        return None

    monkeypatch.setattr(llm_client.asyncio, "sleep", no_wait)
    replies = [httpx.Response(429), httpx.Response(503), chat_reply("ok")]
    settings = make(llm_base_url="https://llm.test/v1", llm_model="m")
    result = await fake(settings, lambda r: replies.pop(0)).explain("RS001")
    assert result["explanation"] == "ok"


async def test_hybrid_search_uses_embeddings(make):
    def handler(request):
        texts = json.loads(request.content)["input"]
        vectors = [[1.0, 0.0] if "zebra" in t or "RS008" in t else [0.0, 1.0] for t in texts]
        return httpx.Response(200, json={"data": [{"embedding": v} for v in vectors]})

    settings = make(llm_base_url="https://llm.test/v1", embedding_model="e")
    result = await fake(settings, handler).rag.search("zebra")
    assert result["mode"] == "hybrid"
    assert result["results"][0]["title"].startswith("RS008")


async def test_embedding_failure_falls_back_to_keywords(make):
    settings = make(llm_base_url="https://llm.test/v1", embedding_model="e")
    result = await fake(settings, lambda r: httpx.Response(400)).rag.search("privileged container")
    assert result["mode"] == "keyword"
    assert result["results"] and "unavailable" in result["warning"]


@pytest.mark.live
async def test_live_provider():
    if not os.environ.get("LLM_MODEL"):
        pytest.skip("Set LLM_* in the environment")
    shield = RegoShield(Settings.from_env())
    result = await shield.explain("RS001", "Container 'web' is privileged", "te")
    assert result["source"] == "llm", result
    assert any("\u0c00" <= ch <= "\u0c7f" for ch in result["explanation"])
    if shield.llm.can_embed:
        # "mount the node filesystem" in Telugu: keywords cannot match the English text.
        for query in ("pod reads files from the machine it runs on", "నోడ్ ఫైల్ సిస్టమ్ మౌంట్"):
            found = await shield.rag.search(query)
            assert found["mode"] == "hybrid", found
            assert "RS008" in {r["title"].split()[0] for r in found["results"]}
