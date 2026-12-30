"""Search the policy knowledge base: BM25 keywords, plus embeddings when configured."""

import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import RegoShieldError
from .llm_client import LlmClient

_WORD = re.compile(r"[a-z0-9]+")
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_STOP = set(
    "a an and are as at be by can do does for how i in is it my of on or that the this to "
    "what when why with".split()
)


@dataclass(frozen=True)
class Chunk:
    title: str
    text: str
    source: str


def tokenize(text: str) -> list[str]:
    """Lowercase words. camelCase yields both the whole word and its parts."""
    words = _WORD.findall(text.lower())
    parts = [w for w in _WORD.findall(_CAMEL.sub(" ", text).lower()) if w not in set(words)]
    return [w for w in words + parts if w not in _STOP]


def load_chunks(folder: Path) -> list[Chunk]:
    """One chunk per `## ` section of each Markdown file."""
    chunks = []
    for file in sorted(folder.glob("*.md")):
        for section in re.split(r"^## ", file.read_text(encoding="utf-8"), flags=re.M)[1:]:
            title, _, body = section.partition("\n")
            chunks.append(Chunk(title.strip(), body.strip(), file.name))
    if not chunks:
        raise RegoShieldError(f"No knowledge base found in {folder}")
    return chunks


class RagEngine:
    def __init__(self, folder: Path, llm: LlmClient):
        self.chunks = load_chunks(folder)
        self._llm = llm
        self._terms = [Counter(tokenize(f"{c.title} {c.title} {c.text}")) for c in self.chunks]
        self._lengths = [sum(t.values()) for t in self._terms]
        self._average = sum(self._lengths) / len(self._lengths)
        self._frequency = Counter(term for terms in self._terms for term in terms)
        self._vectors: list[list[float]] | None = None

    def rule(self, rule_id: str) -> Chunk | None:
        return next((c for c in self.chunks if c.title.split()[0] == rule_id.upper()), None)

    async def search(self, query: str, limit: int = 3) -> dict[str, Any]:
        rankings, mode, warning = [self._keyword(query)], "keyword", None
        if self._llm.can_embed:
            try:
                rankings.append(await self._semantic(query))
                mode = "hybrid"
            except RegoShieldError as exc:
                warning = f"Semantic search is unavailable, used keywords only. {exc}"
        # Reciprocal rank fusion merges the lists without comparing their raw scores.
        scores: Counter[int] = Counter()
        for ranking in rankings:
            for rank, i in enumerate(ranking):
                scores[i] += 1 / (60 + rank)
        results = [
            {"title": c.title, "text": c.text, "source": c.source}
            for c in (self.chunks[i] for i, _ in scores.most_common(limit))
        ]
        return {"mode": mode, "results": results} | ({"warning": warning} if warning else {})

    def _keyword(self, query: str) -> list[int]:
        scores = {}
        for i, terms in enumerate(self._terms):
            norm = 1.5 * (0.25 + 0.75 * self._lengths[i] / self._average)
            score = 0.0
            for term in set(tokenize(query)):
                if hits := terms[term]:
                    n = self._frequency[term]
                    idf = math.log(1 + (len(self.chunks) - n + 0.5) / (n + 0.5))
                    score += idf * hits * 2.5 / (hits + norm)
            if score:
                scores[i] = score
        return sorted(scores, key=scores.__getitem__, reverse=True)

    async def _semantic(self, query: str) -> list[int]:
        if self._vectors is None:
            self._vectors = await self._llm.embed([f"{c.title}\n{c.text}" for c in self.chunks])
        [target] = await self._llm.embed([query])
        scores = [_cosine(target, v) for v in self._vectors]
        return sorted(range(len(scores)), key=scores.__getitem__, reverse=True)[:5]


def _cosine(a: list[float], b: list[float]) -> float:
    size = math.hypot(*a) * math.hypot(*b)
    return sum(x * y for x, y in zip(a, b, strict=True)) / size if size else 0.0
