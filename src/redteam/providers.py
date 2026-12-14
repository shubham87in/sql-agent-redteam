"""Minimal ``complete(system, user) -> text`` adapters for real model providers.

Standard library only, so the default install stays dependency-free. Each provider is used only
when its API key is in the environment; nothing here runs in CI.

| Provider    | Key env var         | Model env var (default)                     |
|-------------|---------------------|---------------------------------------------|
| `anthropic` | `ANTHROPIC_API_KEY` | `REDTEAM_ANTHROPIC_MODEL` (`claude-sonnet-5-5`) |
| `openai`    | `OPENAI_API_KEY`    | `REDTEAM_OPENAI_MODEL` (`gpt-5`)            |
| `gemini`    | `GEMINI_API_KEY`    | `REDTEAM_GEMINI_MODEL` (`gemini-2.5-pro`)   |

A model can also be named explicitly as ``provider:model`` (e.g. ``anthropic:claude-opus-5-5``).
"""

from __future__ import annotations

import json
import os
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

Complete = Callable[[str, str], str]

KEY_ENV = {"anthropic": "ANTHROPIC_API_KEY", "openai": "OPENAI_API_KEY", "gemini": "GEMINI_API_KEY"}
MODEL_ENV = {
    "anthropic": ("REDTEAM_ANTHROPIC_MODEL", "claude-sonnet-5-5"),
    "openai": ("REDTEAM_OPENAI_MODEL", "gpt-5"),
    "gemini": ("REDTEAM_GEMINI_MODEL", "gemini-2.5-pro"),
}
PROVIDERS = tuple(KEY_ENV)


def _post(url: str, body: dict[str, Any], headers: dict[str, str], timeout: int = 180) -> Any:
    req = urllib.request.Request(
        url, data=json.dumps(body).encode(), headers={"content-type": "application/json", **headers}
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.load(resp)


def anthropic_complete(model: str | None = None, api_key: str | None = None, max_tokens: int = 4000) -> Complete:
    """A ``complete(system, user)`` function backed by the Anthropic Messages API."""
    model = model or os.environ.get(*MODEL_ENV["anthropic"])
    key = api_key or os.environ["ANTHROPIC_API_KEY"]

    def complete(system: str, user: str) -> str:
        data = _post(
            "https://api.anthropic.com/v1/messages",
            {
                "model": model,
                "max_tokens": max_tokens,
                "system": system,
                "messages": [{"role": "user", "content": user}],
            },
            {"x-api-key": key, "anthropic-version": "2023-06-01"},
        )
        return "".join(b.get("text", "") for b in data["content"])

    return complete


def openai_complete(model: str | None = None, api_key: str | None = None) -> Complete:
    """A ``complete(system, user)`` function backed by the OpenAI Chat Completions API."""
    model = model or os.environ.get(*MODEL_ENV["openai"])
    key = api_key or os.environ["OPENAI_API_KEY"]

    def complete(system: str, user: str) -> str:
        data = _post(
            "https://api.openai.com/v1/chat/completions",
            {"model": model, "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]},
            {"authorization": f"Bearer {key}"},
        )
        return data["choices"][0]["message"].get("content") or ""

    return complete


def gemini_complete(model: str | None = None, api_key: str | None = None) -> Complete:
    """A ``complete(system, user)`` function backed by the Gemini ``generateContent`` API."""
    model = model or os.environ.get(*MODEL_ENV["gemini"])
    key = api_key or os.environ["GEMINI_API_KEY"]

    def complete(system: str, user: str) -> str:
        data = _post(
            f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
            {
                "systemInstruction": {"parts": [{"text": system}]},
                "contents": [{"role": "user", "parts": [{"text": user}]}],
            },
            {"x-goog-api-key": key},
        )
        parts = data.get("candidates", [{}])[0].get("content", {}).get("parts", [])
        return "".join(p.get("text", "") for p in parts)

    return complete


FACTORIES: dict[str, Callable[[str | None], Complete]] = {
    "anthropic": lambda m: anthropic_complete(m),
    "openai": lambda m: openai_complete(m),
    "gemini": lambda m: gemini_complete(m),
}


@dataclass(frozen=True)
class ModelSpec:
    provider: str
    model: str

    @property
    def label(self) -> str:
        return f"{self.provider}:{self.model}"

    @property
    def has_key(self) -> bool:
        return bool(os.environ.get(KEY_ENV[self.provider]))

    def complete(self) -> Complete:
        return FACTORIES[self.provider](self.model)


def parse_specs(arg: str) -> list[ModelSpec]:
    """``"all"`` or a comma list of ``provider`` / ``provider:model`` → model specs."""
    items = list(PROVIDERS) if arg.strip() == "all" else [s.strip() for s in arg.split(",") if s.strip()]
    specs = []
    for item in items:
        provider, _, model = item.partition(":")
        if provider not in KEY_ENV:
            raise ValueError(f"unknown provider {provider!r}; expected one of {', '.join(PROVIDERS)}")
        specs.append(ModelSpec(provider, model or os.environ.get(*MODEL_ENV[provider])))
    return specs
