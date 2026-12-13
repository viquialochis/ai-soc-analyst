"""Pluggable LLM backend - runs for free by default.

Choose a provider with the LLM_PROVIDER environment variable:

  mock      (default) deterministic and offline. Zero cost, used by tests and CI.
  ollama    local open-source models through http://localhost:11434 (free).
  anthropic Claude through the official SDK (`pip install anthropic`,
            then `ant auth login` or set ANTHROPIC_API_KEY).

Override the model with LLM_MODEL.
"""
from __future__ import annotations

import json
import os
import urllib.request
from dataclasses import dataclass
from typing import Callable, Optional

DEFAULT_MODELS = {"mock": "mock", "ollama": "llama3.2", "anthropic": "claude-opus-5-5"}
# Models that accept server-side refusal fallbacks.
_FALLBACK_MODELS = {"claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-5",
                    "claude-fable-5-1", "claude-fable-5-2"}

MockFn = Callable[[str, str], str]


class LLMError(RuntimeError):
    pass


@dataclass
class LLM:
    provider: str = ""
    model: str = ""
    mock_fn: Optional[MockFn] = None

    def __post_init__(self) -> None:
        self.provider = (self.provider or os.getenv("LLM_PROVIDER", "mock")).lower()
        if self.provider not in DEFAULT_MODELS:
            raise LLMError(f"Unknown LLM_PROVIDER '{self.provider}'. Use: {', '.join(DEFAULT_MODELS)}")
        self.model = self.model or os.getenv("LLM_MODEL") or DEFAULT_MODELS[self.provider]

    def complete(self, prompt: str, system: str = "") -> str:
        if self.provider == "mock":
            return (self.mock_fn or default_mock)(system, prompt)
        if self.provider == "ollama":
            return self._ollama(prompt, system)
        return self._anthropic(prompt, system)

    # -- providers -----------------------------------------------------------
    def _ollama(self, prompt: str, system: str) -> str:
        host = os.getenv("OLLAMA_HOST", "http://localhost:11434").rstrip("/")
        body = json.dumps({"model": self.model, "prompt": prompt,
                           "system": system, "stream": False}).encode()
        req = urllib.request.Request(f"{host}/api/generate", data=body,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=600) as resp:
                return json.loads(resp.read())["response"]
        except OSError as exc:
            raise LLMError(f"Ollama not reachable at {host}: {exc}. Run `ollama serve`.") from exc

    def _anthropic(self, prompt: str, system: str) -> str:
        try:
            import anthropic
        except ImportError as exc:
            raise LLMError("Install the SDK first: pip install anthropic") from exc
        client = anthropic.Anthropic()
        kwargs = {"model": self.model, "max_tokens": 16000,
                  "messages": [{"role": "user", "content": prompt}]}
        if system:
            kwargs["system"] = system
        if self.model in _FALLBACK_MODELS:
            # If the model declines, the API retries on a fallback model in the same call.
            response = client.beta.messages.create(
                betas=["server-side-fallback-2026-07-01"], fallbacks="default", **kwargs)
        else:
            response = client.messages.create(**kwargs)
        if response.stop_reason == "refusal":
            raise LLMError("The model declined this request.")
        return "".join(b.text for b in response.content if b.type == "text")


def default_mock(system: str, prompt: str) -> str:
    """Tiny deterministic stand-in so every project runs with no model at all."""
    snippet = " ".join(prompt.split())[:160]
    return f"[mock answer] {snippet}"
