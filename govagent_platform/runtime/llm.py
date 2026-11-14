"""Router construction.

``PLATFORM_LLM_PROVIDER`` selects the model client:

``scripted`` (default)  deterministic client for tests and demos, no network
``ollama``              ``OLLAMA_BASE_URL`` / ``OLLAMA_MODEL``
``openai``              ``OPENAI_API_KEY`` (+ ``OPENAI_BASE_URL``, ``PLATFORM_LLM_MODEL``)
``azure_openai``        ``AZURE_OPENAI_API_KEY``, ``AZURE_OPENAI_ENDPOINT``, ``PLATFORM_LLM_MODEL``
                        (the deployment name), optional ``AZURE_OPENAI_API_VERSION``
``anthropic``           ``ANTHROPIC_API_KEY``, ``PLATFORM_LLM_MODEL``

Credentials come from the environment only. The cloud clients need the matching
``govagent[openai]`` or ``govagent[anthropic]`` extra, which the image installs.
"""

from __future__ import annotations

import json
import os

from govagent.llm.base import BaseLLMClient, LLMRequest, LLMResponse
from govagent.llm.router import PolicyBasedRouter, RouterConfig, RoutingMode

from govagent_platform.config import SettingsError

_MARKER = "[[govagent-script]]"
_END = "[[/govagent-script]]"

PROVIDERS = ("scripted", "ollama", "openai", "azure_openai", "anthropic")


class ScriptedLLMClient(BaseLLMClient):
    """Returns one scripted tool call, then a completion, so the loop stays short."""

    def __init__(self, config: dict | None = None):
        super().__init__(config or {})
        self.calls = 0

    async def generate(self, request: LLMRequest) -> LLMResponse:
        self.calls += 1
        payload: dict = {}
        if _MARKER in request.prompt and _END in request.prompt:
            raw = request.prompt.split(_MARKER, 1)[1].split(_END, 1)[0]
            payload = json.loads(raw)
        if self.calls == 1 and payload.get("tool"):
            tokens = int(payload.get("tokens") or 10)
            return LLMResponse(
                text=str(payload.get("thought") or "proceed"),
                tool_calls=[{"name": payload["tool"], "args": payload.get("args") or {}}],
                raw_usage={"total_tokens": tokens},
                model_name="scripted",
            )
        return LLMResponse(
            text="complete",
            tool_calls=[],
            raw_usage={"total_tokens": 1},
            model_name="scripted",
        )


def _require(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise SettingsError(f"{name} is required for PLATFORM_LLM_PROVIDER={os.environ.get('PLATFORM_LLM_PROVIDER')}")
    return value


def build_client(provider: str, default_name: str) -> tuple[str, BaseLLMClient]:
    """Return ``(router key, client)`` for a provider name."""

    model = os.environ.get("PLATFORM_LLM_MODEL", "").strip()
    if provider == "ollama":
        from govagent.llm.ollama import OllamaClient

        return default_name or "local_ollama", OllamaClient(
            {
                "base_url": os.environ.get("OLLAMA_BASE_URL", "http://127.0.0.1:11434"),
                "model": os.environ.get("OLLAMA_MODEL", "llama3"),
            }
        )
    if provider == "openai":
        from govagent.llm.openai_client import OpenAIClient

        config = {"api_key": _require("OPENAI_API_KEY")}
        if os.environ.get("OPENAI_BASE_URL"):
            config["base_url"] = os.environ["OPENAI_BASE_URL"]
        if model:
            config["model"] = model
        return "openai", OpenAIClient(config)
    if provider == "azure_openai":
        from govagent.llm.openai_client import AzureOpenAIClient

        config = {
            "api_key": _require("AZURE_OPENAI_API_KEY"),
            "azure_endpoint": _require("AZURE_OPENAI_ENDPOINT"),
            "model": model or _require("PLATFORM_LLM_MODEL"),
        }
        if os.environ.get("AZURE_OPENAI_API_VERSION"):
            config["api_version"] = os.environ["AZURE_OPENAI_API_VERSION"]
        return "azure_openai", AzureOpenAIClient(config)
    if provider == "anthropic":
        from govagent.llm.anthropic_client import AnthropicClient

        config = {"api_key": _require("ANTHROPIC_API_KEY")}
        if model:
            config["model"] = model
        return "anthropic", AnthropicClient(config)
    if provider == "scripted":
        return "scripted", ScriptedLLMClient({})
    raise SettingsError(f"PLATFORM_LLM_PROVIDER must be one of {', '.join(PROVIDERS)}")


def build_router(policy) -> PolicyBasedRouter:
    provider = os.environ.get("PLATFORM_LLM_PROVIDER", "scripted").strip().lower() or "scripted"
    name, client = build_client(provider, getattr(policy, "default_provider", None) or "")
    raw_mode = getattr(policy, "routing_mode", "LOCAL_ONLY")
    try:
        routing_mode = RoutingMode(raw_mode)
    except ValueError:
        routing_mode = RoutingMode.LOCAL_ONLY
    return PolicyBasedRouter(
        clients={name: client},
        config=RouterConfig(routing_mode=routing_mode, default_provider=name),
    )
