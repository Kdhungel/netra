"""Minimal Ollama client (standard library only).

Ollama exposes a simple local HTTP API (default http://localhost:11434). We use
``urllib`` so Netra needs no extra pip packages for the AI features — install
Ollama, ``ollama pull llama3.2``, and you are ready.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass

DEFAULT_HOST = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
DEFAULT_MODEL = os.environ.get("NETRA_MODEL", "llama3.2")


class OllamaError(RuntimeError):
    """Raised when the local Ollama server cannot be reached or errors."""


@dataclass
class OllamaClient:
    host: str = DEFAULT_HOST
    model: str = DEFAULT_MODEL
    timeout: int = 120

    # -- connectivity -----------------------------------------------------
    def is_available(self) -> bool:
        try:
            self._get("/api/tags")
            return True
        except OllamaError:
            return False

    def list_models(self) -> list[str]:
        data = self._get("/api/tags")
        return [m.get("name", "") for m in data.get("models", [])]

    def pick_model(self, preferred: str | None = None) -> str:
        """Return an installed model, preferring *preferred* then the configured
        default, then whatever is actually pulled locally."""
        try:
            models = self.list_models()
        except OllamaError:
            return preferred or self.model
        for candidate in (preferred, self.model):
            if candidate and candidate in models:
                return candidate
        return models[0] if models else (preferred or self.model)

    # -- generation -------------------------------------------------------
    def chat(self, messages: list[dict], model: str | None = None, temperature: float = 0.7,
             timeout: int | None = None) -> str:
        """Send a chat completion. ``messages`` = [{"role", "content"}, ...].
        ``timeout`` overrides the client default for this one call."""
        payload = {
            "model": model or self.model,
            "messages": messages,
            "stream": False,
            "options": {"temperature": temperature},
        }
        data = self._post("/api/chat", payload, timeout=timeout)
        return (data.get("message") or {}).get("content", "").strip()

    def generate(self, prompt: str, system: str | None = None, model: str | None = None,
                 temperature: float = 0.7, timeout: int | None = None) -> str:
        """Convenience single-turn helper built on :meth:`chat`. ``timeout``
        overrides the client default for this one call (used by the judge)."""
        messages: list[dict] = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        return self.chat(messages, model=model, temperature=temperature, timeout=timeout)

    # -- transport --------------------------------------------------------
    def _get(self, path: str, timeout: int | None = None) -> dict:
        return self._request("GET", path, None, timeout=timeout)

    def _post(self, path: str, payload: dict, timeout: int | None = None) -> dict:
        return self._request("POST", path, payload, timeout=timeout)

    def _request(self, method: str, path: str, payload: dict | None,
                 timeout: int | None = None) -> dict:
        url = self.host.rstrip("/") + path
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(
                    req, timeout=self.timeout if timeout is None else timeout) as resp:
                return json.loads(resp.read().decode())
        except urllib.error.URLError as exc:
            raise OllamaError(
                f"Could not reach Ollama at {self.host}. Is it running? "
                f"(install from https://ollama.com, then `ollama serve`). [{exc}]"
            ) from exc
        except (json.JSONDecodeError, OSError) as exc:
            raise OllamaError(f"Unexpected response from Ollama: {exc}") from exc
