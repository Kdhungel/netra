"""Offline AI security tutor, powered by a local Ollama model.

Used by Learn mode to go beyond the static lesson text: ask follow-up
questions, request a deeper dive, or have a red-team result explained. Falls
back gracefully when Ollama is not running so the rest of Nethra still works.
"""

from __future__ import annotations

from .ollama_client import OllamaClient, OllamaError

_SYSTEM = (
    "You are a concise, accurate cybersecurity instructor embedded in an "
    "educational pentesting toolkit called Nethra. The user is a security "
    "student refreshing their knowledge. Explain clearly, prefer concrete "
    "examples, and always include how an attack is detected and defended "
    "against. Keep answers focused and under ~250 words unless asked for more. "
    "This is for authorized, lab-only learning."
)


def available(client: OllamaClient | None = None) -> bool:
    return (client or OllamaClient()).is_available()


def ask(question: str, context: str = "", client: OllamaClient | None = None) -> str:
    """Answer a security question. Raises OllamaError if the server is down."""
    client = client or OllamaClient()
    prompt = f"Context:\n{context}\n\nQuestion: {question}" if context else question
    return client.generate(prompt, system=_SYSTEM, model=client.pick_model())


def explain_lesson(lesson, client: OllamaClient | None = None) -> str:
    """Produce a richer, example-driven explanation of a Learn-mode lesson."""
    client = client or OllamaClient()
    prompt = (
        f"Give me a deeper, example-driven explanation of '{lesson.title}'. "
        f"Here is the short version I already have:\n\n"
        f"What: {lesson.what}\nHow: {lesson.how}\n"
        f"Detect: {lesson.detect}\nDefend: {lesson.defend}\n\n"
        "Add a concrete walkthrough and one thing students usually get wrong."
    )
    return client.generate(prompt, system=_SYSTEM, model=client.pick_model())


__all__ = ["available", "ask", "explain_lesson", "OllamaError"]
