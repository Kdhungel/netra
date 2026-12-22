"""AI layer: a local Ollama client, the LLM red-team engine, and the judge.

Everything here talks to a local Ollama server over plain HTTP. No cloud, no
API keys, no token cost — Ollama gives you a free local model to red-team and a
free judge to score the probes the attacks can't check deterministically.
"""
