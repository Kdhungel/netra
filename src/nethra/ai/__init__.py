"""AI layer: a local Ollama client, the LLM red-team engine, and the tutor.

Everything here talks to a local Ollama server over plain HTTP. No cloud, no
API keys, no token cost — Ollama is both the free 'brain' for the tutor and a
free local target you can safely attack with the red-team module.
"""
