"""Nethra web app — a browser front-end that looks and works like the TUI.

Thin FastAPI server over the *same* engine: each action runs the matching
``nethra`` CLI command as a subprocess and streams its output to the browser
over Server-Sent Events. No logic is duplicated — the terminal and the app run
the identical commands.
"""
