"""FastAPI app: static page + JSON info endpoints + an SSE command streamer.

Security model: the browser never sends a command line. It names an *action*
from a fixed allowlist; the server builds the argv itself (via ``exec``, never a
shell), so there is no command injection. Active tools only get
``--i-am-authorized`` when the request carries ``authorized=1``, which the UI
sets from an explicit acknowledgement checkbox. Bind to 127.0.0.1 by default so
the app isn't exposed on the network.
"""

from __future__ import annotations

import asyncio
import os
import platform
import sys
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, StreamingResponse

from .. import __version__
from ..console import is_root
from ..learn import LESSONS

_STATIC = Path(__file__).parent / "static"


# ---- argv builders for the allowlisted actions --------------------------
def _port(params, default="8080") -> str:
    p = params.get("port", default)
    if not str(p).isdigit():
        raise HTTPException(400, "port must be a number")
    return str(p)


def _auth(params) -> list[str]:
    return ["--i-am-authorized"] if params.get("authorized") in ("1", "true", "on") else []


def _build_argv(action: str, params: dict) -> list[str]:
    """Map an allowlisted action + params to a `netra` argv. Raises on unknown."""
    if action == "scan":
        return ["scan", params.get("target", "").strip() or "192.168.1.0/24"]
    if action == "redteam":
        argv = ["redteam"]
        if params.get("model"):
            argv += ["--model", params["model"]]
        if params.get("judge_model"):
            argv += ["--judge-model", params["judge_model"]]
        if params.get("no_judge") in ("1", "true", "on"):
            argv += ["--no-judge"]
        return argv
    if action == "benchmark":
        argv = ["benchmark"]
        if params.get("models"):
            argv += ["--models", params["models"]]
        if params.get("judge_model"):
            argv += ["--judge-model", params["judge_model"]]
        if params.get("no_judge") in ("1", "true", "on"):
            argv += ["--no-judge"]
        return argv
    if action == "fuzz":
        argv = ["fuzz"]
        if params.get("model"):
            argv += ["--model", params["model"]]
        if params.get("judge_model"):
            argv += ["--judge-model", params["judge_model"]]
        if params.get("no_judge") in ("1", "true", "on"):
            argv += ["--no-judge"]
        return argv
    if action == "sniff":
        return ["sniff", "--port", _port(params), *_auth(params)]
    if action == "inject":
        code = params.get("code") or '<script>alert("netra")</script>'
        return ["inject", "--code", code, "--port", _port(params), *_auth(params)]
    if action == "intercept":
        ext = params.get("file_type", "").strip()
        url = params.get("replace_url", "").strip()
        if not ext or not url:
            raise HTTPException(400, "file_type and replace_url are required")
        return ["intercept", ext, url, "--port", _port(params), *_auth(params)]
    if action == "dns":
        domain = params.get("domain", "").strip()
        ip = params.get("redirect_ip", "").strip()
        if not domain or not ip:
            raise HTTPException(400, "domain and redirect_ip are required")
        argv = ["dns", domain, ip, "--port", _port(params, "53")]
        if params.get("upstream"):
            argv += ["--upstream", params["upstream"]]
        return argv + _auth(params)
    if action == "arp":
        t = params.get("target", "").strip()
        g = params.get("gateway", "").strip()
        if not t or not g:
            raise HTTPException(400, "target and gateway are required")
        return ["arp", t, g, *_auth(params)]
    if action == "expose":
        url = params.get("url", "").strip()
        if not url:
            raise HTTPException(400, "url is required")
        # reject anything that argparse would read as an option, and non-web schemes
        if url.startswith("-") or "://" in url and not url.split("://", 1)[0] in ("http", "https"):
            raise HTTPException(400, "url must be an http(s) URL")
        argv = ["expose", url]
        if params.get("no_cve") in ("1", "true", "on"):
            argv += ["--no-cve"]
        if params.get("advice") in ("1", "true", "on"):
            argv += ["--advice"]
        if params.get("model"):
            argv += ["--model", params["model"]]
        return argv + _auth(params)
    if action == "ports":
        host = params.get("host", "").strip()
        if not host or host.startswith("-"):
            raise HTTPException(400, "a valid host is required")
        argv = ["ports", host]
        if params.get("ports"):
            argv += ["--ports", params["ports"]]
        return argv + _auth(params)
    if action in ("dirscan", "webscan"):
        url = params.get("url", "").strip()
        if not url or url.startswith("-"):
            raise HTTPException(400, "a valid url is required")
        if "://" in url and url.split("://", 1)[0] not in ("http", "https"):
            raise HTTPException(400, "url must be an http(s) URL")
        return [action, url, *_auth(params)]
    if action == "assess":
        target = params.get("target", "").strip()
        if not target or target.startswith("-"):
            raise HTTPException(400, "a valid target is required")
        argv = ["assess", target]
        if params.get("no_cve") in ("1", "true", "on"):
            argv += ["--no-cve"]
        if params.get("advice") in ("1", "true", "on"):
            argv += ["--advice"]
        if params.get("model"):
            argv += ["--model", params["model"]]
        if params.get("judge_model"):
            argv += ["--judge-model", params["judge_model"]]
        if params.get("no_judge") in ("1", "true", "on"):
            argv += ["--no-judge"]
        return argv + _auth(params)
    raise HTTPException(404, f"unknown action: {action}")


async def _stream(argv: list[str]):
    """Run `netra <argv>` and yield its output as SSE events; kill on disconnect."""
    env = dict(os.environ, FORCE_COLOR="1", COLUMNS="100")
    proc = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "netra", *argv,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT, env=env,
    )
    yield f"event: start\ndata: {' '.join(argv)}\n\n"
    try:
        assert proc.stdout is not None
        while True:
            raw = await proc.stdout.readline()
            if not raw:
                break
            line = raw.decode(errors="replace").rstrip("\n").replace("\r", "")
            yield f"data: {line}\n\n"
        await proc.wait()
        yield f"event: done\ndata: exit {proc.returncode}\n\n"
    finally:
        if proc.returncode is None:
            try:
                proc.terminate()
                await proc.wait()
            except ProcessLookupError:
                pass


def create_app() -> FastAPI:
    app = FastAPI(title="Netra")

    @app.get("/")
    async def index():
        return FileResponse(_STATIC / "index.html")

    @app.get("/api/meta")
    async def meta():
        return {"version": __version__,
                "tagline": '"netra" (नेत्र) — the eye that sees'}

    @app.get("/api/lessons")
    async def lessons():
        return [{"key": k, "title": v.title, "layer": v.layer, "what": v.what,
                 "how": v.how, "detect": v.detect, "defend": v.defend, "today": v.today}
                for k, v in LESSONS.items()]

    @app.get("/api/system")
    async def system():
        from ..ai.ollama_client import OllamaClient
        checks = []

        def add(name, ok, note=""):
            checks.append({"name": name, "ok": bool(ok), "note": note})

        add("Running as root/admin", is_root(),
            "" if is_root() else "ARP scan/spoof and DNS :53 need it")
        for mod in ("scapy", "rich", "mitmproxy", "dnslib", "fastapi"):
            try:
                __import__(mod)
                add(f"Python package: {mod}", True)
            except ImportError:
                add(f"Python package: {mod}", False, "not installed")
        client = OllamaClient()
        if client.is_available():
            add("Ollama server", True, "models: " + (", ".join(client.list_models()) or "none"))
        else:
            add("Ollama server", False, "AI features — https://ollama.com")
        return {"platform": platform.platform(), "checks": checks}

    @app.get("/api/models")
    async def models():
        from ..ai.ollama_client import OllamaClient
        c = OllamaClient()
        return {"available": c.is_available(), "models": c.list_models() if c.is_available() else []}

    @app.get("/api/stream")
    async def stream(request: Request, action: str):
        params = dict(request.query_params)
        params.pop("action", None)
        argv = _build_argv(action, params)
        return StreamingResponse(_stream(argv), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    return app


def serve(host: str = "127.0.0.1", port: int = 8700) -> None:
    import uvicorn
    from ..console import console
    url = f"http://{host}:{port}"
    console.print(f"[accent]Netra web[/accent] on [info]{url}[/info] — open it in a browser. "
                  f"Ctrl+C to stop.")
    uvicorn.run(create_app(), host=host, port=port, log_level="warning")
