#!/usr/bin/env python3
"""Local OpenAI-compatible proxy for the model relay used by the factory seats.

Listens on 127.0.0.1:18080 and forwards every request under /v1 to the relay URL
in AITESTBED_RELAY_URL, adding the relay's credentials from the environment.
Every response's token usage is appended to USAGE_LOG (JSON lines) so the run's
model cost can be reported without storing any prompt or completion text.
"""
import asyncio
import json
import logging
import os
import ssl
import sys
import time

from aiohttp import ClientSession, ClientTimeout, TCPConnector, web

RELAY = os.environ["AITESTBED_RELAY_URL"].rstrip("/")
RELAY_HEADERS = {
    "Authorization": f"Bearer {os.environ['AITESTBED_API_KEY']}",
    "X-Relay-Token": os.environ["AITESTBED_RELAY_TOKEN"],
}
USAGE_LOG = os.environ.get("USAGE_LOG", "/tmp/relay_usage.jsonl")
SSL_CTX = ssl._create_unverified_context()
TIMEOUT = ClientTimeout(total=3600, sock_connect=30, sock_read=3600)


def log_usage(model: str, usage: dict, streamed: bool) -> None:
    if not isinstance(usage, dict) or not usage:
        return
    prompt = usage.get("prompt_tokens") or 0
    completion = usage.get("completion_tokens") or 0
    total = usage.get("total_tokens") or (prompt + completion)
    prompt_details = usage.get("prompt_tokens_details") or {}
    cached = prompt_details.get("cached_tokens") or 0
    entry = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "model": model,
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "total_tokens": total,
        "cached_tokens": cached,
        "streamed": streamed,
    }
    with open(USAGE_LOG, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")


async def forward(request: web.Request) -> web.StreamResponse:
    url = f"{RELAY}{request.path}" + (f"?{request.query_string}" if request.query_string else "")
    raw = await request.read()
    try:
        payload = json.loads(raw.decode("utf-8"))
    except Exception:
        payload = None
    if isinstance(payload, dict) and payload.get("stream"):
        opts = payload.setdefault("stream_options", {})
        if isinstance(opts, dict):
            opts.setdefault("include_usage", True)
        raw = json.dumps(payload).encode("utf-8")
    headers = dict(RELAY_HEADERS)
    headers["Content-Type"] = "application/json"
    session: ClientSession = request.app["session"]
    model = payload.get("model", "") if isinstance(payload, dict) else ""
    stream_flag = bool(isinstance(payload, dict) and payload.get("stream"))
    caps = ""
    if isinstance(payload, dict):
        for key in ("max_tokens", "max_completion_tokens", "max_output_tokens", "reasoning_effort", "thinking"):
            if key in payload:
                caps += f" {key}={str(payload[key])[:60]}"
    logging.getLogger("relay").info("request %s %s model=%s stream=%s%s", request.method, request.path, model, stream_flag, caps)
    try:
        async with session.request(request.method, url, data=raw, headers=headers) as resp:
            logging.getLogger("relay").info("response status=%s model=%s", resp.status, model)
            ctype = resp.headers.get("Content-Type", "application/json")
            out = web.StreamResponse(status=resp.status, headers={"Content-Type": ctype})
            await out.prepare(request)
            buf = b""
            streamed = bool(isinstance(payload, dict) and payload.get("stream"))
            async for chunk in resp.content.iter_any():
                await out.write(chunk)
                if "text/event-stream" not in ctype:
                    buf += chunk
                    continue
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    line = line.strip()
                    if not line.startswith(b"data:"):
                        continue
                    data = line[5:].strip()
                    if data == b"[DONE]":
                        continue
                    try:
                        obj = json.loads(data)
                    except Exception:
                        continue
                    usage = obj.get("usage")
                    if isinstance(usage, dict):
                        log_usage(obj.get("model") or model, usage, True)
            await out.write_eof()
            if "text/event-stream" not in ctype and buf:
                try:
                    obj = json.loads(buf)
                    if isinstance(obj, dict) and isinstance(obj.get("usage"), dict):
                        log_usage(obj.get("model") or model, obj["usage"], streamed)
                except Exception:
                    pass
            return out
    except Exception as exc:  # relay failure surfaces as JSON error to OpenCode
        logging.getLogger("relay").warning("relay error for model=%s: %r", model, exc)
        return web.json_response(
            {"error": {"message": f"relay proxy error: {exc}", "type": "proxy_error"}}, status=502
        )


async def models(request: web.Request) -> web.Response:
    session: ClientSession = request.app["session"]
    async with session.get(f"{RELAY}/v1/models", headers=RELAY_HEADERS) as resp:
        return web.Response(status=resp.status, body=await resp.read(), content_type="application/json")


async def health(_: web.Request) -> web.Response:
    return web.json_response({"ok": True})


async def make_app() -> web.Application:
    app = web.Application(client_max_size=64 * 1024 * 1024)
    app["session"] = ClientSession(connector=TCPConnector(ssl=SSL_CTX, limit=100), timeout=TIMEOUT)
    app.router.add_get("/health", health)
    app.router.add_get("/v1/models", models)
    app.router.add_route("*", "/v1/{tail:.*}", forward)

    async def cleanup(a):
        await a["session"].close()

    app.on_cleanup.append(cleanup)
    return app


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18080
    web.run_app(make_app(), host="127.0.0.1", port=port, print=None)
