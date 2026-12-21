#!/usr/bin/env python3
"""Start the three Band seats of the factory.

Each seat is a BAND agent (its own Band identity and API key) running the OpenCode
harness through the official Band SDK's OpencodeAdapter. The seat's standing
instructions are read from mandates/<seat>.md. The process stays online until it
is stopped; every room message that mentions a seat starts a turn on that seat.
"""
from __future__ import annotations

import asyncio
import logging
import os
import pathlib
import sys

from band import Agent
from band.adapters import OpencodeAdapter, OpencodeAdapterConfig

ROOT = pathlib.Path(__file__).resolve().parent.parent

SEATS = [
    {
        "name": "Coordinator",
        "mandate": "coordinator.md",
        "agent_id": os.environ.get("BAND_COORDINATOR_AGENT_ID", "ffc24e99-e9dd-4b30-b37d-5ce6959fb1e8"),
        "key_env": "BAND_COORDINATOR_API_KEY",
        "model": os.environ.get("COORDINATOR_MODEL", "claude-sonnet-5-5"),
    },
    {
        "name": "Implementer",
        "mandate": "implementer.md",
        "agent_id": os.environ.get("BAND_IMPLEMENTER_AGENT_ID", "ff7698c3-dbea-43f0-8676-a26bd37a47f8"),
        "key_env": "BAND_IMPLEMENTER_API_KEY",
        "model": os.environ.get("IMPLEMENTER_MODEL", "claude-sonnet-5-5"),
    },
    {
        "name": "Reviewer",
        "mandate": "reviewer.md",
        "agent_id": os.environ.get("BAND_REVIEWER_AGENT_ID", "ca7a7464-4104-4366-bfc3-51f87a0752b1"),
        "key_env": "BAND_REVIEWER_API_KEY",
        "model": os.environ.get("REVIEWER_MODEL", "claude-sonnet-5-5"),
    },
]


def build_agent(seat: dict) -> Agent:
    mandate = (ROOT / "mandates" / seat["mandate"]).read_text(encoding="utf-8")
    config = OpencodeAdapterConfig(
        base_url=os.environ.get("OPENCODE_BASE_URL", "http://127.0.0.1:4096"),
        directory=str(ROOT),
        provider_id="relay",
        model_id=seat["model"],
        custom_section=mandate,
        include_base_instructions=True,
        approval_mode="auto_accept",
        question_mode="auto_reject",
        turn_timeout_s=float(os.environ.get("TURN_TIMEOUT_S", "7200")),
        session_title_prefix=f"{seat['name']}",
    )
    adapter = OpencodeAdapter(config=config)
    return Agent.create(
        adapter=adapter,
        agent_id=seat["agent_id"],
        api_key=os.environ[seat["key_env"]],
    )


async def run_seat(seat: dict) -> None:
    logging.getLogger("seats").info("starting seat %s (model %s)", seat["name"], seat["model"])
    agent = build_agent(seat)
    await agent.run()


async def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stdout,
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    logging.getLogger("band.client.streaming.client").setLevel(logging.ERROR)
    tasks = [asyncio.create_task(run_seat(seat), name=seat["name"]) for seat in SEATS]
    done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_EXCEPTION)
    for task in done:
        exc = task.exception()
        if exc:
            logging.getLogger("seats").error("seat %s stopped: %r", task.get_name(), exc)
    for task in pending:
        task.cancel()
    await asyncio.gather(*pending, return_exceptions=True)


if __name__ == "__main__":
    asyncio.run(main())
