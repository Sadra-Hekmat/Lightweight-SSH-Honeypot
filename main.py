"""Entry point — honeypot + scheduler, with clean SIGTERM/SIGINT shutdown."""

import asyncio
import logging
import signal

from config import load_config

CFG = load_config()
logging.basicConfig(
    level=getattr(logging, CFG["logging"].get("log_level", "INFO")),
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)

from honeypot import start_honeypot  # noqa: E402  (after logging is configured)
from scheduler import scheduler_loop  # noqa: E402


async def main():
    tasks = [asyncio.create_task(start_honeypot())]
    if CFG["reporting"].get("enabled", True):
        tasks.append(asyncio.create_task(scheduler_loop(CFG["reporting"].get("schedule", "00:00"))))

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, lambda: [t.cancel() for t in tasks])
    results = await asyncio.gather(*tasks, return_exceptions=True)
    errors = [r for r in results if isinstance(r, Exception)]
    for e in errors:
        logging.getLogger("main").error("Fatal: %r", e)
    if errors:
        raise SystemExit(1)   # e.g. port in use / bad key: don't die silently


if __name__ == "__main__":
    asyncio.run(main())
