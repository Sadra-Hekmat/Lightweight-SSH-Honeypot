"""Daily report scheduler (FR-4.1).

The report runs in a *subprocess*: PDF rendering is CPU/RAM heavy and
synchronous, and previously ran inside the honeypot's event loop, freezing the
server (and risking the container's memory cap) while it ran.
"""

import asyncio
import logging
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

logger = logging.getLogger("scheduler")
REPORTER = str(Path(__file__).resolve().parent / "reporter.py")


def next_run_after(now: datetime, hhmm: str) -> datetime:
    h, m = map(int, hhmm.split(":"))
    run = now.replace(hour=h, minute=m, second=0, microsecond=0)
    if run <= now:
        run += timedelta(days=1)   # was replace(day=day+1): crashed at month end
    return run


async def run_report(timeout: int = 600):
    proc = await asyncio.create_subprocess_exec(sys.executable, REPORTER)
    try:
        rc = await asyncio.wait_for(proc.wait(), timeout)
        if rc != 0:
            logger.error("Report process exited with code %s", rc)
    except asyncio.TimeoutError:
        proc.kill()
        logger.error("Report generation timed out; killed")


async def scheduler_loop(schedule: str = "00:00"):
    logger.info("Scheduler started — daily report at %s UTC (covers the previous day)", schedule)
    while True:
        now = datetime.now(timezone.utc)
        nxt = next_run_after(now, schedule)
        logger.info("Next report at %s", nxt.isoformat())
        await asyncio.sleep((nxt - now).total_seconds())
        try:
            await run_report()
        except Exception as e:
            logger.error("Report generation failed: %s", e)
