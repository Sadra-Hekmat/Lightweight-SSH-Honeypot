"""Real-time alerting (FR-5). Webhook (Slack/Discord-compatible) + log."""

import logging
from datetime import datetime, timezone

import aiohttp

logger = logging.getLogger("alerting")


class AlertManager:
    def __init__(self, config: dict):
        self.enabled = config.get("enabled", False)
        self.webhook_url = (config.get("channels") or {}).get("webhook_url", "")
        self.include_password = config.get("include_password", False)
        self._session: aiohttp.ClientSession | None = None

    async def send(self, ip: str, count: int, window: int, sample_creds: dict, geo: dict | None = None):
        if not self.enabled:
            return
        logger.warning("ALERT: %s made %d attempts in %ds", ip, count, window)
        if not self.webhook_url:
            return
        where = ", ".join(x for x in ((geo or {}).get("country"), (geo or {}).get("city")) if x) or "unknown"
        pw = sample_creds["password"] if self.include_password else "***"
        # Attacker-controlled strings: strip backticks/newlines so they can't break formatting.
        clean = lambda s: str(s).replace("`", "'").replace("\n", " ")[:64]
        text = (
            f":rotating_light: *SSH Honeypot alert*\n"
            f"IP `{ip}` ({where}) made *{count}* attempts in {window}s\n"
            f"Sample — user: `{clean(sample_creds['username'])}` pass: `{clean(pw)}`\n"
            f"Time: {datetime.now(timezone.utc).isoformat()}"
        )
        try:
            if self._session is None or self._session.closed:
                self._session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=5))
            # "text" = Slack, "content" = Discord
            async with self._session.post(self.webhook_url, json={"text": text, "content": text}) as resp:
                if resp.status >= 300:
                    logger.error("Webhook failed: HTTP %s", resp.status)
        except Exception as e:
            logger.error("Webhook error: %s", e)

    async def close(self):
        if self._session and not self._session.closed:
            await self._session.close()
