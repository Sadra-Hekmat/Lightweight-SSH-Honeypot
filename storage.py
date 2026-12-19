"""Append-only JSONL log with automatic daily rotation (FR-2)."""

import json
import os
from datetime import datetime, timezone


class AttemptLog:
    def __init__(self, log_dir: str):
        self.log_dir = log_dir
        os.makedirs(log_dir, exist_ok=True)
        self._day = None
        self._fh = None

    def path_for(self, day: str) -> str:
        return os.path.join(self.log_dir, f"attempts_{day}.json")

    def write(self, entry: dict, now: datetime | None = None):
        now = now or datetime.now(timezone.utc)
        day = now.strftime("%Y-%m-%d")
        if day != self._day:  # new day -> new file (fixes never-rotating log)
            self.close()
            self._fh = open(self.path_for(day), "a", buffering=1, encoding="utf-8")
            self._day = day
        entry.setdefault("timestamp", now.isoformat())
        self._fh.write(json.dumps(entry, ensure_ascii=True) + "\n")

    def close(self):
        if self._fh:
            self._fh.close()
            self._fh = None
