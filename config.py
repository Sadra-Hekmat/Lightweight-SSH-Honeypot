"""Configuration loader. Paths resolve relative to this file, not the CWD.

Secrets can come from the environment so they never need to live in git:
  ABUSEIPDB_API_KEY, ALERT_WEBHOOK_URL, HONEYPOT_PORT, HONEYPOT_CONFIG
"""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def _abs(p: str) -> str:
    path = Path(p)
    return str(path if path.is_absolute() else BASE_DIR / path)


def load_config(path: str | None = None) -> dict:
    import yaml  # imported lazily so pure-logic modules stay dependency-free

    path = path or os.environ.get("HONEYPOT_CONFIG") or str(BASE_DIR / "config.yaml")
    with open(path) as f:
        cfg = yaml.safe_load(f) or {}

    cfg.setdefault("server", {})
    cfg.setdefault("logging", {})
    cfg.setdefault("geo_enrichment", {})
    cfg.setdefault("alerting", {}).setdefault("channels", {})
    cfg.setdefault("reporting", {})
    cfg.setdefault("security", {})
    cfg.setdefault("fake_shell", {})

    env = os.environ
    if env.get("HONEYPOT_PORT"):
        cfg["server"]["port"] = int(env["HONEYPOT_PORT"])
    if env.get("ABUSEIPDB_API_KEY"):
        cfg["geo_enrichment"]["abuseipdb_api_key"] = env["ABUSEIPDB_API_KEY"]
    if env.get("ALERT_WEBHOOK_URL"):
        cfg["alerting"]["channels"]["webhook_url"] = env["ALERT_WEBHOOK_URL"]

    cfg["server"]["host_key"] = _abs(cfg["server"].get("host_key", "keys/server.key"))
    cfg["logging"]["log_dir"] = _abs(cfg["logging"].get("log_dir", "logs/"))
    cfg["reporting"]["output_dir"] = _abs(cfg["reporting"].get("output_dir", "reports/"))
    return cfg
