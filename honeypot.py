#!/usr/bin/env python3
"""
Lightweight SSH honeypot (FR-1, FR-2, FR-5, NFR-1..4).

Logs every password / public-key attempt. After `fake_shell.accept_after_attempts`
attempts from one IP it "lets the attacker in" to a pure-emulation shell
(fakeshell.py) and logs every command. Nothing is ever executed on the host.
"""

import asyncio
import logging
import os
import time
import uuid
from datetime import datetime, timezone

import asyncssh

import enrichment
from alerting import AlertManager
from config import load_config
from fakeshell import FakeShell
from storage import AttemptLog
from util import SlidingWindowAlert, TTLCounter

CFG = load_config()
S_CFG, A_CFG, SEC, FS = CFG["server"], CFG["alerting"], CFG["security"], CFG["fake_shell"]

logger = logging.getLogger("honeypot")
enrichment.configure(CFG["geo_enrichment"])

alert_mgr = AlertManager(A_CFG)
alert_rule = SlidingWindowAlert(A_CFG.get("threshold", 10), A_CFG.get("window_seconds", 60))
ip_attempts = TTLCounter(ttl=3600)           # drives accept-after-N
store = AttemptLog(CFG["logging"]["log_dir"])

MAX_CONN = SEC.get("max_connections", 500)
MAX_PER_IP = SEC.get("max_connections_per_ip", 10)
SESSION_LIMIT = SEC.get("session_max_seconds", 300)
MAX_CMDS = FS.get("max_commands", 100)

_active_total = 0
_active_by_ip: dict[str, int] = {}
_servers: dict[tuple, "HoneypotServer"] = {}   # peername -> server, for the shell handler


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class HoneypotServer(asyncssh.SSHServer):
    def connection_made(self, conn):
        global _active_total
        peer = conn.get_extra_info("peername") or ("unknown", 0)
        self._peer, self._ip = tuple(peer[:2]), peer[0]
        self._conn, self._counted = conn, False
        self.session_id = uuid.uuid4().hex[:12]
        self._t0, self._connect_time = time.monotonic(), _now()
        self._client_version = conn.get_extra_info("client_version", "unknown")
        self.attempts = 0
        self.authenticated_user = None

        if _active_total >= MAX_CONN or _active_by_ip.get(self._ip, 0) >= MAX_PER_IP:
            conn.abort()  # connection flood protection (NFR-2)
            return
        _active_total += 1
        _active_by_ip[self._ip] = _active_by_ip.get(self._ip, 0) + 1
        self._counted = True
        _servers[self._peer] = self
        # Start geo lookup now so it overlaps the SSH handshake.
        self._geo_task = asyncio.ensure_future(enrichment.enrich_ip(self._ip))
        logger.info("[+] %s connected (%s)", self._ip, self.session_id)

    def connection_lost(self, exc):
        global _active_total
        if not self._counted:
            return
        _active_total -= 1
        n = _active_by_ip.get(self._ip, 1) - 1
        _active_by_ip.pop(self._ip, None) if n <= 0 else _active_by_ip.__setitem__(self._ip, n)
        _servers.pop(self._peer, None)
        if not self._geo_task.done():
            self._geo_task.cancel()
        store.write({
            "event": "connection_closed", "session_id": self.session_id, "src_ip": self._ip,
            "connect_time": self._connect_time, "attempts": self.attempts,
            "duration_s": round(time.monotonic() - self._t0, 2),
        })

    def begin_auth(self, username):
        return True

    def password_auth_supported(self):
        return True

    def public_key_auth_supported(self):
        return True   # offered only so we can log key fingerprints

    async def validate_public_key(self, username, key):
        await self._record(username, method="publickey", secret=key.get_fingerprint())
        return False

    async def validate_password(self, username, password):
        n = ip_attempts.incr(self._ip)
        accept = bool(FS.get("enabled", True)) and password != "" and n >= FS.get("accept_after_attempts", 5)
        await self._record(username, method="password", secret=password, success=accept)
        if accept:
            self.authenticated_user = username
        return accept

    async def _geo(self) -> dict:
        try:
            return await asyncio.wait_for(asyncio.shield(self._geo_task), 2)
        except Exception:
            return {"country": None, "city": None, "asn": None, "abuse_score": None}

    async def _record(self, username, method, secret, success=False):
        self.attempts += 1
        geo = await self._geo()
        entry = {
            "event": "auth", "session_id": self.session_id, "timestamp": _now(),
            "connect_time": self._connect_time, "src_ip": self._ip, "username": username,
            "method": method, "success": success, "client_version": self._client_version,
            "geo": geo,
        }
        entry["fingerprint" if method == "publickey" else "password"] = secret
        store.write(entry)
        logger.info("auth %s user=%r ip=%s ok=%s country=%s", method, username, self._ip, success, geo.get("country"))
        count = alert_rule.hit(self._ip)
        if count:
            asyncio.ensure_future(alert_mgr.send(
                self._ip, count, A_CFG.get("window_seconds", 60),
                {"username": username, "password": secret if method == "password" else "<pubkey>"}, geo))


async def handle_session(process: asyncssh.SSHServerProcess):
    """Fake shell. Everything is emulated by FakeShell; nothing is executed."""
    peer = tuple((process.get_extra_info("peername") or ("?", 0))[:2])
    srv = _servers.get(peer)
    sid = srv.session_id if srv else "?"
    user = process.get_extra_info("username") or "root"
    shell = FakeShell(user, fake_os=S_CFG.get("fake_os", "Ubuntu 20.04 LTS"))
    n_cmds = 0

    def log_cmd(line: str, kind: str):
        store.write({"event": "command", "session_id": sid, "src_ip": peer[0],
                     "username": user, "command": line.strip()[:1024], "kind": kind})

    try:
        if process.command:  # ssh host 'cmd'
            log_cmd(process.command, "exec")
            process.stdout.write(shell.execute(process.command))
            return
        process.stdout.write(f"Welcome to {shell.os} (GNU/Linux 5.4.0-135-generic x86_64)\n\n")
        deadline = time.monotonic() + SESSION_LIMIT
        while not shell.exited and n_cmds < MAX_CMDS:
            process.stdout.write(shell.prompt)
            left = deadline - time.monotonic()
            if left <= 0:
                break
            try:
                line = await asyncio.wait_for(process.stdin.readline(), left)
            except asyncssh.TerminalSizeChanged:
                continue
            except (asyncssh.BreakReceived, asyncssh.SignalReceived):
                break
            except asyncio.TimeoutError:
                break
            if not line:  # EOF
                break
            if not line.strip():
                continue
            n_cmds += 1
            log_cmd(line, "interactive")
            process.stdout.write(shell.execute(line))
    except (asyncssh.Error, ConnectionError, BrokenPipeError):
        pass
    finally:
        process.exit(0)


def ensure_host_key(path: str):
    """Generate the host key on first start (kept stable afterwards so the
    server fingerprint doesn't change between restarts)."""
    if os.path.exists(path):
        return
    os.makedirs(os.path.dirname(path), exist_ok=True)
    logger.info("Generating RSA host key at %s", path)
    key = asyncssh.generate_private_key("ssh-rsa", key_size=3072)
    key.write_private_key(path)
    os.chmod(path, 0o600)


async def start_honeypot():
    ensure_host_key(S_CFG["host_key"])
    logger.info("Starting SSH honeypot on %s:%s", S_CFG["host"], S_CFG["port"])
    server = await asyncssh.create_server(
        HoneypotServer,
        S_CFG["host"],
        S_CFG["port"],
        server_host_keys=[S_CFG["host_key"]],
        server_version=S_CFG["banner"].removeprefix("SSH-2.0-"),
        process_factory=handle_session,
        login_timeout=SEC.get("connection_timeout", 30),
        line_editor=True,
    )
    try:
        await server.wait_closed()
    finally:
        server.close()
        store.close()
        await alert_mgr.close()
        await enrichment.close()
