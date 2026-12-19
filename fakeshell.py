"""Pure-emulation fake shell. NEVER executes anything and never touches the
real filesystem: every response is a canned string. Dependency-free."""

import re

MAX_LINE = 1024


class FakeShell:
    def __init__(self, username: str, hostname: str = "srv01", fake_os: str = "Ubuntu 20.04 LTS"):
        self.user = username
        self.host = hostname
        self.os = fake_os
        self.cwd = "/root" if username == "root" else f"/home/{username}"
        self.exited = False

    @property
    def prompt(self) -> str:
        sym = "#" if self.user == "root" else "$"
        short = "~" if self.cwd in ("/root", f"/home/{self.user}") else self.cwd
        return f"{self.user}@{self.host}:{short}{sym} "

    def execute(self, line: str) -> str:
        """Run one input line; returns output text (may be empty)."""
        line = line.strip()[:MAX_LINE]
        out = []
        for part in re.split(r"\s*(?:;|&&|\|\|)\s*", line):
            if part:
                out.append(self._one(part))
            if self.exited:
                break
        return "".join(o for o in out if o)

    def _one(self, cmd: str) -> str:
        argv = cmd.split()
        name, args = argv[0], argv[1:]
        if name == "sudo" and args:
            name, args = args[0], args[1:]
        h = getattr(self, f"c_{name}", None)
        if h:
            return h(args)
        if name.startswith(("./", "/")) or name in ("sh", "bash"):
            return ""  # pretend a dropped script ran silently
        return f"bash: {name}: command not found\n"

    # ── commands ──
    def c_whoami(self, a): return f"{self.user}\n"
    def c_pwd(self, a): return f"{self.cwd}\n"
    def c_hostname(self, a): return f"{self.host}\n"
    def c_echo(self, a): return " ".join(a) + "\n"
    def c_exit(self, a): self.exited = True; return ""
    c_logout = c_exit
    def c_id(self, a):
        return "uid=0(root) gid=0(root) groups=0(root)\n" if self.user == "root" else \
            f"uid=1000({self.user}) gid=1000({self.user}) groups=1000({self.user}),27(sudo)\n"
    def c_uname(self, a):
        if "-a" in a:
            return f"Linux {self.host} 5.4.0-135-generic #152-Ubuntu SMP Wed Nov 23 20:19:22 UTC 2022 x86_64 x86_64 x86_64 GNU/Linux\n"
        if "-m" in a: return "x86_64\n"
        if "-r" in a: return "5.4.0-135-generic\n"
        return "Linux\n"
    def c_uptime(self, a): return " 10:42:11 up 41 days,  3:12,  1 user,  load average: 0.08, 0.03, 0.01\n"
    def c_w(self, a): return self.c_uptime(a)
    def c_ls(self, a): return "" if self.cwd.startswith("/home") or self.cwd == "/root" else "bin  etc  home  root  tmp  usr  var\n"
    def c_cd(self, a):
        if not a or a[0] in ("~", ""): self.cwd = "/root" if self.user == "root" else f"/home/{self.user}"
        elif a[0].startswith("/"): self.cwd = a[0].rstrip("/") or "/"
        return ""
    def c_cat(self, a):
        files = {
            "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n",
            "/etc/os-release": f'NAME="{self.os.split()[0]}"\nPRETTY_NAME="{self.os}"\n',
            "/proc/cpuinfo": "processor\t: 0\nmodel name\t: Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz\n",
        }
        if not a: return ""
        return files.get(a[0], f"cat: {a[0]}: No such file or directory\n")
    def c_ps(self, a): return "  PID TTY          TIME CMD\n 1021 pts/0    00:00:00 bash\n 1090 pts/0    00:00:00 ps\n"
    def c_ifconfig(self, a): return "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet 10.0.2.15  netmask 255.255.255.0\n"
    def c_free(self, a): return "              total        used        free\nMem:        2035112      312044     1223012\n"
    # downloaders / droppers: silent success, the command line itself is the intel
    def c_wget(self, a): return ""
    def c_curl(self, a): return ""
    def c_chmod(self, a): return ""
    def c_rm(self, a): return ""
    def c_mkdir(self, a): return ""
    def c_touch(self, a): return ""
    def c_history(self, a): return ""
    def c_clear(self, a): return "\x1b[2J\x1b[H"
