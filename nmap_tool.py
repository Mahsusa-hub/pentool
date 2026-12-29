#!/usr/bin/env python3
"""
Nmap Made Easy.

Menu-driven nmap automation. Only scan systems you have permission to test.
Requires Linux or macOS, Python 3.9+ and nmap.

  sudo python3 nmap_tool.py     # full feature set
  python3 nmap_tool.py          # non-root (connect scans only)

Output: results/ (XML, raw text, JSON report), logs/ (JSONL event log).
Only one scan run per machine at a time (kernel lock, released automatically).
"""

import json
import os
import re
import shlex
import shutil
import socket
import stat
import subprocess
import sys
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Optional

try:
    import fcntl
except ImportError:
    sys.exit("This tool needs Linux or macOS (on Windows: use WSL).")

LOG_DIR = Path("logs")
OUT_DIR = Path("results")
SESSION_TS = f"{datetime.now():%Y%m%d_%H%M%S}_{os.getpid()}"
LOG_FILE = LOG_DIR / f"session_{SESSION_TS}.jsonl"
LOCK_FILE = Path("/tmp/nmap_made_easy.lock")
REPORT_FILE = OUT_DIR / f"report_{SESSION_TS}.json"


# ============================================================
#  Utilities
# ============================================================
def is_root() -> bool:
    return os.geteuid() == 0


def now() -> str:
    return datetime.now().isoformat(timespec="seconds")


def give_to_user(path: Path) -> None:
    """Under sudo, hand created files back to the invoking user."""
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if is_root() and uid and gid and path.exists():
        try:
            os.chown(path, int(uid), int(gid), follow_symlinks=False)
        except (OSError, ValueError):
            pass


def prepare_dirs() -> None:
    for d in (LOG_DIR, OUT_DIR):
        if not d.exists():
            d.mkdir()
            give_to_user(d)
        if not os.access(d, os.W_OK):
            sys.exit(f"Cannot write to '{d}/'. Fix with: sudo chown -R $USER {d}")


def slugify(name: str, limit: int = 60) -> str:
    s = "".join(c if c.isalnum() or c in "-_." else "_" for c in name)
    return s.strip("_.")[:limit] or "scan"


def ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    return input(f"  {prompt}{suffix}: ").strip() or default


def ask_yn(prompt: str, default: bool = False) -> bool:
    d = "Y/n" if default else "y/N"
    while True:
        raw = input(f"  {prompt} ({d}): ").strip().lower()
        if not raw:
            return default
        if raw in ("y", "yes", "j", "ja"):
            return True
        if raw in ("n", "no", "nee"):
            return False
        print("  [!] Answer y or n.")


def parse_multi(raw: str) -> list:
    return list(dict.fromkeys(raw.lower().replace(",", " ").split()))


def wait_enter() -> None:
    input("  Press Enter…")


def parse_targets(raw: str) -> list:
    """Split on spaces. Refuse anything nmap would read as an option."""
    targets = raw.split()
    if any(t.startswith("-") for t in targets):
        return []
    return targets


# ============================================================
#  Logging
# ============================================================
def log_event(event: str, **data) -> None:
    record = {"ts": now(), "event": event, **data}
    new = not LOG_FILE.exists()
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
    if new:
        give_to_user(LOG_FILE)


# ============================================================
#  Lock
# ============================================================
@contextmanager
def scan_lock(targets: list):
    """Machine-wide lock. The kernel frees it if the process dies."""
    flags = os.O_NOFOLLOW
    try:
        fd = os.open(LOCK_FILE, os.O_RDWR | os.O_CREAT | os.O_EXCL | flags, 0o666)
        os.fchmod(fd, 0o666)
        writable = True
    except FileExistsError:
        try:
            fd = os.open(LOCK_FILE, os.O_RDWR | flags)
            writable = True
        except PermissionError:
            fd = os.open(LOCK_FILE, os.O_RDONLY | flags)
            writable = False
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise RuntimeError(f"Unsafe lock file: {LOCK_FILE}")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            holder = os.read(fd, 500).decode(errors="replace")
            raise RuntimeError(f"Another scan is already running. {holder}")
        if writable:
            os.ftruncate(fd, 0)
            os.write(fd, f"PID {os.getpid()}, targets {' '.join(targets)}, "
                         f"started {now()}".encode())
        yield
    finally:
        os.close(fd)


# ============================================================
#  Session report
# ============================================================
class SessionData:
    def __init__(self, targets: list):
        self.targets = targets
        self.started = now()
        self.scans: list = []
        self.meta = {
            "user": os.environ.get("SUDO_USER") or os.environ.get("USER") or "unknown",
            "hostname": socket.gethostname(),
            "root": is_root(),
            "nmap_version": self._nmap_version(),
        }

    @staticmethod
    def _nmap_version() -> str:
        try:
            out = subprocess.check_output(["nmap", "--version"], text=True)
        except (OSError, subprocess.SubprocessError):
            return "unknown"
        lines = [x for x in out.splitlines() if x.strip()]
        return lines[0] if lines else "unknown"

    def save(self) -> Path:
        data = {"tool": "nmap_made_easy", "session_start": self.started,
                "session_end": now(), "targets": self.targets, **self.meta,
                "session_log": str(LOG_FILE), "scans": self.scans}
        REPORT_FILE.write_text(json.dumps(data, indent=2, ensure_ascii=False),
                               encoding="utf-8")
        give_to_user(REPORT_FILE)
        log_event("report_saved", path=str(REPORT_FILE))
        return REPORT_FILE


# ============================================================
#  Data model
# ============================================================
@dataclass
class Option:
    label: str
    template: str
    explain: str = ""
    needs_value: bool = False
    hint: str = ""
    default: str = ""
    root: bool = False
    mutex: str = ""
    check: str = ""


TIME = r"\d+(\.\d+)?(ms|s|m|h)?"
NUMBER = r"\d+(\.\d+)?"


def check_value(kind: str, value: str) -> Optional[str]:
    """Return the cleaned value, or None if invalid."""
    v = value.strip()
    if kind == "ports":
        v = v.replace(" ", "")
        ok = bool(re.fullmatch(r"[A-Za-z0-9,:\-\*\?\[\]_]+", v))
        ok = ok and all(int(n) <= 65535 for n in re.findall(r"\d+", v))
        return v if ok else None
    if not v or v.startswith("-"):
        return None
    ranges = {"port": (1, 65535), "count": (1, 65535), "intensity": (0, 9),
              "timing": (0, 5), "retries": (0, 1000), "ttl": (0, 255),
              "length": (0, 65400), "mtu": (8, 65528)}
    if kind in ranges:
        low, high = ranges[kind]
        if not re.fullmatch(r"\d+", v) or not low <= int(v) <= high:
            return None
        if kind == "mtu" and int(v) % 8:
            return None
    elif kind == "time" and not re.fullmatch(TIME, v):
        return None
    elif kind == "rate" and (not re.fullmatch(NUMBER, v) or float(v) <= 0):
        return None
    return v


@dataclass
class Entry:
    args: list
    label: str
    mutex: str = ""


class Plan:
    def __init__(self, name: str = ""):
        self.entries: list = []
        self.name = name

    def add(self, opt: Option, value: Optional[str] = None) -> None:
        if opt.mutex:
            for old in [e for e in self.entries if e.mutex == opt.mutex]:
                print(f"    [!] Replaced '{old.label}' with '{opt.label}'")
                self.entries.remove(old)
        # Split the template first, so a value always stays ONE argument.
        args = opt.template.split()
        if opt.needs_value:
            args = [a.replace("{v}", value) for a in args]
        self.entries.append(Entry(args, opt.label, opt.mutex))

    def add_raw(self, flags: str, label: str) -> None:
        self.entries.append(Entry(flags.split(), label))

    def flags(self) -> list:
        return [a for e in self.entries for a in e.args]

    def command(self, targets: list) -> str:
        return shlex.join(["nmap", *self.flags(), *targets])

    def empty(self) -> bool:
        return not self.entries

    def problems(self) -> list:
        """Combinations nmap rejects."""
        f = self.flags()
        found = []
        tcp = {"-sS", "-sT", "-sA", "-sN", "-sF", "-sX", "-sW"}
        if "-sn" in f:
            bad = tcp | {"-sU", "-sO", "-sY", "-sZ", "-sV", "-A", "-O", "-F",
                         "-p", "-p-", "--top-ports", "--exclude-ports"}
            clash = sorted(bad.intersection(f))
            if clash:
                found.append(f"-sn (ping only) cannot be used with {', '.join(clash)}")
        if "-sO" in f and (tcp | {"-sU", "-sY", "-sZ", "-sV"}).intersection(f):
            found.append("-sO must be used without other scan types or -sV")
        if "-sY" in f and "-sZ" in f:
            found.append("choose -sY or -sZ, not both")
        if "--min-rate" in f and "--max-rate" in f:
            low = float(f[f.index("--min-rate") + 1])
            high = float(f[f.index("--max-rate") + 1])
            if low > high:
                found.append("min rate is higher than max rate")
        return found


# ============================================================
#  Guided goals   ({S} = -sS as root, -sT otherwise)
# ============================================================
QUICK = "{S} -Pn -T4 --top-ports 100 -sV --open"
STANDARD = "{S} -Pn -T4 --top-ports 1000 -sV -sC --open"
VULN = "{S} -Pn -sV --script vuln --stats-every 10s"

GOALS = {
    "1": dict(name="Quick look", desc="Top 100 ports with versions",
              time="~30 seconds", root=False, warning="",
              scans=[("Quick look", QUICK, False)]),
    "2": dict(name="Standard scan", desc="Top 1000 ports, versions, default scripts",
              time="~2-5 minutes", root=False, warning="",
              scans=[("Standard scan", STANDARD, False)]),
    "3": dict(name="Full scan", desc="All TCP ports, versions, OS detection",
              time="~10-60 minutes", root=False,
              warning="Slow. OS detection needs root.",
              scans=[("Full TCP + OS",
                      "{S} -Pn -T4 -p- -sV -O --stats-every 10s", False)]),
    "4": dict(name="Stealth full scan", desc="All TCP ports, slow and quiet",
              time="hours", root=True,
              warning="Without root this becomes a (visible) connect scan.",
              scans=[("Stealth full TCP", "{S} -Pn -T2 -p- --stats-every 30s", False)]),
    "5": dict(name="Vulnerability scan", desc="Versions + NSE vuln scripts",
              time="5-30 minutes", root=False,
              warning="Vuln scripts can be intrusive and disrupt services.",
              scans=[("Vulnerability scan", VULN, False)]),
    "6": dict(name="Everything (full audit)",
              desc="Quick sweep, full TCP, OS, UDP, vuln",
              time="hours", root=False,
              warning="UDP is very slow. OS and UDP need root. "
                      "Vuln scripts can disrupt services.",
              scans=[
                  ("1-Quick sweep", STANDARD, False),
                  ("2-Full TCP", "{S} -Pn -T4 -p- --stats-every 10s", False),
                  ("3-OS detection", "{S} -Pn -O --osscan-limit", True),
                  ("4-UDP top 100",
                   "-sU -Pn --top-ports 100 --stats-every 30s", True),
                  ("5-Vulnerability", VULN, False),
              ]),
}


def substitute(flags: str, root: bool) -> tuple:
    """Adjust goal flags for non-root. Returns (flags, changes)."""
    if root:
        return flags.replace("{S}", "-sS"), []
    changes = []
    if "{S}" in flags:
        changes.append("SYN scan → connect scan (no root)")
    out = []
    for token in flags.replace("{S}", "-sT").split():
        if token == "-O":
            changes.append("dropped -O (OS detection needs root)")
        else:
            out.append(token)
    return " ".join(out), changes


def build_from_goal(key: str) -> list:
    g = GOALS[key]
    root = is_root()
    print(f"\n  Goal: {g['name']}\n  {g['desc']}\n  Estimated time: {g['time']}")
    if g["warning"]:
        print(f"  ! {g['warning']}")
    if g["root"] and not root and not ask_yn("Designed for root. Continue?"):
        return []
    plans = []
    for name, flags, needs_root in g["scans"]:
        if needs_root and not root:
            print(f"  [!] Skipping '{name}' (needs root)")
            continue
        adjusted, changes = substitute(flags, root)
        plan = Plan(name)
        plan.add_raw(adjusted, name)
        plans.append(plan)
        for change in changes:
            print(f"  [!] {name}: {change}")
    print("\n  Will queue:")
    for i, p in enumerate(plans, 1):
        print(f"    {i}. {p.name}\n       {p.command(['<target>'])}")
    return plans


# ============================================================
#  Custom mode
# ============================================================
O = Option
CATS = {
    "1": ("Host discovery", {
        "1": O("Skip ping (-Pn)", "-Pn"),
        "2": O("Ping only, no port scan (-sn)", "-sn"),
        "3": O("No DNS resolution (-n)", "-n", mutex="dns"),
        "4": O("Always resolve DNS (-R)", "-R", mutex="dns"),
        "5": O("Traceroute", "--traceroute", root=True),
        "6": O("Disable ARP ping", "--disable-arp-ping"),
    }),
    "2": ("Scan technique", {
        "1": O("TCP SYN (-sS)", "-sS", root=True, mutex="tcp"),
        "2": O("TCP connect (-sT)", "-sT", mutex="tcp"),
        "3": O("UDP (-sU)", "-sU", "Very slow.", root=True),
        "4": O("ACK (-sA)", "-sA", "Firewall mapping.", root=True, mutex="tcp"),
        "5": O("TCP NULL (-sN)", "-sN", root=True, mutex="tcp"),
        "6": O("TCP FIN (-sF)", "-sF", root=True, mutex="tcp"),
        "7": O("TCP Xmas (-sX)", "-sX", root=True, mutex="tcp"),
        "8": O("TCP Window (-sW)", "-sW", root=True, mutex="tcp"),
        "9": O("SCTP INIT (-sY)", "-sY", root=True),
        "10": O("SCTP COOKIE-ECHO (-sZ)", "-sZ", root=True),
        "11": O("IP protocol (-sO)", "-sO", root=True),
    }),
    "3": ("Which ports", {
        "1": O("Top 100 (-F)", "-F", mutex="ports"),
        "2": O("Top 1000", "--top-ports 1000", mutex="ports"),
        "3": O("All ports (-p-)", "-p-", mutex="ports"),
        "4": O("Specific ports", "-p {v}", "", True, "ports", "22,80,443",
               mutex="ports", check="ports"),
        "5": O("Top N ports", "--top-ports {v}", "", True, "number", "100",
               mutex="ports", check="count"),
        "6": O("Exclude ports", "--exclude-ports {v}", "", True, "ports", "445",
               mutex="exclude", check="ports"),
    }),
    "4": ("Service detection", {
        "1": O("Version detection (-sV)", "-sV"),
        "2": O("Light version", "-sV --version-light", mutex="version"),
        "3": O("Full version", "-sV --version-all", mutex="version"),
        "4": O("Version intensity", "-sV --version-intensity {v}", "", True,
               "0-9", "7", mutex="version", check="intensity"),
    }),
    "5": ("NSE scripts", {
        "1": O("Default scripts (-sC)", "-sC"),
        "2": O("Vulnerability scripts", "--script vuln", "Can be intrusive."),
        "3": O("Safe + discovery", "--script safe,discovery"),
        "4": O("Specific script", "--script {v}", "", True, "script", "http-title"),
        "5": O("Script arguments", "--script-args {v}", "", True, "args",
               "user=admin", mutex="scriptargs"),
    }),
    "6": ("OS detection", {
        "1": O("OS detection (-O)", "-O", root=True, mutex="os"),
        "2": O("Limited", "-O --osscan-limit", root=True, mutex="os"),
        "3": O("Aggressive guess", "-O --osscan-guess", root=True, mutex="os"),
    }),
    "7": ("Timing", {
        "1": O("Template", "-T{v}", "0=paranoid, 5=insane.", True, "0-5", "4",
               mutex="timing", check="timing"),
        "2": O("Scan delay", "--scan-delay {v}", "", True, "time", "200ms",
               mutex="delay", check="time"),
        "3": O("Max retries", "--max-retries {v}", "", True, "number", "3",
               mutex="retries", check="retries"),
        "4": O("Host timeout", "--host-timeout {v}", "", True, "time", "30m",
               mutex="timeout", check="time"),
        "5": O("Min rate", "--min-rate {v}", "", True, "pkt/s", "100",
               mutex="minrate", check="rate"),
        "6": O("Max rate", "--max-rate {v}", "", True, "pkt/s", "1000",
               mutex="maxrate", check="rate"),
    }),
    "8": ("Firewall evasion", {
        "1": O("Fragment (-f)", "-f", root=True, mutex="frag"),
        "2": O("Double fragment (-ff)", "-ff", root=True, mutex="frag"),
        "3": O("Custom MTU", "--mtu {v}", "Multiple of 8.", True, "MTU", "16",
               root=True, mutex="frag", check="mtu"),
        "4": O("Decoys (-D)", "-D {v}", "Include ME.", True, "list",
               "10.0.0.99,ME", root=True, mutex="decoy"),
        "5": O("Source IP (-S)", "-S {v}", "Usually needs -e and -Pn.", True,
               "IP", "10.0.0.5", root=True, mutex="sourceip"),
        "6": O("Interface (-e)", "-e {v}", "", True, "iface", "eth0",
               root=True, mutex="iface"),
        "7": O("Source port", "--source-port {v}", "", True, "port", "53",
               root=True, mutex="sport", check="port"),
        "8": O("HTTP/SOCKS4 proxy", "--proxies {v}",
               "Does NOT proxy raw packets or host discovery.", True, "URL",
               mutex="proxy"),
        "9": O("Random payload", "--data-length {v}", "", True, "bytes", "50",
               root=True, mutex="length", check="length"),
        "10": O("Custom TTL", "--ttl {v}", "", True, "0-255", "64",
                root=True, mutex="ttl", check="ttl"),
        "11": O("Spoof MAC", "--spoof-mac {v}", "0=random.", True,
                "0/vendor/MAC", "0", root=True, mutex="mac"),
        "12": O("Randomize hosts", "--randomize-hosts"),
        "13": O("Bad checksum", "--badsum", root=True),
    }),
    "9": ("Output", {
        "1": O("Verbose (-v)", "-v", mutex="verbose"),
        "2": O("Very verbose (-vv)", "-vv", mutex="verbose"),
        "3": O("Show reason", "--reason"),
        "4": O("Only open ports", "--open"),
        "5": O("Packet trace", "--packet-trace"),
        "6": O("Live stats", "--stats-every {v}", "", True, "time", "10s",
               mutex="stats", check="time"),
    }),
    "10": ("Advanced", {
        "1": O("Aggressive (-A)", "-A", root=True),
        "2": O("IPv6 (-6)", "-6"),
        "3": O("Send raw ethernet", "--send-eth", root=True, mutex="send"),
        "4": O("Send raw IP", "--send-ip", root=True, mutex="send"),
    }),
}


def build_custom() -> Plan:
    plan = Plan("Custom scan")
    root = is_root()
    print("\n  CUSTOM: multi-select '1 3 5', 'b'=back, 'q'=done")
    while True:
        print()
        for key, (name, _) in CATS.items():
            print(f"    [{key:>2}] {name}")
        print("    [ Q] Done")
        c = input("  Category: ").strip().lower()
        if c in ("q", ""):
            break
        if c not in CATS:
            print("  [!] Unknown choice.")
            continue
        name, options = CATS[c]
        print(f"\n  ── {name} ──")
        for key, opt in options.items():
            print(f"    [{key}] {opt.label}{' [root]' if opt.root else ''}")
            if opt.explain:
                print(f"        → {opt.explain}")
        for key in parse_multi(input("\n  Options (or 'b'): ")):
            if key == "b":
                break
            if key not in options:
                print(f"    [!] Unknown option: {key}")
                continue
            opt = options[key]
            if opt.root and not root:
                print(f"    [!] Skipped '{opt.label}' (needs sudo)")
                continue
            value = None
            if opt.needs_value:
                raw = ask(f"Value for '{opt.label}' ({opt.hint})", opt.default)
                value = check_value(opt.check, raw)
                if value is None:
                    print("    [!] Invalid or empty value, not added.")
                    continue
            plan.add(opt, value)
            print(f"    ✓ Added: {opt.label}")
    if plan.empty():
        plan.name = "Bare nmap"
    return plan


# ============================================================
#  Run one scan
# ============================================================
def stop(proc: subprocess.Popen) -> None:
    proc.terminate()
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def run_plan(plan: Plan, targets: list, idx: int,
             on_line=None, on_start=None) -> dict:
    base = f"{slugify('_'.join(targets))}_{SESSION_TS}_{idx}_{slugify(plan.name)}"
    xml_path = OUT_DIR / f"{base}.xml"
    raw_path = OUT_DIR / f"{base}.raw.txt"
    cmd = ["nmap", *plan.flags(), "-oX", str(xml_path), *targets]
    shown = shlex.join(cmd)
    if shutil.which("stdbuf"):
        cmd = ["stdbuf", "-oL", "-eL", *cmd]

    log_event("scan_started", idx=idx, name=plan.name, command=shown)
    print("\n" + "=" * 72)
    print(f"  SCAN {idx}: {plan.name}\n  {shown}")
    print("=" * 72)

    started = datetime.now()
    lines, code, proc = 0, 1, None
    try:
        with open(raw_path, "w", encoding="utf-8") as raw:
            raw.write(f"# Command: {shown}\n# Started: {started:%F %T}\n\n")
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True,
                                    errors="replace", bufsize=1)
            if on_start:
                on_start(proc)
            for line in proc.stdout:
                print(line, end="", flush=True)
                if on_line:
                    on_line(line)
                raw.write(line)
                raw.flush()
                lines += 1
            code = proc.wait()
    except KeyboardInterrupt:
        print("\n  [!] Scan interrupted.")
        code = 130
    except OSError as e:
        print(f"  [!] Error: {e}")
        log_event("scan_error", idx=idx, error=str(e))
        if on_line:
            on_line(f"Error: {e}\n")
    finally:
        if proc and proc.poll() is None:
            stop(proc)

    give_to_user(raw_path)
    give_to_user(xml_path)
    meta = {
        "idx": idx, "name": plan.name, "command": shown, "flags": plan.flags(),
        "started": started.isoformat(timespec="seconds"), "finished": now(),
        "duration_s": round((datetime.now() - started).total_seconds(), 2),
        "exit_code": code, "output_lines": lines,
        "xml_path": str(xml_path), "raw_path": str(raw_path),
        "xml_exists": xml_path.exists(), "raw_exists": raw_path.exists(),
    }
    log_event("scan_finished", **meta)
    print(f"\n  XML: {xml_path}\n  Raw: {raw_path}")
    print(f"  Duration: {meta['duration_s']}s   Exit: {code}")
    return meta


def run_queue(queue: list, targets: list, session: SessionData) -> None:
    """Run queued scans. Finished scans leave the queue; the rest stay."""
    try:
        with scan_lock(targets):
            total, failed = len(queue), 0
            while queue:
                meta = run_plan(queue[0], targets, len(session.scans) + 1)
                session.scans.append(meta)
                session.save()
                if meta["exit_code"] in (130, -2):
                    print(f"  [!] Stopped. {len(queue)} scan(s) still queued.")
                    return
                failed += meta["exit_code"] != 0
                queue.pop(0)
            print(f"\n  ✓ {total - failed} of {total} succeeded, {failed} failed.")
            print(f"  Report: {REPORT_FILE}")
    except (RuntimeError, OSError) as e:
        print(f"\n  [!] {e}")
        log_event("run_error", error=str(e))


# ============================================================
#  Report / help
# ============================================================
def show_report(session: SessionData) -> None:
    if not session.scans:
        print("\n  No scans yet this session.")
        return
    print(f"\n  REPORT: {' '.join(session.targets)}")
    print(f"  {'#':<3} {'Name':<28} {'Sec':<9} {'Exit':<5} Lines")
    for s in session.scans:
        print(f"  {s['idx']:<3} {s['name'][:28]:<28} {s['duration_s']:<9} "
              f"{s['exit_code']:<5} {s['output_lines']}")
    print(f"\n  Report JSON: {session.save()}\n  Session log: {LOG_FILE}")
    n = input("  View raw output of scan # (Enter=skip): ").strip()
    if not n:
        return
    match = [s for s in session.scans if str(s["idx"]) == n]
    if match and Path(match[0]["raw_path"]).exists():
        print(Path(match[0]["raw_path"]).read_text(encoding="utf-8"))
    else:
        print("  [!] No raw output for that number.")


HELP = """
  WHAT EACH GUIDED OPTION DOES
  (Without sudo: SYN scans become connect scans, OS and UDP steps are skipped.)

  1. Quick look        TCP only. The 100 most common ports, with service
                       versions on open ports. About 30 seconds.
  2. Standard scan     TCP only. The 1000 most common ports, service versions
                       and basic default scripts. A few minutes.
  3. Full scan         TCP only. All 65,535 TCP ports, service versions and an
                       OS guess (OS guess needs sudo). 10 to 60 minutes.
  4. Stealth full scan TCP only. All 65,535 TCP ports, slow timing. It is
                       slow, NOT hidden: firewalls and intrusion detection
                       systems can still log it.
  5. Vulnerability     TCP only. The 1000 most common ports, service versions
                       and vulnerability scripts. Those scripts send test
                       requests that can disrupt services.
  6. Everything        Runs in order: standard scan, full TCP scan, OS guess
                       (sudo), UDP scan of the 100 most common UDP ports
                       (sudo), vulnerability scan. Hours long.

  TERMS
  - TCP / UDP: the two main network protocols. Most services use TCP.
    UDP is much slower to scan.
  - Ports: numbered doors on a computer. 22 = SSH, 80 = web, 443 = secure web.
  - Version detection: asks open ports which software they run.
  - -Pn: skips the ping check, so the target is scanned even if it does not
    answer pings. A "down" host can still show results.

  MY OWN OPTIONS
  Pick the categories yourself. Firewall evasion options (fragmenting,
  decoys, spoofing, source port) are for authorized tests only. They can
  make a scan less visible but do not guarantee that.

  GENERAL
  Scans are queued; [4] runs them in order. Ctrl+C during a run stops it,
  and unfinished scans stay queued. Targets: IP, hostname or CIDR; separate
  several with spaces. Only scan systems you have permission to test.
  """


# ============================================================
#  Main
# ============================================================
def menu(targets: list, session: SessionData) -> None:
    queue: list = []
    while True:
        print("\n" + "=" * 72)
        print(f"  TARGET: {' '.join(targets)}   QUEUE: {len(queue)}   "
              f"DONE: {len(session.scans)}")
        print("=" * 72)
        print("  [1] Guided   [2] Custom   [3] Show queue   [4] Run queue\n"
              "  [5] Remove   [6] Clear    [7] Report       [H] Help   [Q] Quit")
        choice = input("  Choice: ").strip().lower()
        log_event("main_menu", choice=choice)

        if choice == "q":
            if queue and not ask_yn(f"{len(queue)} scan(s) not run. Quit?"):
                continue
            return
        if choice == "h":
            print(HELP)
            wait_enter()
        elif choice == "1":
            for key, g in GOALS.items():
                print(f"    [{key}] {g['name']} ({g['time']}): {g['desc']}")
            key = input("  Goal (Enter=back): ").strip()
            if key in GOALS:
                plans = build_from_goal(key)
                if plans and ask_yn(f"Add {len(plans)} scan(s) to queue?", True):
                    queue.extend(plans)
        elif choice == "2":
            plan = build_custom()
            if plan.problems():
                for p in plan.problems():
                    print(f"  [!] {p}")
                print("  Not added. Build the scan again.")
            elif not plan.empty() or ask_yn("Add bare scan?"):
                print(f"  {plan.command(targets)}")
                if ask_yn("Add to queue?", True):
                    queue.append(plan)
        elif choice in ("3", "5"):
            if not queue:
                print("  Queue is empty.")
                continue
            for i, p in enumerate(queue, 1):
                print(f"  [{i}] {p.name}\n      {p.command(targets)}")
            if choice == "5":
                n = ask("Remove which # (0=cancel)", "0")
                if n.isdecimal() and 1 <= int(n) <= len(queue):
                    print(f"  Removed '{queue.pop(int(n) - 1).name}'.")
        elif choice == "4":
            if not queue:
                print("  Queue is empty.")
                continue
            for i, p in enumerate(queue, 1):
                print(f"    {i}. {p.command(targets)}")
            if ask_yn(f"Start against {' '.join(targets)}?", True):
                run_queue(queue, targets, session)
        elif choice == "6":
            if queue and ask_yn("Clear entire queue?"):
                queue.clear()
        elif choice == "7":
            show_report(session)
            wait_enter()
        else:
            print("  [!] Unknown choice.")


def main() -> None:
    if not shutil.which("nmap"):
        sys.exit("nmap not found. Install: sudo apt install nmap")
    prepare_dirs()
    log_event("session_start", root=is_root())
    print("\n  NMAP MADE EASY")
    print(f"  Log: {LOG_FILE}\n  Results: {OUT_DIR}/")
    print("  Only scan systems you have permission to test.")
    if not is_root():
        print("  [i] Not root: [root] options need sudo.")
    session = None
    try:
        targets = []
        while not targets:
            targets = parse_targets(ask("Target(s)"))
            if not targets:
                print("  [!] Required; may not start with '-'.")
        log_event("target_set", targets=targets)
        session = SessionData(targets)
        menu(targets, session)
    except (KeyboardInterrupt, EOFError):
        print("\n  Stopped.")
    finally:
        if session and session.scans:
            print(f"  Report saved: {session.save()}")
        log_event("session_end")


if __name__ == "__main__":
    main()
