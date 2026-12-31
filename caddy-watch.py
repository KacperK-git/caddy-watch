#!/usr/bin/env python3
"""
caddy-watch - Tail Caddy Docker JSON logs, apply rules, and ban IPs with nftables.
"""

import os
import sys
import json
import math
import time
import re
import sqlite3
import subprocess
import threading
import argparse
from datetime import datetime, timezone
import queue
import signal
import socket
import ipaddress
from urllib.parse import unquote

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
SOCKET_PATH = os.path.join(SCRIPT_DIR, "caddy-watch.sock")


def timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def parse_json(text: str):
    """Return the decoded JSON value, or None if text is not valid JSON."""
    try:
        return json.loads(text)
    except ValueError:
        return None


def normalize_ip(value: str) -> str | None:
    """Return the canonical form of an IP, or None if it is invalid or must never be banned."""
    # Scoped IPv6 addresses (fe80::1%eth0) are rejected as well.
    if not isinstance(value, str) or "%" in value:
        return None
    try:
        address = ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return None

    # Normalize IPv4-mapped IPv6 addresses to ordinary IPv4.
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped

    # Only public addresses can be attackers. Local ones belong to the server, a VPN or Docker,
    # which may replace the IPs of all IPv6 visitors with its own gateway address.
    if not address.is_global or address.is_multicast:
        return None
    return str(address)


def resolve_path(path: str) -> str:
    """Look up a relative path in the current directory first, then next to this script."""
    if os.path.exists(path):
        return os.path.abspath(path)
    return os.path.join(SCRIPT_DIR, path)   # An absolute path stays unchanged


def load_config(config_path: str = None) -> dict:
    """
    Load configuration from a JSON file, returning a dict with defaults.
    Exits if the file is invalid, because running without e.g. the allowlist could ban the wrong IPs.
    """
    config = {
        "poll_interval": 1,
        "unban_check_interval": 600,
        "container_name": "caddy",
        "log_path": None,                # None - auto-detect from Docker
        "history_db_enable": True,
        "resume_progress": True,         # inode checkpointing
        "allowlist": [],                 # IPs and networks that are never banned
        "rules_file": os.path.join(SCRIPT_DIR, "rules.json"),
        "db_path": os.path.join(SCRIPT_DIR, "caddy-watch.db"),
        "history_db_path": os.path.join(SCRIPT_DIR, "caddy-watch-history.db"),
    }

    path = resolve_path(config_path or "config.json")
    if os.path.isfile(path):
        try:
            with open(path, "r") as f:
                user_config = dict(json.load(f))
        except (OSError, ValueError, TypeError) as e:
            sys.exit(f"[{timestamp()}] ERROR: Could not read config '{path}': {e}")
        unknown = user_config.keys() - config.keys()
        if unknown:     # A typo in e.g. "allowlist" would silently turn it off
            sys.exit(f"[{timestamp()}] ERROR: Unknown key in config '{path}': {', '.join(sorted(unknown))}")
        config.update(user_config)      # User values override defaults
        print(f"[{timestamp()}] Using config '{path}'.")
    elif config_path:
        sys.exit(f"[{timestamp()}] ERROR: Config file '{config_path}' not found.")
    else:
        print(f"[{timestamp()}] No config.json found, using defaults.")

    for key in ("poll_interval", "unban_check_interval"):
        if not isinstance(config[key], (int, float)) or config[key] <= 0:
            sys.exit(f"[{timestamp()}] ERROR: '{key}' must be a positive number.")
    try:
        config["allowlist"] = [ipaddress.ip_network(entry, strict=False) for entry in config["allowlist"]]
    except (ValueError, TypeError) as e:
        sys.exit(f"[{timestamp()}] ERROR: Invalid 'allowlist': {e}")
    for key in ("rules_file", "db_path", "history_db_path"):
        config[key] = resolve_path(config[key])
    return config


# An active ban is only replaced by one that lasts at least this much longer (seconds).
# Otherwise every further hit would extend it a little.
MIN_BAN_EXTENSION = 3600

# Rules only see the beginning of longer values. Caddy accepts about 1 MB of headers by default,
# and checking all of that could take seconds for every request.
# The rule "Oversized URI" bans clients that keep sending longer URIs, so attacks can't hide there.
MAX_FIELD_LENGTH = 8192

# Save the log position at most this often (seconds), to spare the disk. After a crash, the lines
# since then are read again. That's harmless, because the hits were only counted in memory.
CHECKPOINT_INTERVAL = 10


class NoopDecisionLogger:
    """Replacement that does nothing (history DB disabled)."""
    def log_ban(self, ip, rule_desc, duration, timestamp):
        pass
    def log_unban(self, ip, timestamp):
        pass
    def shutdown(self):
        pass


class DecisionLogger:
    """Thread‑safe async logger that writes ban/unban events to a separate history DB."""
    def __init__(self, db_path: str, dry_run: bool = False):
        self.db_path = db_path
        self.dry_run = dry_run
        self.queue: queue.Queue = queue.Queue()
        self._stop = False

        # Start a background thread to consume the queue.
        self._worker = threading.Thread(target=self._writer_loop, daemon=True)
        self._worker.start()

    def _init_db(self):
        """Create the schema if it doesn't exist (called inside the worker thread)."""
        conn = sqlite3.connect(self.db_path)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS decisions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                action TEXT CHECK(action IN ('ban', 'unban')) NOT NULL,
                rule_desc TEXT NOT NULL,
                duration INTEGER NOT NULL,   -- seconds, 0 = permanent
                timestamp REAL NOT NULL      -- Unix time (UTC)
            )
        """)
        conn.commit()
        return conn

    def _writer_loop(self):
        """Continuously drain the queue and write to the history DB."""
        if not self.dry_run:
            conn = self._init_db()
        while not self._stop:
            try:
                event = self.queue.get(timeout=1)
                if event is None:      # poison pill to stop
                    break
                action, ip, rule_desc, duration, ts = event
                if self.dry_run:
                    dt_str = datetime.fromtimestamp(ts, tz=timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
                    print(f"[SIMULATE History] {action.upper()} {ip} - {rule_desc} "
                          f"({duration}s) at {dt_str}")
                else:
                    try:
                        conn.execute(
                            "INSERT INTO decisions (ip, action, rule_desc, duration, timestamp) "
                            "VALUES (?, ?, ?, ?, ?)",
                            (ip, action, rule_desc, duration, ts)
                        )
                        conn.commit()
                    except Exception as e:
                        print(f"[{timestamp()}] ERROR: Failed to write decision log: {e}",
                              file=sys.stderr)
            except queue.Empty:
                continue
        if not self.dry_run:
            conn.close()

    def log_ban(self, ip: str, rule_desc: str, duration: int, timestamp: float):
        """Schedule a ban event for writing."""
        self.queue.put(("ban", ip, rule_desc, duration, timestamp))

    def log_unban(self, ip: str, timestamp: float):
        """Schedule an unban event for writing."""
        # Duration for an unban is irrelevant; store 0.
        self.queue.put(("unban", ip, "ban expired", 0, timestamp))

    def shutdown(self):
        """Gracefully stop the writer thread."""
        self.queue.put(None)       # poison pill
        self._worker.join(timeout=5)


class NftablesManager:
    """
    Manages a dedicated nftables table that holds the banned IPs.
    No other firewall rules are touched, and tools like Docker, ufw or iptables don't touch this table.
    """
    TABLE = "inet caddy_watch"

    def __init__(self, dry_run: bool = False):
        self.dry_run = dry_run

    def _run(self, commands: str) -> bool:
        """Apply nft commands as one transaction: either all of them take effect or none."""
        try:
            result = subprocess.run(["nft", "-f", "-"], input=commands,
                                    capture_output=True, text=True, timeout=30)
            error = result.stderr if result.returncode != 0 else None
        except (OSError, subprocess.SubprocessError) as e:
            error = str(e)
        if error is not None:
            print(f"[{timestamp()}] ERROR: nft failed: {error.strip()[:500]}", file=sys.stderr)
        return error is None

    @staticmethod
    def _set_name(ip: str) -> str:
        return "banned_ipv6" if ":" in ip else "banned_ipv4"

    @staticmethod
    def _element(ip: str, unban_time: float) -> str:
        """Return a set element that expires at unban_time (inf = never)."""
        if unban_time == math.inf:
            return ip
        return f"{ip} timeout {max(1, math.ceil(unban_time - time.time()))}s"

    def rebuild(self, bans: list[tuple[str, float]]) -> bool:
        """Create the table with exactly these (ip, unban_time) bans, replacing an existing one."""
        if self.dry_run:
            print(f"[SIMULATE] Setup nftables table {self.TABLE} with {len(bans)} ban(s)")
            return True

        # "add" keeps "delete" from failing if the table doesn't exist yet
        commands = f"add table {self.TABLE}\ndelete table {self.TABLE}\ntable {self.TABLE} {{\n"
        for set_name, addr_type in (("banned_ipv4", "ipv4_addr"), ("banned_ipv6", "ipv6_addr")):
            elements = [self._element(ip, t) for ip, t in bans if self._set_name(ip) == set_name]
            commands += f"set {set_name} {{\ntype {addr_type}\nflags timeout\ncounter\n"
            if elements:
                commands += f"elements = {{ {', '.join(elements)} }}\n"
            commands += "}\n"
        for hook in ("input", "forward"):
            # Priority -10 runs before the usual filter chains (0)
            commands += (
                f"chain {hook} {{\n"
                f"type filter hook {hook} priority -10; policy accept;\n"
                f"ip saddr @banned_ipv4 counter drop\n"
                f"ip6 saddr @banned_ipv6 counter drop\n"
                f"}}\n"
            )
        return self._run(commands + "}\n")

    def is_active(self) -> bool:
        """Check that the table still exists (e.g. 'nft flush ruleset' removes it)."""
        if self.dry_run:
            return True
        return subprocess.run(["nft", "list", "chain", *self.TABLE.split(), "input"],
                              capture_output=True, timeout=30).returncode == 0

    def ban_ip(self, ip: str, unban_time: float) -> bool:
        """Add an IP to the ban set, or change the timeout of an existing ban."""
        element = f"element {self.TABLE} {self._set_name(ip)}"
        if self.dry_run:
            print(f"[SIMULATE] nft add {element} {{ {self._element(ip, unban_time)} }}")
            return True

        print(f"[{timestamp()}] Banning IP {ip}")
        # Replace the element, because "add" alone may not change the timeout of an existing one
        return self._run(
            f"add {element} {{ {ip} }}\n"
            f"delete {element} {{ {ip} }}\n"
            f"add {element} {{ {self._element(ip, unban_time)} }}\n"
        )

    def unban_ip(self, ip: str) -> bool:
        """Remove an IP from the ban set. It is not an error if it's already gone."""
        element = f"element {self.TABLE} {self._set_name(ip)}"
        if self.dry_run:
            print(f"[SIMULATE] nft delete {element} {{ {ip} }}")
            return True

        print(f"[{timestamp()}] Unbanning IP {ip}")
        return self._run(f"add {element} {{ {ip} }}\ndelete {element} {{ {ip} }}\n")

    def remove_legacy_rules(self):
        """Remove the ban chain and sets that older versions added to the shared filter tables."""
        for family, set_name in (("ip", "banned_ipv4"), ("ip6", "banned_ipv6")):
            legacy_set = subprocess.run(["nft", "list", "set", family, "filter", set_name],
                                        capture_output=True, timeout=30)
            if legacy_set.returncode != 0:
                continue

            print(f"[{timestamp()}] Removing the old ban rules from table {family} filter")
            commands = ""
            for chain in ("input", "forward"):
                result = subprocess.run(["nft", "-j", "list", "chain", family, "filter", chain],
                                        capture_output=True, text=True, timeout=30)
                for item in (parse_json(result.stdout) or {}).get("nftables", []):
                    rule = item.get("rule", {})
                    if {"jump": {"target": "ban"}} in rule.get("expr", []):
                        commands += f"delete rule {family} filter {chain} handle {rule['handle']}\n"
            commands += (
                f"add chain {family} filter ban\n"     # In case only the set is left
                f"flush chain {family} filter ban\n"
                f"delete chain {family} filter ban\n"
                f"delete set {family} filter {set_name}\n"
            )
            self._run(commands)


class Database:
    """Wraps SQLite operations. In dry‑run mode uses an in‑memory DB, never touches disk."""
    def __init__(self, db_path: str, dry_run: bool = False):
        self.dry_run = dry_run
        if dry_run:
            self.conn = sqlite3.connect(":memory:")
        else:
            os.makedirs(os.path.dirname(db_path), exist_ok=True)
            self.conn = sqlite3.connect(db_path)
        self._init_schema()

    def _init_schema(self):
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS bans (
                ip TEXT PRIMARY KEY,
                unban_time REAL,
                rule_desc TEXT
            )
        """)
        self.conn.execute("DROP TABLE IF EXISTS rule_hits")     # From older versions
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.commit()

    def close(self):
        self.conn.close()

    def get_ban(self, ip: str):
        cur = self.conn.execute("SELECT unban_time, rule_desc FROM bans WHERE ip = ?", (ip,))
        return cur.fetchone()

    def add_ban(self, ip: str, unban_time: float, rule_desc: str):
        self.conn.execute(
            "INSERT OR REPLACE INTO bans (ip, unban_time, rule_desc) VALUES (?, ?, ?)",
            (ip, unban_time, rule_desc),
        )
        self.conn.commit()

    def remove_ban(self, ip: str):
        self.conn.execute("DELETE FROM bans WHERE ip = ?", (ip,))
        self.conn.commit()

    def get_expired_bans(self, now: float):
        cur = self.conn.execute("SELECT ip, unban_time FROM bans WHERE unban_time <= ?", (now,))
        return cur.fetchall()

    def get_active_bans(self):
        now = time.time()
        cur = self.conn.execute("SELECT ip, unban_time FROM bans WHERE unban_time > ?", (now,))
        return cur.fetchall()


class RuleEngine:
    """Loads, stores, and applies detection rules."""
    SUPPORTED_FIELDS = (
        "request.uri",
        "request.host",
        "request.headers.User-Agent",
        "request.headers.Accept-Language",
        "status",
        "resp_headers.Content-Type"
    )

    def __init__(self, rules_file: str):
        self.rules_file = rules_file
        self.rules = []

    def load(self):
        with open(self.rules_file, "r") as f:
            rules = json.load(f)

        rule_ids = set()
        required_base = {"pattern", "threshold", "window", "ban_duration", "description"}
        for i, rule in enumerate(rules):
            # Set defaults
            rule.setdefault("type", "json_access")
            rule.setdefault("tags", [])

            # Validate common keys
            missing = required_base - set(rule.keys())
            if missing:
                raise ValueError(f"Rule {i} missing keys: {missing}")

            # Hits are stored under this ID, so it must not depend on the rule's position
            rule["_id"] = rule["description"]
            if rule["_id"] in rule_ids:
                rule["_id"] += f" #{i}"
            rule_ids.add(rule["_id"])

            if rule["threshold"] < 1 or rule["window"] <= 0 or rule["ban_duration"] < 0:
                raise ValueError(f"Rule {i}: threshold and window must be positive, "
                                 f"and ban_duration must be 0 (permanent) or more")

            # Type-specific validation
            if rule["type"] == "json_access":
                if "field" not in rule:
                    raise ValueError(f"Rule {i} (json_access): missing 'field'")
                if rule["field"] not in self.SUPPORTED_FIELDS:
                    raise ValueError(f"Rule {i}: unsupported field '{rule['field']}'")
                try:
                    rule["_compiled"] = re.compile(rule["pattern"])
                except re.error as e:
                    raise ValueError(f"Rule {i}: invalid regex '{rule['pattern']}': {e}")

            elif rule["type"] == "plaintext":
                try:
                    compiled = re.compile(rule["pattern"])
                except re.error as e:
                    raise ValueError(f"Rule {i}: invalid regex '{rule['pattern']}': {e}")
                if "ip" not in compiled.groupindex:
                    raise ValueError(
                        f"Rule {i} (plaintext): pattern must contain a named capture group 'ip' "
                        f"(e.g. (?P<ip>\\\\S+)) to extract the offending IP address"
                    )
                rule["_compiled"] = compiled

            else:
                raise ValueError(f"Rule {i}: unknown type '{rule['type']}'. "
                                 f"Must be 'json_access' or 'plaintext'")

        self.rules = rules

        return len(self.rules)

    def extract_field(self, parsed_log: dict, field: str) -> str | None:
        """Dotted path access, e.g. 'request.headers.User-Agent'."""
        parts = field.split(".")
        obj = parsed_log
        try:
            for p in parts:
                obj = obj[p]
            if isinstance(obj, list):
                return ", ".join(obj)
            return str(obj)
        except (KeyError, TypeError):
            # Treat a missing User-Agent header like an empty one.
            if field == "request.headers.User-Agent":
                return ""
            return None

    def evaluate(self, parsed_log: dict) -> list[dict]:
        """Return every matching JSON access rule."""
        matches = []
        values = {field: value[:MAX_FIELD_LENGTH] for field in self.SUPPORTED_FIELDS
                  if (value := self.extract_field(parsed_log, field)) is not None}

        # Also check URI rules against the decoded path (/%2eenv -> /.env).
        # The query stays encoded, or ordinary searches would look like exploits.
        uri = values.get("request.uri", "")
        path, sep, query = uri.partition("?")
        decoded_uri = unquote(path) + sep + query

        for rule in self.rules:
            if rule.get("type") != "json_access":
                continue
            value = values.get(rule["field"])
            if value is None:
                continue
            found = rule["_compiled"].search(value)
            if not found and rule["field"] == "request.uri" and decoded_uri != uri:
                found = rule["_compiled"].search(decoded_uri)
            if found:
                matches.append(rule)
        return matches

    def evaluate_plaintext(self, line: str) -> list[tuple[dict, str]]:
        """
        Return (rule_dict, ip_address) for every matching plaintext rule.
        The IP is extracted from the named group 'ip' in the regex.
        """
        hits = []
        for rule in self.rules:
            if rule.get("type") != "plaintext":
                continue
            m = rule["_compiled"].search(line)
            if m:
                ip = m.group("ip")
                hits.append((rule, ip))
        return hits

    def max_window(self) -> int:
        """Return the largest window across all rules (JSON + plaintext)."""
        if not self.rules:
            return 3600
        return max(r["window"] for r in self.rules)


class HitCounter:
    """
    Counts the rule hits of each IP in memory. They only matter for a short time,
    so losing them on a restart is fine, and a flood of requests causes no disk writes.
    """
    def __init__(self):
        self._times = {}    # (ip, rule ID) -> times of the last hits, never more than the threshold

    def add(self, ip: str, rule: dict, now: float) -> bool:
        """Count a hit. If the IP reached the threshold, return True and start again from zero."""
        key = (ip, rule["_id"])
        times = self._times.setdefault(key, [])
        times.append(now)
        if len(times) < rule["threshold"]:
            return False
        if times[0] > now - rule["window"]:
            del self._times[key]
            return True
        del times[0]
        return False

    def cleanup(self, max_window: float):
        """Forget hits that are too old for any rule."""
        oldest = time.time() - max_window
        self._times = {key: times for key, times in self._times.items() if times[-1] > oldest}


class LogDetector:
    @staticmethod
    def find_log_path(container_name: str) -> str:
        try:
            inspect = subprocess.check_output(
                ["docker", "inspect", container_name],
                stderr=subprocess.DEVNULL, text=True, timeout=30,
            )
            data = json.loads(inspect)
            if not data:
                raise RuntimeError(f"Container '{container_name}' not found")
            log_path = data[0].get("LogPath")
            if not log_path or not os.path.isfile(log_path):
                raise RuntimeError(f"No LogPath for container '{container_name}'")
            return log_path
        except (OSError, subprocess.SubprocessError) as e:
            raise RuntimeError(f"docker inspect failed: {e}") from e


def start_ping_listener(get_status):
    """Starts a non-blocking background thread that answers caddy-manage ping requests with get_status()."""
    if os.path.exists(SOCKET_PATH):
        try:
            os.unlink(SOCKET_PATH)
        except OSError:
            pass

    def listener():
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.bind(SOCKET_PATH)
            s.listen(5)
            # Ensure the management script can read/write to the socket if running under different users
            os.chmod(SOCKET_PATH, 0o666)
            while True:
                try:
                    conn, _ = s.accept()
                    with conn:
                        conn.settimeout(2)      # An idle client must not block the others
                        data = conn.recv(1024)
                        if data == b"ping":
                            conn.sendall(get_status().encode())
                except Exception:
                    pass

    t = threading.Thread(target=listener, daemon=True)
    t.start()


class CaddyWatch:
    def __init__(self, args: argparse.Namespace):
        self.dry_run = args.dry_run
        self.silent = args.silent
        self._shutdown_event = threading.Event()

        # Load configuration from JSON
        config = load_config(args.config)
        self.poll_interval = config["poll_interval"]
        self.unban_check_interval = config["unban_check_interval"]
        self.container_name = config["container_name"]
        self.log_path = config["log_path"]           # None = auto-detect
        self.auto_detect_log = not self.log_path
        self.resume_progress = config["resume_progress"]
        self.allowlist = config["allowlist"]

        # Paths
        self.rules_file = config["rules_file"]
        self.db_path = config["db_path"]
        self.history_db_path = config["history_db_path"]

        # Decision history logger (enable/disable)
        if config["history_db_enable"] and not self.dry_run:
            self.decision_log = DecisionLogger(self.history_db_path, dry_run=False)
        else:
            self.decision_log = NoopDecisionLogger()

        # Components
        self.nft = NftablesManager(dry_run=self.dry_run)
        self.db = Database(self.db_path, dry_run=self.dry_run)
        self.rules_engine = RuleEngine(self.rules_file)
        self.hits = HitCounter()

        # State for log tailing
        self._log_file = None
        self.last_inode = None
        self.last_offset = 0
        self._partial_lines = {}    # stream name -> start of a line split by Docker
        self._saved_checkpoint = None
        self._next_checkpoint = 0
        self._last_poll = time.monotonic()

    def _ensure_checkpoint_table(self):
        """Create the checkpoint table (single row) in the history DB."""
        conn = sqlite3.connect(self.history_db_path)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS checkpoint (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                inode INTEGER NOT NULL,
                offset INTEGER NOT NULL,
                log_path TEXT NOT NULL
            )
        """)
        conn.commit()
        conn.close()

    def _save_checkpoint(self, force: bool = False):
        """Upsert the current inode/offset into the checkpoint table, if it changed and is due."""
        if not self.resume_progress or self.dry_run or self.last_inode is None:
            return
        if not force and time.monotonic() < self._next_checkpoint:
            return
        if self._partial_lines:
            return      # Don't resume in the middle of a line that Docker split
        self._next_checkpoint = time.monotonic() + CHECKPOINT_INTERVAL
        checkpoint = (self.last_inode, self.last_offset, self.log_path)
        if checkpoint == self._saved_checkpoint:
            return
        conn = sqlite3.connect(self.history_db_path)
        conn.execute(
            "INSERT OR REPLACE INTO checkpoint (id, inode, offset, log_path) "
            "VALUES (1, ?, ?, ?)",
            checkpoint
        )
        conn.commit()
        conn.close()
        self._saved_checkpoint = checkpoint

    def _load_checkpoint(self):
        """Continue at the saved offset if the checkpoint belongs to the open log file."""
        conn = sqlite3.connect(self.history_db_path)
        row = conn.execute("SELECT inode, offset, log_path FROM checkpoint WHERE id = 1").fetchone()
        conn.close()
        if row and row[0] == self.last_inode and row[2] == self.log_path:
            self.last_offset = row[1]
            self._log(f"Resumed from checkpoint - offset {self.last_offset}")
        else:
            self._log("Starting from beginning (new inode or no valid checkpoint)")

    def _open_log(self):
        """Open the current log file and start at its beginning."""
        if self._log_file:
            if self._log_file.name != self.log_path:
                self._partial_lines.clear()     # Different container
            self._log_file.close()
        self._log_file = open(self.log_path, "rb")
        self.last_inode = os.fstat(self._log_file.fileno()).st_ino
        self.last_offset = 0

    def _read_log(self):
        """Process the complete lines added to the open log file since the last call."""
        if self._log_file is None:
            return
        size = os.fstat(self._log_file.fileno()).st_size
        if self.last_offset > size:
            self._log("Log truncated, resetting offset.", force=True)
            self._open_log()    # Reopen, or stale buffered data could be read again

        # Binary files are split on b"\n" only. str.splitlines() also splits on
        # characters like U+0085, which a client can put into a header.
        self._log_file.seek(self.last_offset)
        for count, line in enumerate(self._log_file, start=1):
            if not line.endswith(b"\n") or self._shutdown_event.is_set():
                break   # Leave an incomplete last line for the next poll
            self.last_offset += len(line)
            try:
                self._process_line(line.decode("utf-8", errors="replace"))
            except Exception as e:
                self._log_error(f"Failed to process line: {e}")
            if count % 1000 == 0:
                # Don't wait for the end of a long backlog
                self._last_poll = time.monotonic()
                self._save_checkpoint()
            if self.last_offset >= size:
                break

    def _poll_log(self):
        """Read new log lines, following log rotation and container recreation."""
        if self.auto_detect_log and not os.path.exists(self.log_path):
            # The container was recreated, so its log has a new path
            self.log_path = LogDetector.find_log_path(self.container_name)
            self._log(f"New log file: {self.log_path}", force=True)

        current_inode = os.stat(self.log_path).st_ino if os.path.exists(self.log_path) else None
        self._read_log()    # After a rotation, this reads the rest of the old file
        if current_inode is not None and current_inode != self.last_inode:
            self._log("Log rotated or new inode, resetting offset.", force=True)
            self._open_log()
            self._read_log()

    def _log(self, msg: str, force: bool = False):
        if not self.silent or force:
            print(f"[{timestamp()}] {msg}")

    def _log_error(self, msg: str):
        print(f"[{timestamp()}] ERROR: {msg}", file=sys.stderr)

    def _is_allowlisted(self, ip: str) -> bool:
        address = ipaddress.ip_address(ip)
        return any(address in network for network in self.allowlist)

    def _status(self) -> str:
        """Answer for 'caddy-manage.py ping'."""
        age = time.monotonic() - self._last_poll
        if age > 30 + 10 * self.poll_interval:
            return f"The log was last read {age:.0f}s ago. Check the output of caddy-watch."
        return "pong!"

    def _handle_matches(self, ip: str, matched: list[dict],
                        event_time: float = None):
        """
        Process rule matches for a given IP - ban if threshold exceeded.
        If several rules trigger, the longest ban wins.
        event_time: Unix timestamp of the log line (or None to use current time).
        """
        if self._is_allowlisted(ip):
            return
        now = event_time if event_time is not None else time.time()

        triggered = [rule for rule in matched if self.hits.add(ip, rule, now)]  # use actual event time
        if not triggered:
            return

        def ban_length(r):
            return r["ban_duration"] if r["ban_duration"] > 0 else math.inf

        rule = max(triggered, key=ban_length)
        unban_time = now + ban_length(rule)
        if unban_time <= time.time():
            return      # Old event, the ban would already be over

        existing = self.db.get_ban(ip)
        if existing and existing[0] > time.time() and unban_time <= existing[0] + MIN_BAN_EXTENSION:
            self._log(f"IP {ip} already banned, skipping new hit.")
            return

        if not self.nft.ban_ip(ip, unban_time):
            # The table was probably removed by something else. Restore it and try again.
            if not self._restore_bans() or not self.nft.ban_ip(ip, unban_time):
                self._log_error(f"Could not ban {ip}, will retry when it triggers a rule again.")
                return
        self.db.add_ban(ip, unban_time, rule["description"])
        self.decision_log.log_ban(ip, rule["description"], rule["ban_duration"], now)

    def _process_line(self, line: str):
        line = line.strip()
        if not line:
            return

        entry = parse_json(line)

        # Unwrap Docker's envelope. Docker splits lines longer than 16 KB into
        # several records, and only the last one ends with a newline.
        if isinstance(entry, dict) and isinstance(entry.get("log"), str):
            stream = entry.get("stream")
            text = self._partial_lines.pop(stream, "") + entry["log"]
            if not text.endswith("\n"):
                self._partial_lines[stream] = text
                return
            line = text.strip()
            entry = parse_json(line)

        if isinstance(entry, dict):
            logger = entry.get("logger")
            if not isinstance(logger, str):
                return
            if logger.startswith("http.log.access"):
                self._process_access_log(entry)
            elif logger == "http.stdlib":
                # TLS handshake errors. Match only the message, never the whole
                # line, so that client-supplied text can't trigger these rules.
                self._process_plaintext(str(entry.get("msg", "")), self._event_time(entry))
        elif entry is None:
            self._process_plaintext(line)

    def _process_access_log(self, entry: dict):
        """Apply the JSON rules to a Caddy access log entry."""
        # Caddy >= 2.5 provides the IP and port separately.
        # Use remote_ip because Caddy directly receives connections.
        ip = normalize_ip(entry.get("request", {}).get("remote_ip"))
        if ip is None:
            return

        matched = self.rules_engine.evaluate(entry)
        if matched:
            self._handle_matches(ip, matched, self._event_time(entry))

    def _process_plaintext(self, text: str, event_time: float = None):
        """Apply the plaintext rules to a log message."""
        for rule, raw_ip in self.rules_engine.evaluate_plaintext(text):
            ip = normalize_ip(raw_ip)
            if ip is not None:
                self._handle_matches(ip, [rule], event_time)

    @staticmethod
    def _event_time(entry: dict) -> float | None:
        """Return the Unix timestamp of a Caddy log entry, or None if it uses another time format."""
        ts = entry.get("ts")
        return ts if isinstance(ts, (int, float)) else None

    def _restore_bans(self) -> bool:
        """Load all active bans from the database into the firewall."""
        bans = []
        for ip, unban_time in self.db.get_active_bans():
            if normalize_ip(ip) == ip and not self._is_allowlisted(ip):
                bans.append((ip, unban_time))
            else:
                self._log(f"Removing invalid or allowlisted ban entry {ip!r}", force=True)
                self.db.remove_ban(ip)
        self._log(f"Loading {len(bans)} ban(s) into the firewall.", force=True)
        return self.nft.rebuild(bans)

    def _unban_expired(self):
        """Remove expired bans from the database and the firewall."""
        for ip, _ in self.db.get_expired_bans(time.time()):
            self.db.remove_ban(ip)
            self.nft.unban_ip(ip)
            self.decision_log.log_unban(ip, time.time())

    def run(self):
        # Root check (unless dry-run)
        if not self.dry_run and os.geteuid() != 0:
            print("caddy-watch must be run as root. Use --dry-run to test.", file=sys.stderr)
            sys.exit(1)

        # Detect log path
        if self.auto_detect_log:
            try:
                self.log_path = LogDetector.find_log_path(self.container_name)
            except RuntimeError as e:
                self._log_error(str(e))
                sys.exit(1)
        self._log(f"Log file: {self.log_path}")

        # Load rules
        try:
            num = self.rules_engine.load()
        except (OSError, ValueError) as e:
            self._log_error(f"Could not load the rules: {e}")
            sys.exit(1)
        self._log(f"Loaded {num} rule(s).")

        # Init nftables and re-apply existing bans
        if not self.dry_run:
            if not self._restore_bans():
                self._log_error("Could not set up nftables.")
                sys.exit(1)
            self.nft.remove_legacy_rules()
            start_ping_listener(self._status)

        # Signal handlers
        def handle_shutdown(signum, frame):
            self._log("Shutdown signal received. Stopping gracefully.", force=True)
            self._shutdown_event.set()

        signal.signal(signal.SIGTERM, handle_shutdown)
        signal.signal(signal.SIGINT, handle_shutdown)

        self._log(f"caddy-watch started (polling every {self.poll_interval}s).", force=True)

        # Open the log, with optional checkpoint resume
        use_checkpoint = self.resume_progress and not self.dry_run
        if use_checkpoint:
            self._ensure_checkpoint_table()
        if os.path.exists(self.log_path):
            self._open_log()
            if use_checkpoint:
                self._load_checkpoint()
        else:
            self._log("Log file not found, will wait for it.")

        next_unban_check = 0
        try:
            while not self._shutdown_event.is_set():
                try:
                    if time.monotonic() >= next_unban_check:
                        self._unban_expired()
                        if not self.nft.is_active():
                            self._log_error("The nftables table is gone, restoring it.")
                            self._restore_bans()
                        next_unban_check = time.monotonic() + self.unban_check_interval

                    self._poll_log()
                    self._last_poll = time.monotonic()
                    self._save_checkpoint()
                    self.hits.cleanup(self.rules_engine.max_window())

                except Exception as e:
                    self._log_error(f"Main loop error: {e}")
                    self._shutdown_event.wait(self.poll_interval * 5)

                # Short sleep or exit if shutdown requested
                self._shutdown_event.wait(self.poll_interval)

        finally:
            # Graceful shutdown
            self._log("Shutting down workers...", force=True)
            self._shutdown_event.set()
            self._save_checkpoint(force=True)
            self.db.close()
            self.decision_log.shutdown()
            self._log("Shutdown complete.", force=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="caddy-watch - Caddy log watcher")
    parser.add_argument("--dry-run", action="store_true",
                        help="Simulate actions, no nftables, DB or checkpoint changes")
    parser.add_argument("--silent", action="store_true",
                        help="Suppress all output except errors")
    parser.add_argument("--config",
                        help="Path to JSON configuration file (default: config.json in the "
                             "current directory or next to this script)")
    args = parser.parse_args()

    # Show messages in the systemd journal right away
    sys.stdout.reconfigure(line_buffering=True)

    watcher = CaddyWatch(args)
    watcher.run()
