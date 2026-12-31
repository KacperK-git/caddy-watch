#!/usr/bin/env python3
"""
caddy-analyze - analyze Caddy access logs and help to add or change caddy-watch rules.
Commands:
  report           Show suspicious traffic that your rules don't catch (default)
  rules            Review every rule: what it catches, whom it could hit by mistake, what to change
  test             Try a new rule, or a change to an existing one, on the log
  suggest          Suggest new rules, already tested on the log
  ip <IP|NETWORK>  Show everything one IP or network did
  match <URI>      Show which rules match a URI (doesn't need a log)
  top              Show the most common IPs, URIs, User-Agents, searches, ...

Read-only: it never bans anyone and never changes a file. It uses the log parser and
the rule engine of caddy-watch.py, so its results match what the daemon does.
"""

import argparse
import contextlib
import gzip
import importlib.util
import io
import ipaddress
import json
import os
import re
import signal
import sqlite3
import statistics
import sys
import tempfile
import time
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from urllib.parse import unquote, unquote_plus

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

FIELDS = {
    "uri": "request.uri",
    "host": "request.host",
    "ua": "request.headers.User-Agent",
    "lang": "request.headers.Accept-Language",
    "status": "status",
    "content-type": "resp_headers.Content-Type",
}
NORMAL_METHODS = {"GET", "HEAD", "POST", "OPTIONS"}
# Browsers and honest bots ask for these by themselves, so a 404 means nothing
COMMON_FILES = re.compile(
    r"(?i)^/(?:favicon\.|robots\.txt|sitemap|ads\.txt|apple-touch-icon|browserconfig\.xml|"
    r"manifest\.json|site\.webmanifest|opensearch\.xml|\.well-known(?:/|$))"
)
PAGE_ASSET = re.compile(r"(?i)\.(?:css|m?js)$")
STATIC_FILE = re.compile(r"(?i)\.(?:css|m?js|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|html?|txt|xml|json)$")
TLS_ERROR = re.compile(r"TLS handshake error from (\S+):\d+: (.*)")


def load_caddy_watch():
    """Import caddy-watch.py, which can't be imported normally because of the hyphen."""
    path = os.path.join(SCRIPT_DIR, "caddy-watch.py")
    if not os.path.isfile(path):
        sys.exit(f"❌ caddy-watch.py must be in the same directory ({SCRIPT_DIR}).")
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("caddy_watch", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cw = load_caddy_watch()


# --------------------------------------------------------------------------- reading the log

class Request:
    """One access log entry, or one TLS error (method 'TLS')."""
    __slots__ = ("ts", "ip", "method", "host", "uri", "status", "ua", "lang", "ctype", "sec_fetch", "rules")

    def __init__(self, ts, ip, method="", host="", uri="", status=0, ua="", lang="", ctype="",
                 sec_fetch=False, rules=()):
        self.ts, self.ip, self.method, self.host, self.uri = ts, ip, method, host, uri
        self.status, self.ua, self.lang, self.ctype = status, ua, lang, ctype
        self.sec_fetch, self.rules = sec_fetch, rules

    @property
    def path(self):
        return unquote(self.uri.partition("?")[0])

    @property
    def failed(self):
        """The client asked for something that isn't there or isn't allowed (401 is a normal login prompt)."""
        return 400 <= self.status < 500 and self.status != 401 and not COMMON_FILES.search(self.path)

    def entry(self):
        """Return the parts of the log entry that rules can look at."""
        headers = {}
        if self.ua:
            headers["User-Agent"] = [self.ua]
        if self.lang:
            headers["Accept-Language"] = [self.lang]
        entry = {"request": {"uri": self.uri, "host": self.host, "headers": headers}, "status": self.status}
        if self.ctype:
            entry["resp_headers"] = {"Content-Type": [self.ctype]}
        return entry


class LogReader(cw.CaddyWatch):
    """Uses the daemon's line decoding, but collects the requests instead of banning anyone."""

    def __init__(self, engine):     # The daemon's __init__ would open databases
        self._partial_lines = {}
        self.engine = engine
        self.requests = []
        self.tls_errors = Counter()     # TLS errors that no rule matches
        self.lines = self.skipped_ips = self.without_time = self.broken = 0
        self._last_time = 0

    def read(self, path):
        opener = gzip.open if path.endswith(".gz") else open
        with sys.stdin.buffer if path == "-" else opener(path, "rb") as f:
            for line in f:
                self.lines += 1
                try:
                    self._process_line(line.decode("utf-8", errors="replace"))
                except Exception:
                    self.broken += 1

    def _time(self, ts):
        if ts is None:
            self.without_time += 1
            return self._last_time
        self._last_time = ts
        return ts

    def _process_access_log(self, entry):
        request = entry["request"]
        ip = cw.normalize_ip(request.get("remote_ip"))
        if ip is None:
            self.skipped_ips += 1
            return
        field = self.engine.extract_field
        status = entry.get("status")
        self.requests.append(Request(
            self._time(self._event_time(entry)), ip,
            sys.intern(str(request.get("method", ""))), sys.intern(str(request.get("host", ""))),
            sys.intern(field(entry, FIELDS["uri"]) or ""),
            status if isinstance(status, int) else 0,
            sys.intern(field(entry, FIELDS["ua"]) or ""), sys.intern(field(entry, FIELDS["lang"]) or ""),
            sys.intern(field(entry, FIELDS["content-type"]) or ""),
            any(name.startswith("Sec-Fetch-") for name in request.get("headers") or {}),
            tuple(self.engine.evaluate(entry)),
        ))

    def _process_plaintext(self, text, event_time=None):
        found = TLS_ERROR.search(text)
        rules = self.engine.evaluate_plaintext(text)
        if not found and not rules:
            return
        ip = cw.normalize_ip(rules[0][1] if rules else found.group(1))
        if ip is None:
            self.skipped_ips += 1
            return
        message = found.group(2) if found else text
        if not rules:
            self.tls_errors[re.sub(r"'.*?'|\[.*?\]", "...", message)] += 1
        self.requests.append(Request(self._time(event_time), ip, "TLS", uri=message,
                                     rules=tuple(rule for rule, _ in rules)))


def make_engine(rules):
    """Create a rule engine from a list of rules, with the daemon's own validation."""
    with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
        json.dump([{k: v for k, v in rule.items() if not k.startswith("_")} for rule in rules], f)
        f.flush()
        engine = cw.RuleEngine(f.name)
        engine.load()
    return engine


# --------------------------------------------------------------------------- judging clients

class Client:
    """Everything one IP did, and what that says about it."""

    def __init__(self, ip, requests):
        self.ip = ip
        self.requests = requests
        self.http = [r for r in requests if r.method != "TLS"]
        self.failed = [r for r in self.http if r.failed]
        ok = [r for r in self.http if 200 <= r.status < 400]

        # Browsers send a language, and load a page's scripts and styles or send Sec-Fetch headers.
        # Scanners usually do neither, and most of their requests fail.
        self.is_visitor = (
            bool(ok) and len(self.failed) * 2 < len(self.http)
            and any(r.ua.startswith("Mozilla/") and r.lang for r in ok)
            and any(r.sec_fetch or PAGE_ASSET.search(r.path) for r in ok)
        )
        # Only successful requests, e.g. monitoring, feed readers, API clients
        self.is_harmless = self.is_visitor or (bool(ok) and len(ok) == len(self.http))
        self.reasons = []
        self.score = 0
        if not self.is_visitor:
            self._judge()
        self.is_suspicious = self.score >= 3

    def _add(self, points, reason):
        self.score += points
        self.reasons.append(reason)

    def _judge(self):
        total, failed = len(self.http), len(self.failed)
        paths = {r.path for r in self.failed}
        if failed >= 3 and failed * 2 >= total:
            self._add(3, f"{failed} of {total} requests failed")
        elif failed and failed == total:
            self._add(2, "its only request failed" if total == 1 else f"all {total} requests failed")
        if len(paths) >= 5:
            self._add(2, f"tried {len(paths)} different paths that don't exist")
        methods = {r.method for r in self.http} - NORMAL_METHODS
        if methods:
            self._add(3, f"unusual method {display(', '.join(sorted(methods)), 40)}")
        if any(re.search(r"(?i)%2e|%2f|%5c|%00|%25", r.uri.partition("?")[0]) for r in self.http):
            self._add(3, "hides characters in the path")
        if any(is_ip_host(r.host) for r in self.http):
            self._add(2, "used the server's IP instead of a domain")
        busiest = max(peaks(((r.ts, self.ip) for r in self.http), 60).values(), default=0)
        if busiest >= 120:
            self._add(2, f"{busiest} requests in one minute")
        if any(not r.ua for r in self.http):
            self._add(2, "no User-Agent")
        elif any(not r.ua.startswith("Mozilla/") for r in self.http):
            self._add(1, "User-Agent is not a browser")
        elif any("(" not in r.ua or not r.lang for r in self.http):
            self._add(1, "pretends to be a browser")     # Real ones send their system and a language
        tls = len(self.requests) - total
        if tls:
            self._add(3 if tls >= 3 else 1, f"{tls} failed TLS handshake(s)")

    @property
    def kind(self):
        if self.is_visitor:
            return "looks like a real visitor"
        if self.is_suspicious:
            return "suspicious"
        return "only successful requests" if self.is_harmless else "unclear"


def is_ip_host(host):
    try:
        ipaddress.ip_address(re.sub(r"^\[|\]?:\d+$|\]$", "", host) if host.count(":") != 1 else host.partition(":")[0])
        return True
    except ValueError:
        return False


def peaks(hits, window):
    """
    Return dict IP -> most hits within any time window, for (timestamp, IP) pairs in time order.
    An IP triggers a rule exactly if this reaches the rule's threshold.
    """
    recent, best = defaultdict(deque), Counter()
    for ts, ip in hits:
        times = recent[ip]
        times.append(ts)
        while times[0] <= ts - window:
            times.popleft()
        best[ip] = max(best[ip], len(times))
    return best


class Analysis:
    """The log, the clients in it, and what the current rules do with them."""

    def __init__(self, reader, rules, allowlist):
        self.reader = reader
        self.rules = rules
        self.requests = [r for r in sorted(reader.requests, key=lambda r: r.ts)
                         if not any(ipaddress.ip_address(r.ip) in network for network in allowlist)]
        self.allowlisted = len(reader.requests) - len(self.requests)

        by_ip = defaultdict(list)
        hits = defaultdict(list)
        for r in self.requests:
            by_ip[r.ip].append(r)
            for rule in r.rules:
                hits[rule["_id"]].append((r.ts, r.ip))
        self.clients = {ip: Client(ip, requests) for ip, requests in by_ip.items()}

        self.hits = hits
        self.peaks = {rule["_id"]: peaks(hits[rule["_id"]], rule["window"]) for rule in rules}
        self.caught_by = defaultdict(list)      # IP -> rules that ban it
        for rule in rules:
            for ip, count in self.peaks[rule["_id"]].items():
                if count >= rule["threshold"]:
                    self.caught_by[ip].append(rule)

    def new_rule_peaks(self, rule):
        """Return (matching requests, peaks) for a rule that is not in the rules file."""
        engine = make_engine([rule])
        matching = [r for r in self.requests if r.method != "TLS" and engine.evaluate(r.entry())]
        return matching, peaks(((r.ts, r.ip) for r in matching), rule["window"])

    def visitors(self, ips):
        return {ip for ip in ips if self.clients[ip].is_visitor}

    def harmless(self, ips):
        return {ip for ip in ips if self.clients[ip].is_harmless}

    def suspicious(self, ips):
        return {ip for ip in ips if self.clients[ip].is_suspicious}


def triggered(ip_peaks, threshold):
    return {ip for ip, count in ip_peaks.items() if count >= threshold}


# --------------------------------------------------------------------------- output helpers

def display(value, limit=None):
    """Make untrusted log values safe to print in a terminal, and shorten them."""
    value = "".join(c if c.isprintable() else ascii(c)[1:-1] for c in str(value))
    return value[:limit - 3] + "..." if limit and len(value) > limit else value


def utc(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def duration_text(seconds):
    for size, unit in ((86400, "d"), (3600, "h"), (60, "min")):
        if seconds >= size:
            return f"{seconds / size:.1f}".removesuffix(".0") + f" {unit}"
    return f"{seconds:.0f} s"


def plural(count, word):
    return f"{count} {word}" + ("" if count == 1 else "s")


def heading(title):
    print(f"\n{title}\n" + "-" * 90)


def status_text(requests):
    counts = Counter(r.status for r in requests)
    return ", ".join(f"{status or 'none'}: {n}" for status, n in counts.most_common(6))


def print_examples(requests, limit=3, field="uri"):
    counts = Counter(getattr(r, field) for r in requests)
    for value, count in counts.most_common(limit):
        print(f"      {count:5d}x  {display(value, 100) or '(empty)'}")
    if len(counts) > limit:
        print(f"             ... and {len(counts) - limit} more")


def print_clients(analysis, ips, limit):
    """Print clients, worst first. IPs that failed on the same paths are shown together."""
    groups = defaultdict(list)
    for ip in ips:
        client = analysis.clients[ip]
        paths = frozenset(r.path.lower() for r in client.failed)
        groups[paths or ip].append(client)
    ordered = sorted(groups.values(), key=lambda g: (-len(g), -max(c.score for c in g), g[0].ip))
    for group in ordered[:limit]:
        group.sort(key=lambda c: (-c.score, c.ip))
        client = group[0]
        names = ", ".join(c.ip for c in group[:3]) + (f" and {len(group) - 3} more" if len(group) > 3 else "")
        requests = [r for c in group for r in c.failed or c.requests]
        print(f"   {names}" + (f"   ({len(group)} IPs, same behaviour)" if len(group) > 1 else ""))
        print(f"      {plural(len(client.requests), 'request')}" + (" each: " if len(group) > 1 else ": ")
              + ("; ".join(client.reasons) or client.kind))
        print_examples(requests, 3)
    if len(ordered) > limit:
        print(f"   ... and {plural(len(ordered) - limit, 'more group')} (use --top to see them)")


def print_summary(analysis):
    reader, requests = analysis.reader, analysis.requests
    if not requests:
        sys.exit("❌ No access log entries found. Is this a Caddy log with access logging enabled?")
    kinds = Counter(client.kind for client in analysis.clients.values())
    kinds["look like real visitors"] = kinds.pop("looks like a real visitor", 0)
    first, last = requests[0].ts, requests[-1].ts
    print(f"Log:      {utc(first)} to {utc(last)} UTC ({duration_text(last - first)})")
    print(f"Requests: {len(requests)} from {len(analysis.clients)} IPs")
    print(f"IPs:      " + ", ".join(f"{n} {kind}" for kind, n in kinds.most_common() if n))
    print(f"Rules:    {len(analysis.rules)}, they would ban {plural(len(analysis.caught_by), 'IP')} in this log")
    if reader.without_time:
        print(f"⚠️  {reader.without_time} entries have no Unix timestamp, so thresholds can't be checked reliably.")
    if reader.broken or reader.skipped_ips or analysis.allowlisted:
        print(f"Skipped:  {reader.broken} broken lines, {reader.skipped_ips} from local addresses, "
              f"{analysis.allowlisted} from allowlisted IPs")


# --------------------------------------------------------------------------- report

def network_of(ip):
    return str(ipaddress.ip_network(f"{ip}/{48 if ':' in ip else 24}", strict=False))


def rhythm(times):
    """Return the interval if something happens on a timer, otherwise None."""
    times = sorted(times)
    gaps = [b - a for a, b in zip(times, times[1:]) if b - a > 60]
    if len(gaps) < 8:
        return None

    def multiples(interval):
        """Return the gaps that are 1 to 6 times the interval, because some requests may be missing."""
        return [g for g in gaps if 0.85 < g / interval < 6.15 and abs(g / interval - round(g / interval)) < 0.15]

    best = max((multiples(gap) for gap in sorted(gaps)[:100]), key=len)
    if len(best) < 0.8 * len(gaps):
        return None
    interval = min(best)
    return statistics.median(g / round(g / interval) for g in best)


def find_groups(analysis):
    """Find the same User-Agent and language on many IPs that don't behave like browsers."""
    groups = defaultdict(set)
    for r in analysis.requests:
        if r.method != "TLS":
            groups[(r.ua, r.lang)].add(r.ip)
    result = []
    for (ua, lang), ips in groups.items():
        requests = [r for ip in ips for r in analysis.clients[ip].http if (r.ua, r.lang) == (ua, lang)]
        if len(ips) >= 5 and len(analysis.visitors(ips)) < len(ips) * 0.1 and len(requests) <= 5 * len(ips):
            result.append((ua, lang, ips, requests))
    return sorted(result, key=lambda g: -len(g[2]))


def cmd_report(analysis, args):
    print_summary(analysis)
    missed = analysis.suspicious(analysis.clients) - analysis.caught_by.keys()

    heading("🔍 Suspicious IPs that no rule catches")
    if missed:
        print_clients(analysis, missed, args.top)
    else:
        print("   None.")

    heading("🎯 Failing paths that no rule catches, requested by several IPs")
    paths = defaultdict(list)
    for r in analysis.requests:
        if r.method != "TLS" and r.failed and r.ip not in analysis.caught_by:
            paths[r.path.lower()].append(r)
    shared = [(len({r.ip for r in rs}), path, rs) for path, rs in paths.items() if len({r.ip for r in rs}) >= 3]
    for ips, path, requests in sorted(shared, key=lambda x: (-x[0], x[1]))[:args.top]:
        visitors = len(analysis.visitors({r.ip for r in requests}))
        note = f"  ({visitors} look like real visitors, maybe a broken link)" if visitors else ""
        print(f"   {ips:4d} IPs  {display(path, 70)}  [{status_text(requests)}]{note}")
    if not shared:
        print("   None.")

    heading("👥 Same client on many IPs (likely one actor with changing addresses)")
    groups = find_groups(analysis)
    for ua, lang, ips, requests in groups[:args.top]:
        first_seen = {}
        for r in requests:
            first_seen.setdefault(r.ip, r.ts)
        interval = rhythm(first_seen.values())
        caught = ips & analysis.caught_by.keys()
        rules = Counter(rule["_id"] for ip in caught for rule in analysis.caught_by[ip])
        print(f"   {plural(len(ips), 'IP')} in {len({network_of(ip) for ip in ips})} networks, "
              f"{plural(len(requests), 'request')}" + (f", about every {duration_text(interval)}" if interval else ""))
        print(f"      User-Agent: {display(ua, 90) or '(none)'}" + ("" if lang else "   (no language)"))
        print(f"      Your rules catch {len(caught)} of them"
              + (f", mostly with: {display(rules.most_common(1)[0][0], 60)}" if rules else ""))
        print_examples(requests, 2)
    if groups:
        print("   Bans can't stop such a client: every address has already made its request when it is banned.")
    else:
        print("   None.")

    networks = defaultdict(set)
    for ip in missed:
        networks[network_of(ip)].add(ip)
    networks = {n: ips for n, ips in networks.items() if len(ips) >= 3}
    if networks:
        heading("🌐 Networks with several suspicious IPs that no rule catches")
        for network, ips in sorted(networks.items(), key=lambda x: -len(x[1]))[:args.top]:
            print(f"   {network:<24} {plural(len(ips), 'IP')}")

    if analysis.reader.tls_errors:
        heading("🔒 TLS errors that no rule matches")
        for message, count in analysis.reader.tls_errors.most_common(args.top):
            print(f"   {count:5d}x  {display(message, 90)}")

    print("\nNext: 'suggest' for new rules, 'rules' to review the existing ones, 'ip <IP>' for details.")


# --------------------------------------------------------------------------- rules

def threshold_advice(analysis, rule, ip_peaks):
    """Return a suggested change of threshold and window as text, or None."""
    threshold = rule["threshold"]
    caught = triggered(ip_peaks, threshold)
    visitors = analysis.visitors(caught)
    if visitors:
        spare = max(ip_peaks[ip] for ip in visitors) + 1
        kept, bad = triggered(ip_peaks, spare), caught - visitors
        if kept and len(kept) * 2 >= len(bad):
            return f"Threshold {spare} would spare them and still catch {len(kept)} of the other {len(bad)}."
        return "A higher threshold wouldn't help. Narrow the pattern, or remove the rule if you want these visitors."

    # Find the threshold and window that catch the most suspicious IPs without any harmless one
    best = None
    for window in sorted({rule["window"], 60, 300, 3600}):
        if window < rule["window"]:
            continue
        window_peaks = peaks(analysis.hits[rule["_id"]], window)
        lowest = max((window_peaks[ip] for ip in analysis.harmless(window_peaks)), default=0) + 1
        more = analysis.suspicious(triggered(window_peaks, lowest)) - analysis.caught_by.keys()
        if more and (best is None or len(more) > len(best[0])):
            # The highest threshold that still catches all of them
            best = more, max(lowest, min(window_peaks[ip] for ip in more)), window
    if best is None:
        return None
    more, new_threshold, window = best
    return (f"{plural(new_threshold, 'hit')} in {window}s would also catch {plural(len(more), 'more suspicious IP')} "
            f"and no likely visitors.")


def cmd_rules(analysis, args):
    print_summary(analysis)
    has_tls = any(r.method == "TLS" for r in analysis.requests)
    advice, unused, replaceable = [], [], set()
    caught_by_rule = {rule["_id"]: triggered(analysis.peaks[rule["_id"]], rule["threshold"]) for rule in analysis.rules}

    heading("📋 Your rules on this log")
    print(f"   {'Hits':>6} {'IPs':>5} {'Banned':>7} {'Only this':>10} {'Visitors':>9}   Rule")
    for rule in analysis.rules:
        rule_id, ip_peaks = rule["_id"], analysis.peaks[rule["_id"]]
        caught = caught_by_rule[rule_id]
        only = {ip for ip in caught if len(analysis.caught_by[ip]) == 1}
        visitors = analysis.visitors(caught)
        if not ip_peaks:
            unused.append(rule)
            continue
        print(f"   {len(analysis.hits[rule_id]):6d} {len(ip_peaks):5d} {len(caught):7d} {len(only):10d} "
              f"{len(visitors):9d}   {display(rule_id, 60)}")

        change = threshold_advice(analysis, rule, ip_peaks)
        name = display(rule_id, 70)
        if visitors:
            field = field_name(rule)
            asked = Counter(getattr(r, field) for ip in visitors for r in analysis.clients[ip].http if rule in r.rules)
            examples = ", ".join(display(value, 40) for value, _ in asked.most_common(3))
            advice.append(f"⚠️  {name}\n      Bans {plural(len(visitors), 'IP')} that look like real visitors, "
                          f"e.g. {sorted(visitors)[0]}. They matched with: {examples}\n      {change}")
        elif change:
            advice.append(f"➕ {name}\n      Now {plural(rule['threshold'], 'hit')} in {rule['window']}s. {change}")
        # Only name rules that stay, so that following all the advice never leaves a gap
        other = next((r["_id"] for r in analysis.rules if r is not rule and r["_id"] not in replaceable
                      and caught and caught <= caught_by_rule[r["_id"]]), None)
        if other:
            replaceable.add(rule_id)
            advice.append(f"♻️  {name}\n      Not needed for this log: '{display(other, 50)}' "
                          f"catches the same {plural(len(caught), 'IP')}.")
    print("\n   Banned = reached the threshold. Only this = no other rule would have caught them.")
    print("   Visitors = banned, but look like real visitors (loaded page scripts/styles like a browser).")

    if unused:
        heading("💤 Rules without a single hit in this log")
        for rule in unused:
            note = "" if rule["type"] != "plaintext" or has_tls else "   (the log has no TLS errors, see README)"
            print(f"   {display(rule['_id'], 70)}{note}")
        print("   That's normal for rare attacks. It only matters if you expected hits.")

    heading("💡 What you could change")
    print("\n".join(f"   {text}" for text in advice) if advice else "   Nothing stands out.")
    print("\nTry a change first:  caddy-analyze.py test --edit \"part of the description\" --threshold N")


# --------------------------------------------------------------------------- test

def field_name(rule):
    """Return the attribute of Request that a rule looks at."""
    names = {field: name for name, field in FIELDS.items()}
    return names.get(rule.get("field"), "uri").replace("content-type", "ctype")


def print_rule(rule):
    print(json.dumps({k: v for k, v in rule.items() if not k.startswith("_")}, indent=2, ensure_ascii=False))


def find_rule(rules, text):
    found = [rule for rule in rules if text.lower() in rule["description"].lower()]
    exact = [rule for rule in found if rule["description"].lower() == text.lower()]
    found = exact or found
    if len(found) != 1:
        names = "".join(f"\n   {rule['description']}" for rule in found[:10])
        sys.exit(f"❌ '{text}' matches {len(found)} rules, it must match exactly one.{names}")
    return found[0]


def cmd_test(analysis, args):
    old = find_rule(analysis.rules, args.edit) if args.edit else None
    if old and old["type"] != "json_access":
        sys.exit("❌ Only access log rules can be tested, not plaintext rules.")
    if not old and not args.pattern:
        sys.exit("❌ Use --pattern for a new rule, or --edit to change an existing one.")

    rule = dict(old) if old else {
        "type": "json_access", "field": FIELDS["uri"], "pattern": args.pattern, "threshold": 1,
        "window": 60, "ban_duration": 86400, "description": f"Custom: {args.pattern}"[:80],
    }
    changes = {"field": FIELDS.get(args.field), "pattern": args.pattern, "threshold": args.threshold,
               "window": args.window, "ban_duration": args.duration, "description": args.description}
    rule.update({key: value for key, value in changes.items() if value is not None})
    if old and all(rule[key] == old[key] for key in changes):
        print("Nothing changed yet, showing the rule as it is.\n")

    matching, ip_peaks = analysis.new_rule_peaks(rule)
    print_summary(analysis)
    heading(f"🧪 {'Changed rule' if old else 'New rule'}: {display(rule['pattern'], 75)}")
    if not matching:
        print("   No request in this log matches, so the log can't tell whether the rule is useful or safe.\n")
        print_rule(rule)
        return

    print(f"   Matches {plural(len(matching), 'request')} from {plural(len(ip_peaks), 'IP')} "
          f"(status {status_text(matching)})")
    print_examples(matching, 5, field_name(rule))

    # What the other rules catch anyway
    others = {ip for ip, rules in analysis.caught_by.items() if any(r is not old for r in rules)}
    before = triggered(analysis.peaks[old["_id"]], old["threshold"]) if old else set()
    after = triggered(ip_peaks, rule["threshold"])
    visitors, normal = analysis.visitors(after), analysis.harmless(after) - analysis.visitors(after)

    print(f"\n   With {rule['threshold']} hit(s) in {rule['window']}s it bans {plural(len(after), 'IP')}:")
    print(f"      {len(after - others):5d}  are not caught by any other rule")
    print(f"      {len(visitors):5d}  look like real visitors")
    print(f"      {len(normal):5d}  made only successful requests (monitoring, API clients, feed readers?)")
    if old:
        gained, lost = after - before, before - after
        print(f"   Compared to now: {len(gained)} more, {len(lost)} fewer "
              f"({len(lost - others)} of those would no longer be banned at all)")
        if lost - others:
            print_clients(analysis, lost - others, 5)

    print(f"\n   {'Threshold':>10} {'Banned':>7} {'Only this':>10} {'Visitors':>9} {'Only OK':>8}")
    for threshold in sorted({1, 2, 3, 5, 10, 20, 50, rule["threshold"]}):
        ips = triggered(ip_peaks, threshold)
        if ips or threshold == rule["threshold"]:
            mark = "  <- tested" if threshold == rule["threshold"] else ""
            print(f"   {threshold:10d} {len(ips):7d} {len(ips - others):10d} {len(analysis.visitors(ips)):9d} "
                  f"{len(analysis.harmless(ips) - analysis.visitors(ips)):8d}{mark}")

    if max(ip_peaks.values()) > 1 or args.window:
        windows = sorted({10, 60, 600, 3600, rule["window"]})
        by_window = {w: peaks(((r.ts, r.ip) for r in matching), w) for w in windows}
        print("\n   Other time windows (banned / likely visitors):")
        print(f"   {'Threshold':>10} " + " ".join(f"{duration_text(w):>12}" for w in windows))
        for threshold in (1, 2, 3, 5, 10, 20, 50):
            banned = [triggered(by_window[w], threshold) for w in windows]
            if any(banned):
                print(f"   {threshold:10d} " + " ".join(
                    f"{f'{len(ips)} / {len(analysis.visitors(ips))}':>12}" for ips in banned))

    heading("Verdict")
    if not after:
        print(f"   ➖ The threshold is never reached. The most hits by one IP were {max(ip_peaks.values())}.")
    elif visitors:
        spare = max(ip_peaks[ip] for ip in visitors) + 1
        print(f"   ⚠️  Risky: it would ban {plural(len(visitors), 'likely visitor')}. "
              + (f"A threshold of {spare} would spare them." if triggered(ip_peaks, spare)
                 else "A higher threshold won't help, so narrow the pattern."))
        print_clients(analysis, visitors, 3)
    elif normal:
        print("   ❓ Check these first. They only made successful requests, so they may be legitimate:")
        print_clients(analysis, normal, 5)
    elif not after - others:
        print("   ➖ Adds nothing: your other rules already catch all of these IPs.")
    else:
        print(f"   ✅ Looks good: it catches {plural(len(after - others), 'IP')} that no other rule catches, "
              f"and no likely visitors.")
        if len(after) < 3:
            print("      That's little evidence though, so check the examples above.")
    print("\n" + ("Replace the rule with:" if old else "Add to your rules file:"))
    print_rule(rule)


# --------------------------------------------------------------------------- suggest

def escape(text):
    return re.escape(text).replace(r"\-", "-")


def path_prefixes(path):
    """Return the first one and first two segments of a path: /a/b/c -> /a, /a/b"""
    parts = [part for part in path.lower().split("/") if part][:2]
    return ["/" + "/".join(parts[:n]) for n in range(1, len(parts) + 1)]


def client_name(ua):
    """Return (name, pattern) of the program behind a User-Agent, or None for ordinary browsers."""
    found = re.match(r"([A-Za-z][\w.-]{2,40})(?=[/ ]|$)", ua)
    if found and found.group(1) != "Mozilla":
        return found.group(1), "(?i)^" + escape(found.group(1)) + r"\b"
    found = re.search(r"(?i)\b([\w-]*(?:bot|crawl|spider|scan|probe|inspect)[\w-]*)", ua)
    return (found.group(1), r"(?i)\b" + escape(found.group(1)) + r"\b") if found else None


def find_candidates(analysis):
    """Return dict (field, pattern) -> description for traffic that no rule catches."""
    sources = analysis.suspicious(analysis.clients) - analysis.caught_by.keys()
    paths = defaultdict(list)
    for r in analysis.requests:
        if r.method != "TLS" and r.failed and r.ip not in analysis.caught_by and not analysis.clients[r.ip].is_visitor:
            paths[r.path.lower()].append(r.ip)

    # Paths that worked for anybody, or that visitors asked for, are never suggested
    in_use = set()
    for r in analysis.requests:
        if r.method != "TLS" and (r.status < 400 or r.status == 401 or analysis.clients[r.ip].is_visitor):
            in_use.update(path_prefixes(r.path))
            in_use.add(os.path.splitext(r.path.lower())[1])

    candidates = {}
    extensions = defaultdict(set)
    for path in paths:
        # Very short names like /a would be a coincidence
        prefix = next((p for p in path_prefixes(path) if p not in in_use and len(p) > 3), None)
        if prefix:
            candidates[("uri", f"(?i)^{escape(prefix)}(?:/|\\?|$)")] = f"Probing {prefix}"
        extension = os.path.splitext(path)[1]
        if re.fullmatch(r"\.[a-z0-9]{2,5}", extension) and extension not in in_use and not STATIC_FILE.search(path):
            extensions[extension].add(path)
    for extension, found in extensions.items():
        if len(found) >= 2:
            candidates[("uri", rf"(?i)^[^?]*{escape(extension)}(?:/|\?|$)")] = f"Probing {extension} files"
    for ip in sources:
        for r in analysis.clients[ip].http:
            found = client_name(r.ua)
            if found:
                candidates[("ua", found[1])] = f"User-Agent {found[0]}"
    return candidates


def cmd_suggest(analysis, args):
    print_summary(analysis)
    durations = Counter(rule["ban_duration"] for rule in analysis.rules)
    duration = durations.most_common(1)[0][0] if durations else 86400

    tested = []
    for (field, pattern), description in find_candidates(analysis).items():
        rule = {"type": "json_access", "field": FIELDS[field], "pattern": pattern, "threshold": 1,
                "window": 60, "ban_duration": duration, "description": description}
        matching, ip_peaks = analysis.new_rule_peaks(rule)
        # The lowest threshold that spares everybody who looks harmless
        rule["threshold"] = max((ip_peaks[ip] for ip in analysis.harmless(ip_peaks)), default=0) + 1
        new = triggered(ip_peaks, rule["threshold"]) - analysis.caught_by.keys()
        if len(new) >= 2 or sum(r.ip in new for r in matching) >= 3:
            tested.append((new, rule, [r for r in matching if r.ip in new]))

    heading("💡 Suggested rules, best first")
    covered, shown = set(), 0
    # Prefer the rule that catches more IPs, then the one that explains more of their requests
    for new, rule, matching in sorted(tested, key=lambda t: (-len(t[0]), -len(t[2]), len(t[1]["pattern"]))):
        if new <= covered:
            continue
        if shown >= args.top:
            print("\n   There are more, use --top to see them.")
            break
        shown += 1
        print(f"\n{shown}. {display(rule['description'], 80)}")
        print(f"   Catches {plural(len(new - covered), 'more IP')} with {plural(len(matching), 'request')} "
              f"(status {status_text(matching)}), no likely visitors")
        print_examples(matching, 3, field_name(rule))
        print_rule(rule)
        covered |= new
    if not shown:
        print("   None. Your rules already catch everything that stands out in this log.")
        return

    missed = analysis.suspicious(analysis.clients) - analysis.caught_by.keys()
    print(f"\nTogether they catch {len(covered & missed)} of the {plural(len(missed), 'suspicious IP')} that your rules miss.")
    print("The ban duration is the one most of your rules use. Read the examples before adding a rule:")
    print("the log can't show visitors who haven't come yet.")


# --------------------------------------------------------------------------- ip, match, top

def cmd_ip(analysis, args, config):
    try:
        network = ipaddress.ip_network(args.ip, strict=False)
    except ValueError:
        sys.exit(f"❌ '{args.ip}' is not a valid IP or network.")
    ips = sorted((ip for ip in analysis.clients if ipaddress.ip_address(ip) in network), key=ipaddress.ip_address)
    print(f"{args.ip}: {plural(len(ips), 'IP')} in this log")

    for ip in ips[:args.top]:
        client = analysis.clients[ip]
        requests = client.requests
        heading(f"{ip} - {client.kind}" + (f": {'; '.join(client.reasons)}" if client.reasons else ""))
        print(f"   {plural(len(requests), 'request')} from {utc(requests[0].ts)} to {utc(requests[-1].ts)} UTC"
              + (f" (status {status_text(client.http)})" if client.http else ""))
        for label, name in (("User-Agent", "ua"), ("Language", "lang"), ("Host", "host")):
            values = Counter(getattr(r, name) for r in client.http)
            if values:
                more = f"  (+{len(values) - 1} more)" if len(values) > 1 else ""
                print(f"   {label + ':':<12}{display(values.most_common(1)[0][0], 100) or '(none)'}{more}")

        hit = Counter(rule["_id"] for r in requests for rule in r.rules)
        for rule in analysis.rules:
            if hit[rule["_id"]]:
                peak = analysis.peaks[rule["_id"]][ip]
                state = "BAN" if peak >= rule["threshold"] else "no ban"
                print(f"   {state:<7} {peak} of {rule['threshold']} hits in {rule['window']}s: {display(rule['_id'], 60)}")
        print_ban_state(ip, config)

        limit = args.requests if len(ips) == 1 else 5
        print()
        for r in requests[:limit]:
            marks = " *" if any(rule["pattern"] != ".*" for rule in r.rules) else ""
            print(f"   {utc(r.ts)}  {r.status or '':>3} {display(r.method, 8):<7} {display(r.uri, 100)}{marks}")
        if len(requests) > limit:
            print(f"   ... and {len(requests) - limit} more" + (" (use --requests)" if len(ips) == 1 else ""))
    if len(ips) > args.top:
        print(f"\n... and {len(ips) - args.top} more IPs (use --top)")
    if ips:
        print("\n* = matches a rule")


def print_ban_state(ip, config):
    """Show the live ban and the history of an IP, if the databases are readable."""
    for path, query, text in (
            (config["db_path"], "SELECT unban_time, rule_desc FROM bans WHERE ip = ? AND unban_time > ?", "Banned now"),
            (config["history_db_path"], "SELECT timestamp, rule_desc FROM decisions WHERE ip = ? AND timestamp < ? "
                                        "AND action = 'ban' ORDER BY id DESC LIMIT 5", "Banned on")):
        if not os.path.isfile(path):
            continue
        with contextlib.suppress(sqlite3.Error):
            conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
            for ts, rule in conn.execute(query, (ip, time.time())):
                when = "until " if text == "Banned now" else ""
                when += "forever" if ts == float("inf") else f"{utc(ts)} UTC"
                print(f"   {text} {when}: {display(rule, 60)}")
            conn.close()


def cmd_match(engine, args):
    entry = Request(0, "", uri=args.uri, ua=args.ua or "", lang=args.lang or "").entry()
    given = {FIELDS["uri"]} | {FIELDS[name] for name in ("ua", "lang") if getattr(args, name) is not None}
    found = [rule for rule in engine.evaluate(entry) if rule["field"] in given and rule["pattern"] != ".*"]
    for rule in found:
        duration = duration_text(rule["ban_duration"]) if rule["ban_duration"] else "permanent"
        print(f"✔ {display(rule['description'], 80)}\n     {plural(rule['threshold'], 'hit')} in {rule['window']}s "
              f"-> {duration} ban   {display(rule['pattern'], 200)}")
    if not found:
        print("No rule matches.")


def cmd_top(analysis, args):
    print_summary(analysis)
    http = [r for r in analysis.requests if r.method != "TLS"]
    lists = {
        "ips": ("IPs", (r.ip for r in http)),
        "networks": ("Networks (/24 and /48)", (network_of(r.ip) for r in http)),
        "uris": ("URIs", (r.uri for r in http)),
        "failed": ("Failing paths", (r.path for r in http if r.failed)),
        "uas": ("User-Agents", (r.ua for r in http)),
        "langs": ("Languages", (r.lang for r in http)),
        "hosts": ("Hosts", (r.host for r in http)),
        "status": ("Status codes", (r.status for r in http)),
        "searches": ("Searches (q=...)", (
            unquote_plus(part[2:]) for r in http for part in r.uri.partition("?")[2].split("&") if part.startswith("q="))),
    }
    for name in args.lists or lists:
        title, values = lists[name]
        counts = Counter(values)
        heading(f"{title} ({len(counts)} different)")
        for value, count in counts.most_common(args.top):
            print(f"   {count:6d}  {display(value, 110) or '(none)'}")


# --------------------------------------------------------------------------- main

def since_argument(value):
    found = re.fullmatch(r"(\d+)([mhd])", value)
    if not found:
        raise argparse.ArgumentTypeError("use a number with m, h or d, e.g. 12h or 7d")
    return int(found.group(1)) * {"m": 60, "h": 3600, "d": 86400}[found.group(2)]


def positive_int(value):
    if not value.isdigit() or int(value) < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return int(value)


def parse_args():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-f", "--file", action="append",
                        help="Log file, can be repeated. Also .gz files and '-' for stdin "
                             "(default: the log caddy-watch reads)")
    common.add_argument("--rules", help="Rules file to check against (default: from the config)")
    common.add_argument("--config", help="Config of caddy-watch (default: like caddy-watch.py)")
    common.add_argument("--since", type=since_argument, help="Only the last part of the log, e.g. 12h or 7d")
    common.add_argument("--top", type=positive_int, default=10, help="Entries per list (default: 10)")

    parser = argparse.ArgumentParser(
        description="Analyze Caddy logs and help to add or change caddy-watch rules. Never changes anything.")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
    sub.add_parser("report", parents=[common], help="Suspicious traffic that your rules don't catch (default)")
    sub.add_parser("rules", parents=[common], help="Review every rule and suggest changes")
    sub.add_parser("suggest", parents=[common], help="Suggest new rules, already tested on the log")

    test = sub.add_parser("test", parents=[common], help="Try a new or changed rule on the log")
    test.add_argument("--edit", metavar="DESCRIPTION", help="Change this rule (part of its description)")
    test.add_argument("--pattern", help="Regular expression")
    test.add_argument("--field", choices=FIELDS, help="What the pattern is checked against (default: uri)")
    test.add_argument("--threshold", type=positive_int, help="Hits until the ban (default: 1)")
    test.add_argument("--window", type=positive_int, help="Time window in seconds (default: 60)")
    test.add_argument("--duration", type=int, help="Ban duration in seconds, 0 = permanent (default: 86400)")
    test.add_argument("--description", help="Description of the rule")

    ip = sub.add_parser("ip", parents=[common], help="Everything one IP or network did")
    ip.add_argument("ip", metavar="IP|NETWORK")
    ip.add_argument("--requests", type=positive_int, default=30, help="Requests to show (default: 30)")

    match = sub.add_parser("match", parents=[common], help="Show which rules match a URI, without a log")
    match.add_argument("uri", metavar="URI")
    match.add_argument("--ua", help="Also check this User-Agent")
    match.add_argument("--lang", help="Also check this Accept-Language")

    top = sub.add_parser("top", parents=[common], help="The most common values")
    top.add_argument("lists", nargs="*", metavar="LIST",
                     help="ips, networks, uris, failed, uas, langs, hosts, status, searches (default: all)")

    # "report" is the default command
    argv = sys.argv[1:]
    if not argv or (argv[0].startswith("-") and argv[0] not in ("-h", "--help")):
        argv.insert(0, "report")
    args = parser.parse_args(argv)
    if args.command == "top":
        unknown = set(args.lists) - {"ips", "networks", "uris", "failed", "uas", "langs", "hosts", "status", "searches"}
        if unknown:
            top.error(f"unknown list: {', '.join(sorted(unknown))}")
    return args


def main():
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)   # Allow "... | head"
    args = parse_args()
    os.nice(19)     # This can take minutes on a small server, so let Caddy go first
    with contextlib.redirect_stdout(io.StringIO()):
        config = cw.load_config(args.config)

    engine = cw.RuleEngine(cw.resolve_path(args.rules) if args.rules else config["rules_file"])
    try:
        engine.load()
        if args.command == "match":
            cmd_match(engine, args)
            return 0

        reader = LogReader(engine)
        for path in args.file or [config["log_path"] or cw.LogDetector.find_log_path(config["container_name"])]:
            reader.read(path)
        if args.since and reader.requests:
            start = max(r.ts for r in reader.requests) - args.since
            reader.requests = [r for r in reader.requests if r.ts >= start]
        analysis = Analysis(reader, engine.rules, config["allowlist"])

        if args.command == "ip":
            cmd_ip(analysis, args, config)
        else:
            {"report": cmd_report, "rules": cmd_rules, "test": cmd_test,
             "suggest": cmd_suggest, "top": cmd_top}[args.command](analysis, args)
    except (OSError, ValueError, RuntimeError) as e:
        print(f"❌ {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
