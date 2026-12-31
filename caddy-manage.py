#!/usr/bin/env python3
"""
caddy-manage - advanced management for caddy-watch bans.
Commands:
  list             List active bans (next to expire first)
  sync             Compare database vs nftables, optionally repair
  stats            Show total bans and dropped packets/bytes from nftables sets
  test <IP>        Check if an IP is currently banned
  unban <IP>       Remove a ban from database and nftables sets
  history          Show bans and unbans from the last N hours (default 3)
  ping             Verify the core script is alive and responding
"""

import os
import re
import sys
import socket
import ipaddress
import sqlite3
import subprocess
import time
import argparse
import json
import math
from datetime import datetime, timezone

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
SOCKET_PATH = os.path.join(SCRIPT_DIR, "caddy-watch.sock")
NFT_TABLE = "inet caddy_watch"      # Must match caddy-watch.py


def resolve_path(path):
    """Look up a relative path in the current directory first, then next to this script."""
    if os.path.exists(path):
        return os.path.abspath(path)
    return os.path.join(SCRIPT_DIR, path)   # An absolute path stays unchanged


def load_db_paths(config_path):
    """Return (db_path, history_db_path), using the same config as caddy-watch.py."""
    config = {}
    path = resolve_path(config_path or "config.json")
    if os.path.isfile(path) or config_path:
        try:
            with open(path) as f:
                config = json.load(f)
        except (OSError, ValueError) as e:
            sys.exit(f"❌ Could not read config '{path}': {e}")
    return (resolve_path(config.get("db_path", os.path.join(SCRIPT_DIR, "caddy-watch.db"))),
            resolve_path(config.get("history_db_path", os.path.join(SCRIPT_DIR, "caddy-watch-history.db"))))


def ip_argument(value):
    """Argument type that converts an IP to the form stored in the database."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"'{value}' is not a valid IP address") from None
    return str(getattr(address, "ipv4_mapped", None) or address)


def format_duration(seconds):
    if seconds < 0:
        return "expired"
    if seconds == float("inf") or seconds == 0:
        return "permanent"
    days = int(seconds // 86400)
    hours = int((seconds % 86400) // 3600)
    minutes = int((seconds % 3600) // 60)
    secs = int(seconds % 60)
    parts = []
    if days > 0:
        parts.append(f"{days}d")
    if hours > 0:
        parts.append(f"{hours}h")
    if minutes > 0:
        parts.append(f"{minutes}m")
    if secs > 0 or not parts:
        parts.append(f"{secs}s")
    return " ".join(parts)


def ban_set_name(ip):
    return "banned_ipv6" if ":" in ip else "banned_ipv4"


def get_firewall_bans():
    """Return dict IP -> (packets, bytes, has_timeout) from both nftables ban sets."""
    bans = {}
    for set_name in ("banned_ipv4", "banned_ipv6"):
        result = subprocess.run(["nft", "list", "set", *NFT_TABLE.split(), set_name],
                                capture_output=True, text=True)
        if result.returncode != 0:
            print(f"❌ Can't read the nftables table '{NFT_TABLE}'. Is caddy-watch running?")
            sys.exit(1)

        # Isolating items listed inside elements = { ... }
        match = re.search(r'elements\s*=\s*\{([^}]+)\}', result.stdout)
        for item in match.group(1).split(",") if match else []:
            ip = item.split()[0]
            packets = re.search(r'packets\s+(\d+)', item)
            size = re.search(r'bytes\s+(\d+)', item)
            bans[ip] = (int(packets.group(1)) if packets else 0,
                        int(size.group(1)) if size else 0,
                        "timeout" in item)
    return bans


def ban_ip(ip: str, unban_time: float) -> bool:
    """Add the IP to the nftables ban set with its remaining time, or fix an existing entry."""
    element = f"element {NFT_TABLE} {ban_set_name(ip)}"
    timeout = "" if unban_time == math.inf else f" timeout {max(1, math.ceil(unban_time - time.time()))}s"
    commands = (
        f"add {element} {{ {ip} }}\n"
        f"delete {element} {{ {ip} }}\n"
        f"add {element} {{ {ip}{timeout} }}\n"
    )
    return subprocess.run(["nft", "-f", "-"], input=commands, capture_output=True, text=True).returncode == 0


def unban_ip(ip: str):
    """Remove the IP from the nftables ban set."""
    result = subprocess.run(
        ["nft", "delete", "element", *NFT_TABLE.split(), ban_set_name(ip), f"{{ {ip} }}"],
        capture_output=True, text=True
    )
    return result.returncode == 0


def get_active_bans(conn):
    """Return list of (ip, unban_time, rule_desc) for bans not yet expired."""
    now = time.time()
    cur = conn.execute(
        "SELECT ip, unban_time, rule_desc FROM bans WHERE unban_time > ? ORDER BY unban_time ASC",
        (now,)
    )
    return cur.fetchall()


def remove_ban(conn, ip):
    conn.execute("DELETE FROM bans WHERE ip = ?", (ip,))
    conn.commit()


def cmd_list(conn, history_db_path):
    bans = get_active_bans(conn)
    line_width = 50  # Default separator line width if no bans exist

    # 1. Print Active Bans Table if any exist
    if bans:
        ip_col = 20
        reason_col = 50
        remaining_col = 20
        header = f"{'IP':<{ip_col}} {'Remaining':<{remaining_col}} {'Reason':<{reason_col}}"
        line_width = len(header)
        print(header)
        print("-" * line_width)

        now = time.time()
        for ip, unban_time, rule_desc in bans:
            remaining = unban_time - now if unban_time != float("inf") else float("inf")
            remaining_str = format_duration(remaining)
            if len(rule_desc) > reason_col - 2:
                rule_desc = rule_desc[:reason_col - 5] + "..."
            print(f"{ip:<{ip_col}} {remaining_str:<{remaining_col}} {rule_desc:<{reason_col}}")
    else:
        print("No active bans currently in the database.")

    # 2. Gather additional active metrics
    ipv4_count = sum(1 for row in bans if ":" not in row[0])
    ipv6_count = sum(1 for row in bans if ":" in row[0])
    perm_count = sum(1 for row in bans if row[1] == float("inf"))

    # 3. Gather historical database metrics
    bans_per_hour_24h = 0.0
    unbans_per_hour_24h = 0.0
    total_historical_bans = 0

    if os.path.exists(history_db_path):
        try:
            with sqlite3.connect(history_db_path) as h_conn:
                now_ts = time.time()
                day_ago = now_ts - 86400

                # Rolling 24h ban rate
                cur = h_conn.execute(
                    "SELECT COUNT(*) FROM decisions WHERE action = 'ban' AND timestamp >= ?",
                    (day_ago,)
                )
                bans_per_hour_24h = cur.fetchone()[0] / 24.0

                # Rolling 24h unban rate
                cur = h_conn.execute(
                    "SELECT COUNT(*) FROM decisions WHERE action = 'unban' AND timestamp >= ?",
                    (day_ago,)
                )
                unbans_per_hour_24h = cur.fetchone()[0] / 24.0

                # Lifetime total bans
                cur = h_conn.execute("SELECT COUNT(*) FROM decisions WHERE action = 'ban'")
                total_historical_bans = cur.fetchone()[0]
        except sqlite3.Error as e:
            print(f"⚠️  Could not read the history database, ban rates are missing: {e}")

    # 4. Calculate Net Growth Rate and Database Pool Trend
    growth_rate = bans_per_hour_24h - unbans_per_hour_24h

    if growth_rate >= 1.0:
        trend_str = "▲"
    elif growth_rate >= 0.5:
        trend_str = "🡥"
    elif growth_rate >= 0.25:
        trend_str = "▴"
    elif growth_rate <= -1.0:
        trend_str = "▽"
    elif growth_rate <= -0.5:
        trend_str = "🡦"
    elif growth_rate <= -0.25:
        trend_str = "▾"
    else:
        trend_str = "-"

    trend_str *= 3

    print("-" * line_width)

    # 5. Print Summary Metrics Block
    print("\n📊 Metrics:")
    print(f"  • All active bans:        {len(bans)}")
    print(f"  • IPv4 bans:              {ipv4_count}")
    print(f"  • IPv6 bans:              {ipv6_count}")
    print(f"  • Persistent bans:        {perm_count}")
    print(f"  • Ban Rate:               {bans_per_hour_24h:.2f}  /h (last 24 h)")
    print(f"  • Unban Rate:             {unbans_per_hour_24h:.2f}  /h (last 24 h)")
    print(f"  • Net Growth Rate:        {growth_rate:+.2f} /h (   {trend_str}   )")
    print(f"  • All bans ever issued:   {total_historical_bans}\n")

    print("-" * line_width)
    print()


def cmd_sync(conn, repair=False):
    """Check consistency between DB and nftables sets, optionally fix. Returns the exit code."""
    db_bans = {ip: unban_time for ip, unban_time, _ in get_active_bans(conn)}
    nft_bans = get_firewall_bans()

    missing_in_nft = db_bans.keys() - nft_bans.keys()
    orphan_in_nft = nft_bans.keys() - db_bans.keys()
    # Timed bans that never expire in the firewall, or the other way round
    wrong_timeout = {ip for ip in db_bans.keys() & nft_bans.keys()
                     if (db_bans[ip] != math.inf) != nft_bans[ip][2]}

    if not missing_in_nft and not orphan_in_nft and not wrong_timeout:
        print(f"✅ Database and nftables sets are in sync ({len(db_bans)} bans).")
        return 0

    for title, ips in (("in database but missing from nftables sets", missing_in_nft),
                       ("with a wrong timeout in nftables sets", wrong_timeout),
                       ("in nftables sets but missing from database", orphan_in_nft)):
        if ips:
            print(f"⚠️  IPs {title} ({len(ips)}):")
            for ip in sorted(ips):
                print(f"   {ip}")

    if not repair:
        print("Run with --repair to fix automatically.")
        return 1

    print("Repairing nftables sets...")
    failed = 0
    for ip in sorted(missing_in_nft | wrong_timeout):
        if ban_ip(ip, db_bans[ip]):
            print(f"   ➕ Added {ip}")
        else:
            print(f"   ❌ Failed to add {ip}")
            failed = 1
    for ip in sorted(orphan_in_nft):
        if unban_ip(ip):
            print(f"   🗑️  Removed {ip}")
        else:
            print(f"   ❌ Failed to remove {ip}")
            failed = 1
    return failed


def cmd_stats(conn, top_n=10):
    bans = get_active_bans(conn)
    print(f"Active bans in database: {len(bans)}")

    all_counters = {ip: (pkt, byt) for ip, (pkt, byt, _) in get_firewall_bans().items()}
    total_packets = sum(pkt for pkt, _ in all_counters.values())
    total_bytes = sum(byt for _, byt in all_counters.values())
    print(f"Total dropped packets (since element addition): {total_packets}")
    print(f"Total dropped bytes: {total_bytes}")

    if all_counters:
        print(f"\nTop {top_n} Blocked IPs by Bytes:")
        print(f"   {'IP':<20} {'Packets':<12} {'Bytes':<15}")
        print("   " + "-" * 50)
        sorted_by_bytes = sorted(all_counters.items(), key=lambda x: x[1][1], reverse=True)[:top_n]
        for ip, (pkt, byt) in sorted_by_bytes:
            print(f"   {ip:<20} {pkt:<12} {byt:<15}")

        print(f"\nTop {top_n} Blocked IPs by Packets:")
        print(f"   {'IP':<20} {'Packets':<12} {'Bytes':<15}")
        print("   " + "-" * 50)
        sorted_by_packets = sorted(all_counters.items(), key=lambda x: x[1][0], reverse=True)[:top_n]
        for ip, (pkt, byt) in sorted_by_packets:
            print(f"   {ip:<20} {pkt:<12} {byt:<15}")


def cmd_test(conn, ip):
    """Check if an IP is currently banned (database + nftables)."""
    now = time.time()
    cur = conn.execute("SELECT unban_time, rule_desc FROM bans WHERE ip = ? AND unban_time > ?",
                       (ip, now))
    row = cur.fetchone()
    if row:
        unban_time, reason = row
        remaining = unban_time - now if unban_time != float("inf") else float("inf")
        print(f"📋 Database: BANNED")
        print(f"   Reason: {reason}")
        print(f"   Remaining: {format_duration(remaining)}")
    else:
        print("📋 Database: not banned (or ban expired)")

    nft_bans = get_firewall_bans()
    if ip in nft_bans:
        pkt, byt, _ = nft_bans[ip]
        print(f"🔒 nftables set: BLOCKED ({pkt} packets, {byt} bytes dropped)")
    else:
        print(f"🔓 nftables set: not blocked")


def cmd_unban(conn, ip):
    """Remove a ban from the firewall and the database. Returns the exit code."""
    in_db = conn.execute("SELECT 1 FROM bans WHERE ip = ?", (ip,)).fetchone()
    in_firewall = ip in get_firewall_bans()
    if not in_db and not in_firewall:
        print(f"❌ IP {ip} is not banned.")
        return 1
    if in_firewall and not unban_ip(ip):
        print(f"❌ Could not remove {ip} from the nftables set. The ban is unchanged.")
        return 1
    remove_ban(conn, ip)
    print(f"✅ IP {ip} unbanned.")
    return 0


def cmd_history(history_db_path, hours=3.0):
    """Show ban/unban history entries within the last N hours from the history DB."""
    if not os.path.exists(history_db_path):
        print(f"❌ History database not found at {history_db_path}.")
        return 1

    conn = sqlite3.connect(history_db_path)
    now = time.time()
    cutoff_timestamp = now - (hours * 3600)

    try:
        cur = conn.execute(
            "SELECT ip, action, rule_desc, duration, timestamp FROM decisions WHERE timestamp >= ? ORDER BY timestamp DESC",
            (cutoff_timestamp,)
        )
        rows = cur.fetchall()
    except sqlite3.OperationalError as e:
        print(f"❌ Error reading history database: {e}")
        return 1
    finally:
        conn.close()

    if not rows:
        print(f"No history within the last {hours} hours.")
        return 0

    print(f"History within the last {hours} hours (newest first, total: {len(rows)}):")
    print(f"{'Time':<22} {'IP':<20} {'Action':<8} {'Duration':<12} {'Reason/Description'}")
    print("-" * 90)
    for ip, action, rule_desc, duration, ts in rows:
        time_str = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        dur_str = format_duration(duration) if action == "ban" else "-"
        desc = rule_desc
        if len(desc) > 30:
            desc = desc[:27] + "..."
        print(f"{time_str:<22} {ip:<20} {action.upper():<8} {dur_str:<12} {desc}")
    return 0


def cmd_ping():
    """Send a ping to the running caddy-watch daemon via UNIX domain socket. Returns the exit code."""
    if not os.path.exists(SOCKET_PATH):
        print("❌ Connection socket missing. Is the core caddy-watch process running?")
        return 1
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(2.0)
            client.connect(SOCKET_PATH)
            client.sendall(b"ping")
            response = client.recv(1024).decode("utf-8").strip()
            if response == "pong!":
                print("🏓 pong! (Core script is active and responding)")
                return 0
            print(f"⚠️ {response}")
    except socket.timeout:
        print("❌ Ping timed out. The core script might be frozen.")
    except Exception as e:
        print(f"❌ Failed to reach core script: {e}")
    return 1


def cmd_json(conn, history_db_path):
    """Outputs raw JSON metrics for passive polling."""
    metrics = {
        "active_bans": 0,
        "ipv4_bans": 0,
        "ipv6_bans": 0,
        "persistent_bans": 0,
        "ban_rate_24h": 0.0,
        "unban_rate_24h": 0.0,
        "net_growth_rate": 0.0,
        "total_historical_bans": 0
    }

    try:
        # 1. Fetch current database cache metrics
        bans = get_active_bans(conn)
        metrics["active_bans"] = len(bans)
        metrics["ipv4_bans"] = sum(1 for row in bans if ":" not in row[0])
        metrics["ipv6_bans"] = sum(1 for row in bans if ":" in row[0])
        metrics["persistent_bans"] = sum(1 for row in bans if row[1] == float("inf"))

        # 2. Fetch historical log metrics
        if os.path.exists(history_db_path):
            with sqlite3.connect(history_db_path) as h_conn:
                now_ts = time.time()
                day_ago = now_ts - 86400

                cur = h_conn.execute(
                    "SELECT COUNT(*) FROM decisions WHERE action = 'ban' AND timestamp >= ?",
                    (day_ago,)
                )
                bans_per_hour = cur.fetchone()[0] / 24.0

                cur = h_conn.execute(
                    "SELECT COUNT(*) FROM decisions WHERE action = 'unban' AND timestamp >= ?",
                    (day_ago,)
                )
                unbans_per_hour = cur.fetchone()[0] / 24.0

                cur = h_conn.execute("SELECT COUNT(*) FROM decisions WHERE action = 'ban'")
                total_hist = cur.fetchone()[0]

                metrics["ban_rate_24h"] = round(bans_per_hour, 2)
                metrics["unban_rate_24h"] = round(unbans_per_hour, 2)
                metrics["net_growth_rate"] = round(bans_per_hour - unbans_per_hour, 2)
                metrics["total_historical_bans"] = total_hist

        # 3. Output strictly valid JSON
        print(json.dumps(metrics))

    except Exception as e:
        print(json.dumps({"error": str(e)}))


def main():
    parser = argparse.ArgumentParser(description="Manage caddy-watch bans")
    parser.add_argument("--config",
                        help="Path to the config used by caddy-watch.py (default: config.json in the "
                             "current directory or next to this script)")
    sub = parser.add_subparsers(dest="command", help="Command")

    # list
    sub.add_parser("list", help="List active bans (next to expire first)")

    # sync
    sync_parser = sub.add_parser("sync", help="Check DB vs nftables consistency")
    sync_parser.add_argument("--repair", action="store_true",
                             help="Automatically fix inconsistencies")

    # stats
    stats_parser = sub.add_parser("stats", help="Show ban statistics and dropped traffic")
    stats_parser.add_argument("--top", type=int, default=10,
                             help="Number of top blocked IPs to show (default: 10)")

    # test
    test_parser = sub.add_parser("test", help="Check if an IP is currently banned")
    test_parser.add_argument("ip", type=ip_argument, help="IP address")

    # unban
    unban_parser = sub.add_parser("unban", help="Remove a ban for an IP")
    unban_parser.add_argument("ip", type=ip_argument, help="IP address")

    # history
    hist_parser = sub.add_parser("history", help="Show ban/unban logs from the last N hours")
    hist_parser.add_argument("--hours", type=float, default=3.0,
                             help="Number of hours of history to display (default: 3)")

    # ping
    sub.add_parser("ping", help="Ping the main process to check health status")

    # json
    sub.add_parser("json", help="Dump raw JSON metrics")

    args = parser.parse_args()

    db_path, history_db_path = load_db_paths(args.config)

    # These commands work without the main database
    if args.command == "ping":
        return cmd_ping()
    if args.command == "history":
        return cmd_history(history_db_path, hours=args.hours)

    if not os.path.exists(db_path):
        message = f"Database not found at {db_path}. Is caddy-watch running?"
        print(json.dumps({"error": message}) if args.command == "json" else message)    # Zabbix expects JSON
        return 1

    # Root needed for nftables operations
    if args.command in ("sync", "unban", "test", "stats") and os.geteuid() != 0:
        print("This command requires root (nftables access). Use sudo.")
        return 1

    conn = sqlite3.connect(db_path)
    try:
        if args.command == "sync":
            return cmd_sync(conn, repair=args.repair)
        if args.command == "unban":
            return cmd_unban(conn, args.ip)
        if args.command == "stats":
            cmd_stats(conn, top_n=args.top)
        elif args.command == "test":
            cmd_test(conn, args.ip)
        elif args.command == "json":
            cmd_json(conn, history_db_path)
        else:
            cmd_list(conn, history_db_path)
        return 0
    finally:
        conn.close()


if __name__ == "__main__":
    sys.exit(main())