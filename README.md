# caddy-watch

A lightweight, rule‑driven Caddy log watcher that bans malicious IPs using nftables.  
It was born out of frustration while trying to get CrowdSec working reliably on a Debian 12 system - caddy‑watch is the simpler alternative that does exactly what it's supposed to without a million moving parts and things to configure.

Features:

- **Rule‑based detection** - regex on Caddy JSON access log fields *and* plain‑text log lines (TLS errors, etc.)
- **Rate‑limiting** - configurable thresholds and sliding time windows
- **Automatic ban/unban** - uses its own nftables table for both IPv4 and IPv6, separate from Docker, ufw and other firewall rules
- **Allowlist** - IPs and networks that are never banned
- **State persistence** - SQLite databases survive restarts, with optional inode/offset checkpointing
- **Dry‑run mode** - test rules safely without touching the firewall
- **Audit history** - optional separate database logging every ban/unban decision
- **Easy to extend** - rules are simple JSON files
- **Management companion** - `caddy‑manage.py` for inspecting, testing, syncing, and manually unbanning IPs
- **Log analyzer** - `caddy‑analyze.py` finds what your rules miss, and tests new or changed rules on your real log

---

## Configuration

The tool looks for `config.json` in the current directory, then next to the script (or uses the path given with `--config`). Relative paths inside the config are looked up the same way.  
All keys are optional - defaults are tuned for a typical setup.

    {
      "poll_interval": 1,
      "unban_check_interval": 600,
      "container_name": "caddy",
      "log_path": null,
      "history_db_enable": true,
      "resume_progress": true,
      "allowlist": ["203.0.113.7", "198.51.100.0/24"],
      "rules_file": "rules.json",
      "db_path": "caddy-watch.db",
      "history_db_path": "caddy-watch-history.db"
    }

- `log_path` - set to `null` and the script auto‑detects the Caddy container log via `docker inspect`.
- `resume_progress` - when `true`, caddy‑watch remembers the last file offset and inode so it never re‑reads old log entries.
- `allowlist` - IPs and networks that are never banned. **Add your own IP here**, because a ban blocks all traffic from that IP, including SSH. Existing bans of these IPs are lifted on the next start. Local addresses (private networks, VPNs, Docker) are never banned anyway.

If the config or the rules file is invalid, caddy‑watch refuses to start and leaves the existing bans in place.

---

## Rules

Detection rules are defined in a JSON file (`rules.json` by default). The repository ships with two ready‑to‑use files:

- **`rules.json`** - a set of “universal” rules that work well for most public web servers: TLS handshake errors, common vulnerability probes, known scanner user‑agents, etc. Remove the rules for software you run yourself (e.g. phpMyAdmin), or they ban you too.
- **`rules.extended.json`** - additional rules, tailored to my specific traffic patterns (e.g. blocking certain `Accept-Language` headers, aggressive bot user‑agents, and less common probes). Use these as inspiration or modify them for your own needs.

You can point caddy‑watch to either file by changing `rules_file` in `config.json`, or merge them together as you like.


### Rule types

There are two kinds of rules:

1. **JSON access‑log rules** (`"type": "json_access"`) - look at one field of the Caddy log: `request.uri`, `request.host`, `request.headers.User-Agent`, `request.headers.Accept-Language`, `status` or `resp_headers.Content-Type`. If the regex matches, a hit is counted for the remote IP.

2. **Plain‑text rules** (`"type": "plaintext"`) - work on raw log lines (e.g. Caddy’s standard error log). The regex **must** include a named capture group `(?P<ip>…)` so the offending address can be extracted.

   Caddy logs TLS handshake errors only at the `DEBUG` level. The TLS rules need the [`debug` global option](https://caddyserver.com/docs/caddyfile/options#debug), which makes the log a lot larger.

URI rules are checked against the URI as logged, and also with a decoded path (`/%2eenv` → `/.env`). The query string is never decoded, so write patterns for it in their encoded form.

Rules only see the first 8192 characters of a value, so that huge requests can't slow caddy‑watch down. The “Oversized URI” rule in `rules.json` bans clients that keep sending longer URIs. Keep it in your own rules file, or attacks could hide behind that limit. It ignores single ones, because they can also be a long text pasted into a search field.

If several rules trigger, the longest ban wins. Every rule needs its own `description`, because hits are counted under it.

Every rule defines a `threshold`, a time `window` (in seconds), and a `ban_duration` (0 = permanent). When a single IP reaches the threshold within the window, it gets blocked via nftables.


### Rule examples

    // JSON access‑log: ban any IP whose User‑Agent string is just a URL
    {
      "type": "json_access",
      "field": "request.headers.User-Agent",
      "pattern": "(?i)^https?://",
      "threshold": 1,
      "window": 60,
      "ban_duration": 7776000,
      "description": "User-Agent is a URL (likely scanner)"
    }

    // Plain‑text: catch SSLv2 handshake attempts
    {
      "type": "plaintext",
      "pattern": "TLS handshake error from (?P<ip>\\S+):\\d+: tls: unsupported SSLv2 handshake received",
      "threshold": 1,
      "window": 60,
      "ban_duration": 604800,
      "description": "TLS - SSLv2 handshake attempt"
    }

    // JSON access‑log: ban clients that ask for the server's IP instead of a domain.
    // This includes you, if you open your server by its IP in a browser.
    {
      "type": "json_access",
      "field": "request.host",
      "pattern": "^(?:\\d{1,3}(?:\\.\\d{1,3}){3}|\\[[0-9a-fA-F:.]+\\])?(?::\\d+)?$",
      "threshold": 1,
      "window": 60,
      "ban_duration": 7776000,
      "description": "Request to the server's IP (or no host) instead of a domain"
    }

Browse the provided `rules.json` and `rules.extended.json` for many more real‑world examples.

---

## Running as a systemd service (recommended)

The best way to run caddy‑watch in production is as a systemd service. This ensures it starts at boot, restarts if it crashes, and runs with the root privileges required to modify nftables.

1. Clone the repository to a permanent location:

       sudo git clone https://github.com/KacperK-git/caddy-watch.git /usr/local/caddy-watch

   Keep your own settings in separate files, so that a later `git pull` doesn't conflict with them. Git ignores `config.local.json` and `rules.prod.json`:

       cd /usr/local/caddy-watch
       sudo cp config.json config.local.json
       sudo cp rules.json rules.prod.json

   Then add your IP to the `allowlist` in `config.local.json` and set `"rules_file": "rules.prod.json"`.

2. Create the service file `/etc/systemd/system/caddy-watch.service`:

       [Unit]
       Description=Caddy Watch - log parser and nftables ban manager
       After=network.target nftables.service docker.service
       Wants=network.target docker.service

       [Service]
       Type=simple
       ExecStart=/usr/local/caddy-watch/caddy-watch.py --silent --config /usr/local/caddy-watch/config.local.json
       Restart=always
       RestartSec=15
       User=root

       # No restrictive namespaces - needed for nftables & docker access

       [Install]
       WantedBy=multi-user.target

   Make sure the `ExecStart` paths match where you placed the files.

3. Enable and start the service:

       sudo systemctl daemon-reload
       sudo systemctl enable --now caddy-watch.service

   Check its status with `systemctl status caddy-watch`.

---

## Command‑line usage

When running manually (for example during testing), you can still launch caddy‑watch directly from the terminal:

    sudo ./caddy-watch.py [OPTIONS]

Options:
- `--dry-run` - simulate everything; no firewall changes, no database writes.
- `--silent`   - suppress informational output (errors still go to stderr).
- `--config CONFIG` - path to a JSON configuration file (default: `config.json` in the current directory or next to the script).

Stop the process with `SIGINT` (Ctrl+C) or `SIGTERM`. It will shut down gracefully, saving its log position and closing databases.

---

## How It Works

1. caddy‑watch locates the Caddy container log file using `docker inspect`. It follows log rotation and finds the new log when the container is recreated.
2. It reads new lines as they appear. Each line is first tried as JSON (Caddy access log); plain‑text rules are checked against TLS errors and lines that aren't JSON.
3. Hits are counted in memory with sliding windows. When an IP crosses a threshold, it is immediately banned via `nftables`.
4. Bans live in the nftables table `inet caddy_watch` and expire there by themselves. On every start, the table is rebuilt from the database, so each ban keeps its remaining time. If something else removes the table (e.g. `nft flush ruleset`), it is restored.
5. Optionally, every ban/unban event is logged to a history database for auditing.

---

## Upgrading from older versions

Older versions kept their bans in the shared `ip filter` and `ip6 filter` tables, and turned temporary bans into permanent firewall entries after a restart. Just replace both scripts and restart the service. The databases are kept, all bans are moved to the new table with their correct remaining time, and the old ban chains and sets are removed.

To go back to an older version, run `sudo nft delete table inet caddy_watch` after stopping the service.

---

## Management tool (`caddy‑manage.py`)

caddy‑watch ships with a companion script for day‑to‑day administration of the ban list.  
It reads the same SQLite databases and talks directly to nftables, so it needs root privileges  
(for commands that touch the firewall, prefix with `sudo`).

| Command                 | Description                                                      |
|-------------------------|------------------------------------------------------------------|
| `list`                  | Show all active bans (next to expire first) alongside rolling metrics, ban rates, and trends |
| `stats [--top N]`       | Show total bans, dropped traffic, and top `N` blocked IPs (default 10) |
| `test <IP>`             | Check if an IP is currently blocked (database + nftables)        |
| `unban <IP>`            | Immediately remove a ban from both database and firewall         |
| `sync [--repair]`       | Compare database and nftables, list missing, wrong and leftover entries. With `--repair` fix them automatically |
| `history [--hours N]`   | Show ban/unban logs from the last `N` hours (default 3.0)        |
| `ping`                  | Verify the core script is running and still reading the log      |
| `json`                  | Print the metrics as JSON, e.g. for monitoring                   |

**Examples:**

    sudo ./caddy-manage.py list
    sudo ./caddy-manage.py test 45.33.32.156
    sudo ./caddy-manage.py unban 45.33.32.156
    sudo ./caddy-manage.py sync --repair
    ./caddy-manage.py history --hours 12
    ./caddy-manage.py ping

`list`, `history`, `json` and `ping` only need the databases or the socket. `stats`, `test`, `unban` and `sync` access nftables, so they need `sudo`.

`ping` and `sync` exit with a non‑zero status when something is wrong, so they can be used in monitoring scripts. The packet counters shown by `stats` and `test` start from zero when caddy‑watch restarts.

The tool finds the databases through the same `config.json` as caddy‑watch. Use `--config` before the command if yours is somewhere else.

---

## Log analyzer (`caddy‑analyze.py`)

Helps you decide which rules to add or change, based on your own traffic. It uses the log parser and rule engine of `caddy-watch.py` (keep both in the same directory), so its results match what the daemon does. It only reads: it never bans anyone and never changes a file.

| Command              | Question it answers                                                   |
|----------------------|-----------------------------------------------------------------------|
| `report` (default)   | What suspicious traffic do my rules miss? Is one client using many IPs? |
| `rules`              | What does each rule catch, does it hit real visitors, what should I change? |
| `suggest`            | Which new rules would help? Every suggestion is already tested on the log |
| `test`               | What would this new or changed rule do?                               |
| `ip <IP\|NETWORK>`   | What did this IP do, and why was it (not) banned?                     |
| `match <URI>`        | Which rules match this URI? Doesn't need a log                        |
| `top [LIST...]`      | Most common IPs, networks, URIs, failing paths, User-Agents, languages, hosts, status codes, searches |

By default it reads the same log and rules as caddy‑watch, which needs `sudo`. You can also give it a copy of a log:

    sudo ./caddy-analyze.py
    sudo ./caddy-analyze.py rules --since 7d
    ./caddy-analyze.py suggest -f caddy.log --rules rules.prod.json

`-f` can be repeated and also accepts `.gz` files and `-` for stdin. `--top N` shows longer lists.

### From suspicious traffic to a rule

1. See what your rules miss, and look at one of the IPs:

       sudo ./caddy-analyze.py
       sudo ./caddy-analyze.py ip 198.51.100.7

2. Get suggestions, or try your own pattern. `test` shows who would be banned with different thresholds and time windows, how many of them look like real visitors, and prints the finished rule:

       sudo ./caddy-analyze.py suggest
       sudo ./caddy-analyze.py test --pattern '(?i)^/cgi-bin(?:/|\?|$)' --description "CGI probes"
       sudo ./caddy-analyze.py test --field ua --pattern '(?i)^FooBot' --threshold 2

3. Copy the rule into your rules file and restart caddy‑watch.

### Changing an existing rule

`rules` reviews your whole rules file. Try its advice with `test --edit` and a part of the rule's description. It compares the changed rule with the current one:

    sudo ./caddy-analyze.py rules
    sudo ./caddy-analyze.py test --edit "Excessive 404" --threshold 3 --window 60

To compare a complete alternative rules file, use `rules --rules other-rules.json`.

### What to keep in mind

- **"Looks like a real visitor" is an estimate.** It means a browser User-Agent with a language that loaded a page's scripts or styles (or sent `Sec-Fetch` headers), and whose requests mostly succeeded.
- **The log only shows requests that got through.** A banned IP leaves no further traces, so an IP that was banned on its first request can't be judged.
- **A rule that did nothing in this log isn't useless.** It may just wait for a rare attack.

---

## Database Schema

### Main state database (`caddy-watch.db`)
- `bans` - currently active bans with expiration timestamps.

### History database (`caddy-watch-history.db`)
- `decisions` - audit log of bans and unbans.
- `checkpoint` - last file offset and inode so the tool can resume after a restart.

---

## Contributing

Issues, suggestions and pull requests are welcome. If you add new rules that might be useful to others, feel free to contribute them to the `rules.json` set.

---

## License

MIT - see the [LICENSE](LICENSE) file.
