# lazarus

[![CI](https://github.com/omnifern/lazarus/actions/workflows/ci.yml/badge.svg)](https://github.com/omnifern/lazarus/actions/workflows/ci.yml)

**Self-healing monitor for homelab/edge infra — detects failures, auto-remediates, alerts.**

![Two polls of lazarus in dry-run: the first failure is ignored, the second opens three incidents and shows the restart it would run](docs/demo.svg)

A real run of [`docs/demo/config.yaml`](docs/demo/config.yaml), twice. Write-up: [ravuri.dev/work/lazarus](https://www.ravuri.dev/work/lazarus).

`lazarus` polls a list of hosts from a YAML config, decides whether each is
`healthy` / `degraded` / `down` (with flap-debounce so a single blip is ignored),
runs a **whitelisted** remediation action when something breaks, and posts a
webhook alert when state changes. It keeps an atomic JSON snapshot so state
survives restarts.

It is small on purpose: one runtime dependency (`PyYAML`), everything else is
the Python standard library.

## Quick start

```bash
pip install -e .                       # or: pipx install git+<repo-url>

export DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/...

# One pass, change nothing, just see what it would do:
lazarus run-once --config examples/config.yaml --dry-run

# Run continuously on the configured interval:
lazarus daemon --config examples/config.yaml

# Check a config before you run it (polls nothing; exit 2 and the reason if it's invalid):
lazarus check-config --config examples/config.yaml

# What the last poll found, without polling again (reads the state file):
lazarus status

# The same as Prometheus text, for node_exporter's textfile collector:
lazarus metrics > /var/lib/node_exporter/textfile/lazarus.prom.tmp &&
  mv /var/lib/node_exporter/textfile/lazarus.prom.tmp /var/lib/node_exporter/textfile/lazarus.prom

# Or serve it for Prometheus to scrape at http://<box>:9108/metrics (re-reads the state file per scrape):
lazarus metrics --listen :9108         # 127.0.0.1:9108 to keep it on the box
```

Where only the package is on the path (no `lazarus` script), `python -m lazarus …` takes the
same commands.

Exit codes (handy for cron): `0` all healthy · `1` one or more open incidents ·
`2` config/usage error (for `status`: no readable state file yet).

`metrics` exits `0` when it read the state and `2` when it couldn't. It prints
`lazarus_state_readable 0` in that case rather than nothing, so you can alert on it.
The gauges are `lazarus_host_healthy{host}`, `lazarus_open_incidents{host,type}`,
`lazarus_remediation_attempts{host,type}` and `lazarus_last_poll_timestamp_seconds`.
Alert on `time() - lazarus_last_poll_timestamp_seconds` to catch a poller that has stopped.
With `--listen`, every scrape answers `200` with the same text, `lazarus_state_readable 0`
included, so a missing state file shows up as a metric rather than a failed scrape.

## Demo

With `debounce: 2`, a single failed poll doesn't flip a host — the streak has to
build, so a transient blip is ignored. The second consecutive failure opens the
incidents and (in `--dry-run`) shows the remediation it *would* run:

```
$ PATH="$PWD/docs/demo/bin:$PATH" lazarus run-once --config docs/demo/config.yaml --dry-run
2026-12-23 03:23:33,054 INFO lazarus host friday-nuc: healthy

$ PATH="$PWD/docs/demo/bin:$PATH" lazarus run-once --config docs/demo/config.yaml --dry-run
2026-12-23 03:23:33,607 INFO lazarus opened host_unreachable on friday-nuc
2026-12-23 03:23:33,607 INFO lazarus opened http_unhealthy on friday-nuc
2026-12-23 03:23:33,607 INFO lazarus opened service_down on friday-nuc
2026-12-23 03:23:33,607 INFO lazarus.remediation [dry-run] would run on friday-nuc: systemctl restart friday
2026-12-23 03:23:33,607 INFO lazarus host friday-nuc: down
```

No real hosts needed: [`docs/demo/config.yaml`](docs/demo/config.yaml) points at a name that
never resolves, so the reachable and HTTP checks fail for real, and the `ssh` that
`docs/demo/bin` puts first on `PATH` is a stand-in that answers like `systemctl is-active`
on a stopped unit and never connects anywhere. A real ssh would fail to resolve the name
too, and lazarus counts an ssh failure as no reading rather than a service down. So
`--dry-run` exercises the whole pipeline (checks → debounce → incidents → would-remediate)
without touching anything. The exit code of the second run is `1`. The WARNING lines are
left out above: with `DISCORD_WEBHOOK_URL` unset, alerting is off and each alert is logged
as skipped.

## Configuration

See [`examples/config.yaml`](examples/config.yaml). Each host has checks and an
optional remediation whitelist:

```yaml
poll_interval_seconds: 60
debounce: 2
alerting:
  webhook: ${DISCORD_WEBHOOK_URL}     # read from the environment, never committed
hosts:
  - name: friday-nuc
    address: friday.example.com
    ssh_user: admin
    ssh_port: 22             # optional: the port service/disk/memory/load/swap checks and remediations ssh to
    checks:
      - type: reachable      # TCP connect
        port: 7777
        timeout_seconds: 5
      - type: http_health    # GET, 2xx = healthy
        url: https://friday.example.com/health
        timeout_seconds: 5
        # expect_status: [200, 401]   # optional: these codes count as healthy instead (e.g. behind auth)
      - type: service        # ssh <host> systemctl is-active <name>
        name: friday
        timeout_seconds: 10
      - type: disk           # ssh <host> df -P <path>; fails past max_percent (default 90)
        path: /
        max_percent: 90
      - type: inodes         # ssh <host> df -Pi <path>; a disk out of inodes refuses new files with space free
        path: /
        max_percent: 90
      - type: thinpool       # ssh <host> lvs <vg/lv>; data or metadata past max_percent (an overcommitted
        name: pve/data       # pool fills under every guest while df inside each still looks fine; needs root)
        max_percent: 85
      - type: zpool          # ssh <host> zpool list <pool>; fails when health isn't ONLINE (a pool that
        name: tank           # lost a disk keeps serving) or capacity is past max_percent
        max_percent: 80
      - type: memory         # ssh <host> cat /proc/meminfo; MemTotal less MemAvailable past max_percent
        max_percent: 90
      - type: load           # ssh <host> 5-minute load as a percent of its cores (100 = load equals cores)
        max_percent: 90
      - type: swap           # ssh <host> cat /proc/meminfo; SwapTotal less SwapFree past max_percent
        max_percent: 50      # a box with no swap passes; the memory check covers it
      - type: cert           # TLS handshake on port (default 443); fails under min_days left (default 14)
        name: friday.example.com   # the name the certificate is for (default: the host's address)
        min_days: 14         # an expired, untrusted or wrong-name certificate fails too
    remediation:
      - on: service_down
        service: friday
        action: "systemctl restart friday"
        max_attempts: 2
        cooldown_seconds: 300
```

A remediation's `on` is the incident it answers: `host_unreachable`, `http_unhealthy`,
`service_down`, `disk_full`, `inodes_full`, `thinpool_full`, `zpool_unhealthy`, `memory_high`, `load_high`, `swap_high` or `cert_expiring`. The config is
refused if `on` is anything else, or names an incident no check on that host opens,
because either way the action could never run. The same goes for `service`: it narrows
the remediation to one check's incident (a service's `name`, a disk's `path`, a reachable
check's `port`), so it has to name one of the host's checks of that kind.

## Example alert

```
[FIRING]   friday-nuc: service_down (friday): inactive
[RESOLVED] friday-nuc: service_down (friday)
[FIRING]   friday-nuc: disk_full (/): 92% used, limit 90%
```

## Safety

Remediation runs real commands over SSH, so it is deliberately fenced:

- **Whitelist only.** lazarus runs *only* the `action` you list under a host's
  `remediation`. It never invents commands.
- **No restart loops.** `max_attempts` caps tries per incident and
  `cooldown_seconds` spaces them — a flapping service can't trigger an endless
  restart storm.
- **`--dry-run`** exercises the entire pipeline (checks → detection → "would
  remediate" → state) while executing nothing, so you can audit behavior safely.
- **Every check has a timeout**, so one hung host can never stall the poll loop.

Keep the SSH key least-privilege and the webhook URL in an environment variable.

## What it does — and what it doesn't

It does: poll hosts, debounce flapping, open/close incidents, run whitelisted
remediations under hard limits, alert on state changes, persist state.

It does **not** (by design, for now): no web dashboard, no auth/users, no metrics
database, no HA/clustering, no plugins. It is a focused tool, not a platform.

## Roadmap

- Read-only web status page
- Pluggable remediation handlers
- Async polling for large fleets

## Development

```bash
python -m venv .venv
.venv/Scripts/python -m pip install -e ".[dev]"   # Linux/macOS: .venv/bin/...
.venv/Scripts/python -m pytest
.venv/Scripts/ruff check src tests
```

## License

MIT — see [LICENSE](LICENSE).
