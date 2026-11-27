# pathmon

Network path change monitor with email alerts.

`pathmon` traces the route from a source host to a destination host,
works out which of several known redundant paths (for example 4 WAN
links) the traffic is currently taking, and emails an alert whenever
the path changes. The alert shows the previous and current paths
hop by hop, with hostnames, so you can see exactly what moved.

It's a single-file, standard-library-only Python script meant to run
as a long-lived service (systemd) or on a schedule (cron).

## How it works

### Identifying a path

Each known path is described with `--path "NAME=SIG[,SIG...][@MIN]"`.
The signature entries are IPs or CIDR ranges that only show up on
that path — a WAN router interface, a provider PE, a tunnel endpoint.
A trace matches a path when at least `MIN` of its signature entries
respond (default: all of them).

A trace that matches no known path is reported as `UNKNOWN`, and a
trace where no hop answers at all is reported as `NO RESPONSE`. Both
count as paths, so moving to or from them also triggers an alert.

### Avoiding false alarms

A new path must be seen on `--confirm` consecutive checks (default 2)
before an alert is sent, so a single odd trace doesn't page anyone.
The last confirmed path is kept in the state file, so restarts don't
trigger a spurious alert. If an alert email fails to send, the change
stays pending and delivery is retried on the next check.

### Hostnames

Hop IPs are named from `--hostname IP=NAME` first (useful for hops
with no PTR record), then from reverse DNS, unless `--no-dns` is
given.

### Email delivery

| Method | Behavior |
|---|---|
| `smtp` (default) | Talks to an SMTP server directly. Supports `--smtp-security none\|starttls\|ssl` and optional auth via `--smtp-user`. The password is read from `--smtp-password-file` or from the environment variable named by `--smtp-password-env` (default `PATHMON_SMTP_PASSWORD`) — it is never accepted on the command line, where any local user could see it with `ps`. |
| `sendmail` | Pipes the message to the local sendmail binary (Postfix, Exim, msmtp, ssmtp, ...). |

### State file

Each destination gets its own JSON state file holding the last
confirmed path, any pending (unconfirmed) change, and change history.

Default location: `/var/lib/pathmon/pathmon-<dest>.json` when run as
root, otherwise `~/.local/state/pathmon/pathmon-<dest>.json`. Override
with `--state-file`. Several instances (one per destination) can run
side by side.

## Requirements

- Python 3.6+
- The Linux `traceroute` package
- Standard library only — no pip dependencies

ICMP and TCP traces (`--protocol icmp|tcp`) need root or
`CAP_NET_RAW`; UDP (the default) does not.

## Typical workflow

1. Find the signature hops for each path:
   ```sh
   pathmon.py --dest 10.50.0.10 --trace-only
   ```
2. Check email delivery:
   ```sh
   pathmon.py --dest 10.50.0.10 --test-email ...
   ```
   (add `--test-email` to the full command)
3. Run it as a service (see below), or from cron with `--once`.

## Command line options

### Target

| Option | Description |
|---|---|
| `-d, --dest HOST` | **(required)** Host or IP to trace to. |
| `--dest-label NAME` | Friendly destination name for alerts (default: `--dest`). |
| `--source-label NAME` | Friendly source name for alerts (default: this host's name). |

### Known paths

| Option | Description |
|---|---|
| `-p, --path NAME=SIG[,SIG...][@MIN]` | A known path and its signature hops (IPs or CIDRs). Matches when at least `MIN` signature entries respond (default: all). Repeatable — one per known path. At least one `--path` is required unless `--trace-only` is used. |

### Hostnames

| Option | Description |
|---|---|
| `--hostname IP=NAME` | Name to show for a hop IP, used before reverse DNS. Repeatable. |
| `--no-dns` | Do not reverse-resolve hop IPs. |
| `--dns-timeout SEC` | Time budget for all reverse lookups in one check (default: `3.0`). |

### Monitoring

| Option | Description |
|---|---|
| `--interval SEC` | Seconds between checks in daemon mode (default: `60`). |
| `--confirm N` | Consecutive sightings of a new path before alerting (default: `2`). |
| `--state-file FILE` | JSON run state file (default: `/var/lib/pathmon/pathmon-<dest>.json` as root, else `~/.local/state/pathmon/pathmon-<dest>.json`). |
| `--log-file FILE` | Also log to this file (stderr is always used). |
| `--ignore-no-response` | Skip checks where no hop answers instead of treating them as a path change. |

### Traceroute

| Option | Description |
|---|---|
| `--protocol udp\|icmp\|tcp` | Probe type; `icmp` and `tcp` need root (default: `udp`). |
| `--port PORT` | Destination port (tcp) or base port (udp). |
| `--max-hops N` | Maximum TTL (default: `30`). |
| `--queries N` | Probes per hop (default: `3`). |
| `--wait SEC` | Seconds to wait for each probe reply (default: `2.0`). |
| `--source-address IP` | Source address for probes (`traceroute -s`). |
| `--interface IFACE` | Interface for probes (`traceroute -i`). |
| `--traceroute-bin PATH` | Traceroute binary (default: `traceroute`). |
| `--traceroute-arg ARG` | Extra argument for traceroute, e.g. `--traceroute-arg=-6`. Repeatable. |
| `--ssh CMD` | Run the trace on a remote source host, e.g. `--ssh "ssh -o BatchMode=yes netops@host-a"`. |
| `--trace-timeout SEC` | Give up on a trace after this long (default: `180.0`). |

### Email

| Option | Description |
|---|---|
| `--to ADDR` | Alert recipient; repeat or comma-separate for several. Required unless `--no-email`, `--trace-only`, or `--dry-run` is used. |
| `--from ADDR` | Sender address (default: `pathmon@<this host>`). |
| `--email-method smtp\|sendmail` | How to deliver alerts (default: `smtp`). |
| `--subject-prefix TEXT` | Subject line prefix (default: `[PathMon]`). |
| `--notes TEXT` | Freeform note included in alert emails, e.g. `--notes "If the path contains hq-wan-rtr2, page netops"`. |
| `--no-raw-trace` | Leave the raw traceroute output out of alerts. |
| `--no-email` | Log path changes only; send no email. |

### SMTP (with `--email-method smtp`)

| Option | Description |
|---|---|
| `--smtp-host HOST` | SMTP server (default: `localhost`). |
| `--smtp-port PORT` | SMTP port (default: `25`, or `587` with starttls, `465` with ssl). |
| `--smtp-security none\|starttls\|ssl` | Connection security (default: `none`). |
| `--smtp-user USER` | Log in with this user name. |
| `--smtp-password-file FILE` | Read the SMTP password from this file. |
| `--smtp-password-env VAR` | Environment variable holding the SMTP password (default: `PATHMON_SMTP_PASSWORD`). |
| `--smtp-no-verify` | Skip TLS certificate checks (for relays with self-signed certs). |
| `--smtp-timeout SEC` | SMTP connection timeout (default: `30.0`). |

### sendmail (with `--email-method sendmail`)

| Option | Description |
|---|---|
| `--sendmail-path PATH` | sendmail binary (default: `/usr/sbin/sendmail`). |

### Run modes (default: run forever)

These three are mutually exclusive:

| Option | Description |
|---|---|
| `--once` | Run a single check and exit (for cron). |
| `--trace-only` | Run one trace, show hops and signature matches, and exit (no state, no email). |
| `--test-email` | Send a sample alert built from a live trace and exit. |

### Other

| Option | Description |
|---|---|
| `--dry-run` | Print alert emails to stdout instead of sending them (state is still updated). |
| `-v, --verbose` | Debug logging. |
| `--version` | Show the version and exit. |
| `-h, --help` | Show the full help and exit. |

## Example

```sh
pathmon.py --dest 10.50.0.10 --dest-label dc2-app-01 \
    --source-label hq-core-01 --protocol icmp \
    --path "Path 1 - MPLS Carrier A=10.10.1.1,10.20.1.1" \
    --path "Path 2 - MPLS Carrier B=10.10.2.1,10.20.2.1" \
    --path "Path 3 - SD-WAN Internet=172.16.30.0/30,198.51.100.1@1" \
    --path "Path 4 - LTE Backup=192.168.40.1" \
    --hostname 10.10.1.1=hq-wan-rtr1 --hostname 10.10.2.1=hq-wan-rtr2 \
    --to netops@example.com --from pathmon@example.com \
    --email-method smtp --smtp-host smtp.example.com \
    --smtp-security starttls --smtp-user pathmon@example.com
```

- Find signature hops first: `pathmon.py --dest 10.50.0.10 --trace-only`
- Check email delivery: add `--test-email` to the full command
- Single check (cron): add `--once` to the full command

The SMTP password is read from `$PATHMON_SMTP_PASSWORD` or
`--smtp-password-file`, never from the command line.

## Running as a systemd service

`/etc/systemd/system/pathmon-dc2.service`:

```ini
[Unit]
Description=Network path monitor hq-core-01 -> dc2-app-01
After=network-online.target
Wants=network-online.target

[Service]
EnvironmentFile=-/etc/pathmon/smtp.env
ExecStart=/usr/local/bin/pathmon.py \
    --dest 10.50.0.10 --dest-label dc2-app-01 \
    --source-label hq-core-01 --protocol icmp \
    --path "Path 1 - MPLS Carrier A=10.10.1.1,10.20.1.1" \
    --path "Path 2 - MPLS Carrier B=10.10.2.1,10.20.2.1" \
    --path "Path 3 - SD-WAN Internet=172.16.30.0/30,198.51.100.1@1" \
    --path "Path 4 - LTE Backup=192.168.40.1" \
    --hostname 10.10.1.1=hq-wan-rtr1 --hostname 10.10.2.1=hq-wan-rtr2 \
    --to netops@example.com --from pathmon@example.com \
    --email-method smtp --smtp-host smtp.example.com \
    --smtp-security starttls --smtp-user pathmon@example.com
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

The optional `/etc/pathmon/smtp.env` (mode `0600`) holds the SMTP
password:

```
PATHMON_SMTP_PASSWORD=secret
```

## Running from cron

Put the full command, with `--once` added, in a small wrapper script
and run it from cron, e.g. every 2 minutes:

```cron
*/2 * * * * /usr/local/bin/pathmon-dc2.sh
```
