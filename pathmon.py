#!/usr/bin/env python3
r"""
pathmon.py - Network path change monitor with email alerts.

Traces the path from a source host to a destination host, works out which
of the known paths (for example 4 redundant WAN paths) is in use, and sends
an email alert whenever the path changes. The alert shows the previous and
current paths hop by hop, with hostnames.

All settings come from command line arguments (run with --help for the
full list). Only the run state (last confirmed path, pending change and
change history) is kept on disk, in a JSON state file.

How a path is identified
  Each known path is given as --path "NAME=SIG[,SIG...][@MIN]". The
  signature entries are IPs or CIDR ranges that only show up on that path
  (a WAN router interface, a provider PE, a tunnel endpoint). A trace
  matches a path when at least MIN of its signature entries respond
  (default: all of them). A trace that matches nothing is reported as
  UNKNOWN, and a trace where no hop answers at all is reported as
  NO RESPONSE. Both count as paths, so a move to or from them also alerts.

Avoiding false alarms
  A new path must be seen on --confirm consecutive checks (default 2)
  before an alert is sent, so one odd trace does not page anyone. The last
  confirmed path is kept in the state file, so restarts do not alert. If an
  alert email fails to send, the change stays pending and the send is
  retried on the next check.

Hostnames
  Taken from --hostname IP=NAME first (useful for hops with no PTR
  record), then from reverse DNS unless --no-dns is given.

Email delivery
  --email-method sendmail   pipes the message to the local sendmail binary
                            (Postfix, Exim, msmtp, ssmtp, ...).
  --email-method smtp       talks to an SMTP server directly, with
                            --smtp-security none, starttls or ssl, and
                            optional auth (--smtp-user). The password is
                            read from --smtp-password-file or from the
                            environment variable named by
                            --smtp-password-env (default
                            PATHMON_SMTP_PASSWORD). It is never taken on
                            the command line, where any local user could
                            see it with ps.

State file
  Default: /var/lib/pathmon/pathmon-<dest>.json when run as root, otherwise
  ~/.local/state/pathmon/pathmon-<dest>.json. Override with --state-file.
  Each destination gets its own file, so several instances can run side by
  side.

Requirements
  Python 3.6+ and the Linux "traceroute" package. Standard library only.
  ICMP and TCP traces (--protocol icmp|tcp) need root or CAP_NET_RAW; UDP
  (the default) does not.

Typical workflow
  1. Find signature hops for each path:
       pathmon.py --dest 10.50.0.10 --trace-only
  2. Check email delivery: add --test-email to the full command.
  3. Run it as a service (below), or from cron with --once.

Example systemd unit (/etc/systemd/system/pathmon-dc2.service)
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

  The optional /etc/pathmon/smtp.env (mode 0600) holds the SMTP password:
  PATHMON_SMTP_PASSWORD=secret

Example cron use
  Put the full command, with --once added, in a small wrapper script and
  run it from cron, e.g. every 2 minutes:
  */2 * * * * /usr/local/bin/pathmon-dc2.sh
"""

import argparse
import concurrent.futures
import fcntl
import html
import ipaddress
import json
import logging
import logging.handlers
import os
import re
import shlex
import signal
import smtplib
import socket
import ssl
import subprocess
import sys
import threading
import time
from email.message import EmailMessage
from email.utils import formatdate, make_msgid, parseaddr

__version__ = "2.0.0"

LOG = logging.getLogger("pathmon")

NO_RESPONSE = "NO RESPONSE"
UNKNOWN = "UNKNOWN"
HISTORY_LIMIT = 100
HOP_HEADERS = ("Hop", "IP Address", "Hostname", "RTT")
DEFAULT_SMTP_PORTS = {"none": 25, "starttls": 587, "ssl": 465}

EPILOG = r"""
example:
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

  find signature hops first:  pathmon.py --dest 10.50.0.10 --trace-only
  check email delivery:       add --test-email to the full command
  single check (cron):        add --once to the full command

  The SMTP password is read from $PATHMON_SMTP_PASSWORD or
  --smtp-password-file, never from the command line.
"""


class TraceError(Exception):
    pass


class MailError(Exception):
    pass


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

def positive_int(text):
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError("%r is not a whole number" % text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return value


def positive_float(text):
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError("%r is not a number" % text)
    if value <= 0:
        raise argparse.ArgumentTypeError("must be greater than 0")
    return value


def parse_path_spec(spec):
    """Parse --path "NAME=SIG[,SIG...][@MIN]" into a path dict."""
    name, sep, sigpart = spec.rpartition("=")
    name = name.strip()
    if not sep or not name:
        raise ValueError("--path %r: expected NAME=SIG[,SIG...][@MIN]" % spec)
    min_match = None
    if "@" in sigpart:
        sigpart, _, min_text = sigpart.rpartition("@")
        try:
            min_match = int(min_text)
        except ValueError:
            raise ValueError("--path %r: %r after @ is not a whole number" % (spec, min_text))
    signature = [s.strip() for s in sigpart.split(",") if s.strip()]
    if not signature:
        raise ValueError("--path %r: no signature hops given" % spec)
    networks = []
    for entry in signature:
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            raise ValueError("--path %r: %r is not an IP address or CIDR" % (spec, entry))
    if min_match is None:
        min_match = len(networks)
    if not 1 <= min_match <= len(networks):
        raise ValueError("--path %r: @MIN must be between 1 and %d" % (spec, len(networks)))
    return {"name": name, "signature": signature, "min_match": min_match, "_networks": networks}


def parse_hostname_spec(spec):
    """Parse --hostname "IP=NAME" into (ip, name)."""
    ip, sep, name = spec.partition("=")
    addr = _parse_ip(ip.strip()) if sep else None
    if not addr or not name.strip():
        raise ValueError("--hostname %r: expected IP=NAME" % spec)
    return addr, name.strip()


def default_state_file(dest):
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", dest)
    if os.geteuid() == 0:
        base = "/var/lib/pathmon"
    else:
        base = os.path.join(os.path.expanduser("~"), ".local", "state", "pathmon")
    return os.path.join(base, "pathmon-%s.json" % safe)


def build_parser():
    ap = argparse.ArgumentParser(
        prog="pathmon.py",
        description="Monitor the network path between two hosts and email an alert when it changes.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter)

    g = ap.add_argument_group("target")
    g.add_argument("-d", "--dest", required=True, metavar="HOST",
                   help="host or IP to trace to")
    g.add_argument("--dest-label", metavar="NAME",
                   help="friendly destination name for alerts (default: --dest)")
    g.add_argument("--source-label", metavar="NAME",
                   help="friendly source name for alerts (default: this host's name)")

    g = ap.add_argument_group("known paths")
    g.add_argument("-p", "--path", action="append", default=[], metavar="NAME=SIG[,SIG...][@MIN]",
                   help="a known path and its signature hops (IPs or CIDRs). It matches when at "
                        "least MIN signature entries respond (default: all). Repeat for each path.")

    g = ap.add_argument_group("hostnames")
    g.add_argument("--hostname", action="append", default=[], metavar="IP=NAME",
                   help="name to show for a hop IP, used before reverse DNS. Repeatable.")
    g.add_argument("--no-dns", action="store_true",
                   help="do not reverse-resolve hop IPs")
    g.add_argument("--dns-timeout", type=positive_float, default=3.0, metavar="SEC",
                   help="time budget for all reverse lookups in one check (default: %(default)s)")

    g = ap.add_argument_group("monitoring")
    g.add_argument("--interval", type=positive_int, default=60, metavar="SEC",
                   help="seconds between checks in daemon mode (default: %(default)s)")
    g.add_argument("--confirm", type=positive_int, default=2, metavar="N",
                   help="consecutive sightings of a new path before alerting (default: %(default)s)")
    g.add_argument("--state-file", metavar="FILE",
                   help="JSON run state file (default: /var/lib/pathmon/pathmon-<dest>.json as root, "
                        "else ~/.local/state/pathmon/pathmon-<dest>.json)")
    g.add_argument("--log-file", metavar="FILE",
                   help="also log to this file (stderr is always used)")
    g.add_argument("--ignore-no-response", action="store_true",
                   help="skip checks where no hop answers instead of treating them as a path change")

    g = ap.add_argument_group("traceroute")
    g.add_argument("--protocol", choices=("udp", "icmp", "tcp"), default="udp",
                   help="probe type; icmp and tcp need root (default: %(default)s)")
    g.add_argument("--port", type=positive_int, metavar="PORT",
                   help="destination port (tcp) or base port (udp)")
    g.add_argument("--max-hops", type=positive_int, default=30, metavar="N",
                   help="maximum TTL (default: %(default)s)")
    g.add_argument("--queries", type=positive_int, default=3, metavar="N",
                   help="probes per hop (default: %(default)s)")
    g.add_argument("--wait", type=positive_float, default=2.0, metavar="SEC",
                   help="seconds to wait for each probe reply (default: %(default)s)")
    g.add_argument("--source-address", metavar="IP",
                   help="source address for probes (traceroute -s)")
    g.add_argument("--interface", metavar="IFACE",
                   help="interface for probes (traceroute -i)")
    g.add_argument("--traceroute-bin", default="traceroute", metavar="PATH",
                   help="traceroute binary (default: %(default)s)")
    g.add_argument("--traceroute-arg", action="append", default=[], metavar="ARG",
                   help="extra argument for traceroute, e.g. --traceroute-arg=-6. Repeatable.")
    g.add_argument("--ssh", metavar="CMD",
                   help='run the trace on a remote source host, e.g. '
                        '--ssh "ssh -o BatchMode=yes netops@host-a"')
    g.add_argument("--trace-timeout", type=positive_float, default=180.0, metavar="SEC",
                   help="give up on a trace after this long (default: %(default)s)")

    g = ap.add_argument_group("email")
    g.add_argument("--to", action="append", default=[], metavar="ADDR",
                   help="alert recipient; repeat or comma-separate for several")
    g.add_argument("--from", dest="from_addr", metavar="ADDR",
                   help="sender address (default: pathmon@<this host>)")
    g.add_argument("--email-method", choices=("smtp", "sendmail"), default="smtp",
                   help="how to deliver alerts (default: %(default)s)")
    g.add_argument("--subject-prefix", default="[PathMon]", metavar="TEXT",
                   help="subject line prefix (default: %(default)s)")
    g.add_argument("--notes", metavar="TEXT",
                   help='freeform note included in alert emails, e.g. '
                        '--notes "If the path contains hq-wan-rtr2, page netops"')
    g.add_argument("--no-raw-trace", action="store_true",
                   help="leave the raw traceroute output out of alerts")
    g.add_argument("--no-email", action="store_true",
                   help="log path changes only; send no email")

    g = ap.add_argument_group("smtp (with --email-method smtp)")
    g.add_argument("--smtp-host", default="localhost", metavar="HOST",
                   help="SMTP server (default: %(default)s)")
    g.add_argument("--smtp-port", type=positive_int, metavar="PORT",
                   help="SMTP port (default: 25, or 587 with starttls, 465 with ssl)")
    g.add_argument("--smtp-security", choices=("none", "starttls", "ssl"), default="none",
                   help="connection security (default: %(default)s)")
    g.add_argument("--smtp-user", metavar="USER",
                   help="log in with this user name")
    g.add_argument("--smtp-password-file", metavar="FILE",
                   help="read the SMTP password from this file")
    g.add_argument("--smtp-password-env", default="PATHMON_SMTP_PASSWORD", metavar="VAR",
                   help="environment variable holding the SMTP password (default: %(default)s)")
    g.add_argument("--smtp-no-verify", action="store_true",
                   help="skip TLS certificate checks (for relays with self-signed certs)")
    g.add_argument("--smtp-timeout", type=positive_float, default=30.0, metavar="SEC",
                   help="SMTP connection timeout (default: %(default)s)")

    g = ap.add_argument_group("sendmail (with --email-method sendmail)")
    g.add_argument("--sendmail-path", default="/usr/sbin/sendmail", metavar="PATH",
                   help="sendmail binary (default: %(default)s)")

    g = ap.add_argument_group("run modes (default: run forever)")
    mode = g.add_mutually_exclusive_group()
    mode.add_argument("--once", action="store_true",
                      help="run a single check and exit (for cron)")
    mode.add_argument("--trace-only", action="store_true",
                      help="run one trace, show hops and signature matches, and exit "
                           "(no state, no email)")
    mode.add_argument("--test-email", action="store_true",
                      help="send a sample alert built from a live trace and exit")
    g.add_argument("--dry-run", action="store_true",
                   help="print alert emails to stdout instead of sending them (state is still updated)")
    g.add_argument("-v", "--verbose", action="store_true",
                   help="debug logging")
    g.add_argument("--version", action="version", version="pathmon %s" % __version__)
    return ap


def build_config(args, ap):
    """Check the parsed arguments and turn them into the settings dict."""
    try:
        paths = [parse_path_spec(spec) for spec in args.path]
        hostnames = dict(parse_hostname_spec(spec) for spec in args.hostname)
        ssh = shlex.split(args.ssh) if args.ssh else None
    except ValueError as exc:
        ap.error(str(exc))
    names = [p["name"] for p in paths]
    for name in names:
        if name in (UNKNOWN, NO_RESPONSE):
            ap.error("path name %r is reserved" % name)
        if names.count(name) > 1:
            ap.error("path name %r is used more than once" % name)
    if not paths and not args.trace_only:
        ap.error("at least one --path is required (use --trace-only to see the hops first)")

    dest = args.dest.strip()
    to = [a.strip() for item in args.to for a in item.split(",") if a.strip()]
    from_addr = args.from_addr or "pathmon@%s" % socket.gethostname()
    sender_addr = parseaddr(from_addr)[1]
    if not sender_addr:
        ap.error("--from %r is not a valid address" % from_addr)
    if sender_addr.startswith("-"):
        # Passed as a bare argv word to sendmail's -f; a leading "-" would
        # let it be read as another sendmail option instead of an address.
        ap.error("--from %r is not allowed: the address may not start with '-'" % from_addr)
    if not to and not (args.no_email or args.trace_only or args.dry_run):
        ap.error("--to is required (or use --no-email to only log changes)")
    if args.smtp_password_file:
        if not os.access(args.smtp_password_file, os.R_OK):
            ap.error("--smtp-password-file %s is not readable" % args.smtp_password_file)
        try:
            mode = os.stat(args.smtp_password_file).st_mode
        except OSError:
            mode = None
        if mode is not None and mode & 0o077:
            LOG.warning("--smtp-password-file %s is readable by group/other; "
                        "run: chmod 600 %s", args.smtp_password_file, args.smtp_password_file)

    return {
        "source_label": args.source_label or socket.gethostname(),
        "destination": dest,
        "destination_label": args.dest_label or dest,
        "interval_seconds": args.interval,
        "confirm_count": args.confirm,
        "state_file": args.state_file or default_state_file(dest),
        "log_file": args.log_file,
        "alert_on_no_response": not args.ignore_no_response,
        "dns_lookup": not args.no_dns,
        "dns_timeout_seconds": args.dns_timeout,
        "hostnames": hostnames,
        "paths": paths,
        "traceroute": {
            "binary": args.traceroute_bin,
            "protocol": args.protocol,
            "port": args.port,
            "max_hops": args.max_hops,
            "queries": args.queries,
            "wait_seconds": args.wait,
            "source_address": args.source_address,
            "interface": args.interface,
            "extra_args": args.traceroute_arg,
            "ssh_command": ssh,
            "timeout_seconds": args.trace_timeout,
        },
        "email": {
            "enabled": not args.no_email,
            "method": args.email_method,
            "from": from_addr,
            "to": to,
            "subject_prefix": args.subject_prefix,
            "notes": args.notes,
            "include_raw_trace": not args.no_raw_trace,
            "sendmail_path": args.sendmail_path,
            "smtp": {
                "host": args.smtp_host,
                "port": args.smtp_port or DEFAULT_SMTP_PORTS[args.smtp_security],
                "security": args.smtp_security,
                "verify_tls": not args.smtp_no_verify,
                "username": args.smtp_user,
                "password_file": args.smtp_password_file,
                "password_env": args.smtp_password_env,
                "timeout_seconds": args.smtp_timeout,
            },
        },
    }


# ---------------------------------------------------------------------------
# Traceroute
# ---------------------------------------------------------------------------

HOP_RE = re.compile(r"^\s*(\d+)\s+(.*)$")
HEADER_RE = re.compile(r"^traceroute6?\s+to\s+(\S+)\s+\(([^)]+)\)")
CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")
HEADER_CRLF_RE = re.compile(r"[\r\n]+")


def header_safe(text):
    """Collapse CR/LF so a value can't fold in extra email headers."""
    return HEADER_CRLF_RE.sub(" ", str(text)).strip()


def build_trace_command(cfg):
    tr = cfg["traceroute"]
    cmd = [
        str(tr["binary"]), "-n",
        "-q", str(int(tr["queries"])),
        "-w", str(tr["wait_seconds"]),
        "-m", str(int(tr["max_hops"])),
    ]
    if tr["protocol"] == "icmp":
        cmd.append("-I")
    elif tr["protocol"] == "tcp":
        cmd.append("-T")
    if tr.get("port"):
        cmd += ["-p", str(int(tr["port"]))]
    if tr.get("source_address"):
        cmd += ["-s", str(tr["source_address"])]
    if tr.get("interface"):
        cmd += ["-i", str(tr["interface"])]
    cmd += [str(a) for a in (tr.get("extra_args") or [])]
    cmd.append(cfg["destination"])
    ssh = tr.get("ssh_command")
    if ssh:
        # ssh joins its arguments into one remote shell command line, so
        # quote each piece of the traceroute command here.
        cmd = [str(a) for a in ssh] + [" ".join(shlex.quote(c) for c in cmd)]
    return cmd


def _parse_ip(token):
    try:
        return str(ipaddress.ip_address(token.strip("()[],")))
    except ValueError:
        return None


def parse_traceroute(output):
    """Parse numeric (-n) traceroute output into a list of hop dicts."""
    dest_ip = None
    hops = []
    for line in output.splitlines():
        if dest_ip is None:
            header = HEADER_RE.match(line.strip())
            if header:
                dest_ip = _parse_ip(header.group(2))
                continue
        match = HOP_RE.match(line)
        if not match:
            continue
        hop = {"ttl": int(match.group(1)), "ips": [], "rtt_ms": None, "flags": []}
        rtts = []
        for tok in match.group(2).split():
            if tok in ("*", "ms"):
                continue
            if tok.startswith("!"):
                hop["flags"].append(tok)
                continue
            ip = _parse_ip(tok)
            if ip:
                if ip not in hop["ips"]:
                    hop["ips"].append(ip)
                continue
            try:
                rtts.append(float(tok))
            except ValueError:
                pass  # annotations such as <syn,ack>
        if rtts:
            hop["rtt_ms"] = min(rtts)
        hops.append(hop)
    return hops, dest_ip


def unique_ips(hops):
    out = []
    for hop in hops:
        for ip in hop["ips"]:
            if ip not in out:
                out.append(ip)
    return out


def score_paths(hops, paths, ips=None):
    """Return (responding addresses, [(path, signature entries that hit)])."""
    seen = [ipaddress.ip_address(ip) for ip in (unique_ips(hops) if ips is None else ips)]
    results = []
    for path in paths:
        hits = [sig for sig, net in zip(path["signature"], path["_networks"])
                if any(addr in net for addr in seen)]
        results.append((path, hits))
    return seen, results


def match_path(hops, paths, ips=None):
    """Return (path name, signature entries that matched)."""
    seen, results = score_paths(hops, paths, ips=ips)
    if not seen:
        return NO_RESPONSE, []
    qualified = []
    for idx, (path, hits) in enumerate(results):
        if len(hits) >= path["min_match"]:
            qualified.append((len(hits) / float(len(path["_networks"])), len(hits), -idx, path, hits))
    if not qualified:
        return UNKNOWN, []
    best = max(qualified, key=lambda q: q[:3])
    ties = [q[3]["name"] for q in qualified if q[:2] == best[:2]]
    if len(ties) > 1:
        LOG.warning("Trace matches several paths equally (%s); using %s. "
                    "Make the signatures more specific.", ", ".join(ties), best[3]["name"])
    return best[3]["name"], best[4]


class Resolver(object):
    """Reverse DNS with a static override map, a cache and a time budget."""

    OK_TTL = 3600
    FAIL_TTL = 300

    def __init__(self, static_map, enabled, timeout):
        self.static = dict(static_map)
        self.enabled = bool(enabled)
        self.timeout = float(timeout)
        self._cache = {}
        self._pool = concurrent.futures.ThreadPoolExecutor(max_workers=8) if self.enabled else None

    @staticmethod
    def _ptr(ip):
        try:
            name = socket.gethostbyaddr(ip)[0]
        except Exception:
            return ""
        # PTR records are answered by whoever controls the hop, so strip
        # control characters before this text reaches logs or email bodies.
        return CTRL_RE.sub(" ", name).strip()

    def resolve_many(self, ips):
        now = time.monotonic()
        out, pending = {}, {}
        for ip in ips:
            if ip in self.static:
                out[ip] = self.static[ip]
            elif not self.enabled:
                out[ip] = ""
            else:
                cached = self._cache.get(ip)
                if cached and cached[1] > now:
                    out[ip] = cached[0]
                else:
                    pending[ip] = self._pool.submit(self._ptr, ip)
        deadline = now + self.timeout
        for ip, fut in pending.items():
            try:
                name = fut.result(timeout=max(0.0, deadline - time.monotonic()))
            except concurrent.futures.TimeoutError:
                out[ip] = ""
                continue
            out[ip] = name
            ttl = self.OK_TTL if name else self.FAIL_TTL
            self._cache[ip] = (name, time.monotonic() + ttl)
        return out

    def close(self):
        if self._pool:
            self._pool.shutdown(wait=False)


def observe(cfg, resolver):
    """Run one trace and return an observation dict."""
    cmd = build_trace_command(cfg)
    timeout = float(cfg["traceroute"]["timeout_seconds"])
    LOG.debug("Running: %s", " ".join(shlex.quote(c) for c in cmd))
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              encoding="utf-8", errors="replace", timeout=timeout)
    except FileNotFoundError:
        raise TraceError("command not found: %s (install traceroute or use --traceroute-bin)" % cmd[0])
    except subprocess.TimeoutExpired:
        raise TraceError("trace did not finish within %.0f seconds" % timeout)

    hops, dest_ip = parse_traceroute(proc.stdout)
    raw = proc.stdout
    if dest_ip is None:
        # Some traceroute builds print the header line on stderr.
        for line in proc.stderr.splitlines():
            header = HEADER_RE.match(line.strip())
            if header:
                dest_ip = _parse_ip(header.group(2))
                raw = line.strip() + "\n" + raw
                break
    if not hops:
        detail = proc.stderr.strip() or "no output"
        raise TraceError("no hops in traceroute output (exit %d): %s" % (proc.returncode, detail))
    if proc.returncode != 0 and proc.stderr.strip():
        LOG.warning("traceroute exit %d: %s", proc.returncode, proc.stderr.strip())

    ips = unique_ips(hops)
    name, hits = match_path(hops, cfg["paths"], ips=ips)
    names = resolver.resolve_many(ips)
    for hop in hops:
        hop["names"] = [names.get(ip, "") for ip in hop["ips"]]
    reached = bool(dest_ip) and any(dest_ip in hop["ips"] for hop in hops)
    return {
        "name": name,
        "matched": hits,
        "hops": hops,
        "dest_ip": dest_ip,
        "reached": reached,
        "time": time.time(),
        "raw": raw.rstrip(),
    }


# ---------------------------------------------------------------------------
# Formatting helpers
# ---------------------------------------------------------------------------

def fmt_time(ts):
    if not ts:
        return "-"
    return time.strftime("%Y-%m-%d %H:%M:%S %Z", time.localtime(ts))


def fmt_duration(seconds):
    seconds = int(max(0, seconds))
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    if days:
        return "%dd %dh %dm" % (days, hours, minutes)
    if hours:
        return "%dh %dm" % (hours, minutes)
    if minutes:
        return "%dm %ds" % (minutes, secs)
    return "%ds" % secs


def hop_meta(hop):
    parts = []
    if hop.get("rtt_ms") is not None:
        parts.append("%.1f ms" % hop["rtt_ms"])
    parts += hop.get("flags") or []
    return " ".join(parts)


def hop_rows(hops):
    rows = []
    for hop in hops:
        if not hop["ips"]:
            rows.append((str(hop["ttl"]), "*", "", ""))
            continue
        names = hop.get("names") or []
        for i, ip in enumerate(hop["ips"]):
            name = names[i] if i < len(names) else ""
            rows.append((str(hop["ttl"]) if i == 0 else "", ip, name or "-",
                         hop_meta(hop) if i == 0 else ""))
    return rows


def text_table(headers, rows, right_align=(0,)):
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))

    def fmt(row):
        cells = [c.rjust(widths[i]) if i in right_align else c.ljust(widths[i])
                 for i, c in enumerate(row)]
        return "  ".join(cells).rstrip()

    return [fmt(headers), fmt(["-" * w for w in widths])] + [fmt(r) for r in rows]


def changed_hops(prev_hops, curr_hops):
    prev = {h["ttl"]: set(h["ips"]) for h in prev_hops}
    curr = {h["ttl"]: set(h["ips"]) for h in curr_hops}
    return sorted(t for t in set(prev) | set(curr) if prev.get(t) != curr.get(t))


def yes_no(flag):
    return "yes" if flag else "no"


# ---------------------------------------------------------------------------
# Email
# ---------------------------------------------------------------------------

class Mailer(object):
    def __init__(self, cfg, dry_run=False):
        self.cfg = cfg
        self.em = cfg["email"]
        self.dry_run = dry_run

    # -- delivery ----------------------------------------------------------

    def send(self, msg):
        if self.dry_run:
            sys.stdout.write(msg.as_string() + "\n")
            sys.stdout.flush()
            LOG.info("Dry run: email printed to stdout, not sent")
            return
        if not self.em.get("enabled", True):
            LOG.info("Email disabled (--no-email); not sending: %s", msg["Subject"])
            return
        if self.em["method"] == "sendmail":
            self._send_sendmail(msg)
        else:
            self._send_smtp(msg)
        LOG.info("Email sent via %s to %s: %s", self.em["method"], ", ".join(self.em["to"]), msg["Subject"])

    def _send_sendmail(self, msg):
        path = self.em["sendmail_path"]
        sender = parseaddr(self.em["from"])[1]
        cmd = [path, "-t", "-oi", "-f", sender]
        try:
            proc = subprocess.run(cmd, input=msg.as_bytes(), stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, timeout=60)
        except FileNotFoundError:
            raise MailError("sendmail not found at %s (use --sendmail-path)" % path)
        except subprocess.TimeoutExpired:
            raise MailError("sendmail did not finish within 60 seconds")
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", "replace").strip()
            raise MailError("sendmail exit %d: %s" % (proc.returncode, err or "no error text"))

    def _send_smtp(self, msg):
        smtp = self.em["smtp"]
        host, port = smtp["host"], int(smtp["port"])
        security = smtp["security"]
        timeout = float(smtp.get("timeout_seconds") or 30)
        context = ssl.create_default_context()
        if not smtp.get("verify_tls", True):
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

        username = smtp.get("username")
        password = None
        if username:
            if smtp.get("password_file"):
                try:
                    with open(smtp["password_file"]) as fh:
                        password = fh.read().rstrip("\r\n")
                except OSError as exc:
                    raise MailError("cannot read SMTP password file: %s" % exc)
            elif smtp.get("password_env"):
                password = os.environ.get(smtp["password_env"])
            if password is None:
                raise MailError("--smtp-user is set but no password was found "
                                "(use --smtp-password-file or set $%s)" % smtp.get("password_env"))

        try:
            if security == "ssl":
                server = smtplib.SMTP_SSL(host, port, timeout=timeout, context=context)
            else:
                server = smtplib.SMTP(host, port, timeout=timeout)
        except (OSError, smtplib.SMTPException) as exc:
            raise MailError("cannot connect to SMTP server %s:%d: %s" % (host, port, exc))
        try:
            server.ehlo()
            if security == "starttls":
                server.starttls(context=context)
                server.ehlo()
            if username:
                server.login(username, password)
            server.send_message(msg)
        except (OSError, smtplib.SMTPException) as exc:
            raise MailError("SMTP delivery via %s:%d failed: %s" % (host, port, exc))
        finally:
            try:
                server.quit()
            except Exception:
                pass

    # -- message building --------------------------------------------------

    def _new_message(self, subject, text, html_body=None):
        msg = EmailMessage()
        msg["Subject"] = header_safe(subject)
        msg["From"] = header_safe(self.em["from"])
        msg["To"] = header_safe(", ".join(self.em["to"]) or "undisclosed-recipients:;")
        msg["Date"] = formatdate(localtime=True)
        domain = parseaddr(self.em["from"])[1].rpartition("@")[2] or "localhost"
        msg["Message-ID"] = make_msgid(domain=domain)
        msg["X-Mailer"] = "pathmon/%s" % __version__
        msg.set_content(text)
        if html_body:
            msg.add_alternative(html_body, subtype="html")
        return msg

    def _dest_text(self, obs=None):
        label, dest = self.cfg["destination_label"], self.cfg["destination"]
        ip = (obs or {}).get("dest_ip")
        shown = dest if not ip or ip == dest else "%s %s" % (dest, ip)
        return label if label == shown else "%s (%s)" % (label, shown)

    def build_change_message(self, prev, curr, test=False):
        cfg = self.cfg
        prefix = self.em.get("subject_prefix") or "[PathMon]"
        if test:
            prefix += " TEST"
        subject = "%s Path change %s -> %s: %s -> %s" % (
            prefix, cfg["source_label"], cfg["destination_label"], prev["name"], curr["name"])

        prev_since = prev.get("since") or prev.get("time")
        curr_first = curr.get("first_seen") or curr.get("time")
        checks = int(curr.get("count") or 1)
        changed = changed_hops(prev["hops"], curr["hops"])

        summary = [
            ("Source", cfg["source_label"]),
            ("Destination", self._dest_text(curr)),
            ("Change", "%s -> %s" % (prev["name"], curr["name"])),
            ("Detected", "%s (confirmed by %d consecutive check%s)" % (
                fmt_time(curr.get("time")), checks, "" if checks == 1 else "s")),
            ("Changed hops", ", ".join(str(t) for t in changed) or "none"),
        ]
        notes = self.em.get("notes")
        if notes:
            summary.append(("Notes", notes))
        prev_details = [
            ("Active since", "%s (for %s)" % (fmt_time(prev_since), fmt_duration(curr_first - prev_since))),
            ("Last seen", fmt_time(prev.get("time"))),
            ("Matched on", ", ".join(prev.get("matched") or []) or "-"),
            ("Destination reached", yes_no(prev.get("reached"))),
        ]
        curr_details = [
            ("First seen", fmt_time(curr_first)),
            ("Matched on", ", ".join(curr.get("matched") or []) or "-"),
            ("Destination reached", yes_no(curr.get("reached"))),
        ]
        raw = curr.get("raw") if self.em.get("include_raw_trace", True) else None

        text = self._text_change(test, summary, prev, prev_details, curr, curr_details, raw)
        body = self._html_change(test, summary, prev, prev_details, curr, curr_details, changed, raw)
        return self._new_message(subject, text, body)

    def build_plain_test(self, note):
        prefix = (self.em.get("subject_prefix") or "[PathMon]") + " TEST"
        subject = "%s Email delivery test from %s" % (prefix, self.cfg["source_label"])
        lines = [
            "This is a test message from pathmon %s." % __version__,
            "",
            "Source:      %s" % self.cfg["source_label"],
            "Destination: %s" % self._dest_text(),
            "Method:      %s" % self.em["method"],
            "Sent from:   %s" % socket.gethostname(),
        ]
        if self.em.get("notes"):
            lines.append("Notes:       %s" % self.em["notes"])
        lines += [
            "",
            "A live trace could not be run, so no sample alert is included:",
            "  %s" % note,
        ]
        return self._new_message(subject, "\n".join(lines))

    def send_change(self, prev, curr, test=False):
        self.send(self.build_change_message(prev, curr, test=test))

    # -- text body -----------------------------------------------------------

    @staticmethod
    def _kv_lines(pairs, indent="  "):
        if not pairs:
            return []
        width = max(len(k) for k, _ in pairs) + 1
        return ["%s%-*s %s" % (indent, width, k + ":", v) for k, v in pairs]

    def _text_change(self, test, summary, prev, prev_details, curr, curr_details, raw):
        lines = []
        if test:
            lines += ["*** TEST MESSAGE - sample alert built from a live trace ***", ""]
        lines += ["NETWORK PATH CHANGE DETECTED", ""]
        lines += self._kv_lines(summary)
        for title, obs, details in (("PREVIOUS PATH", prev, prev_details),
                                    ("CURRENT PATH", curr, curr_details)):
            lines += ["", "", "%s: %s" % (title, obs["name"])]
            lines += self._kv_lines(details)
            lines.append("")
            lines += ["  " + row for row in text_table(HOP_HEADERS, hop_rows(obs["hops"]))]
        if raw:
            lines += ["", "", "RAW TRACEROUTE (current)"]
            lines += ["  " + row for row in raw.splitlines()]
        lines += ["", "--", "pathmon %s on %s" % (__version__, socket.gethostname())]
        return "\n".join(lines) + "\n"

    # -- HTML body -----------------------------------------------------------

    @staticmethod
    def _html_hop_cell(hop):
        style = 'style="padding:6px 8px;border-bottom:1px solid #e1e4e8;vertical-align:top;"'
        if hop is None:
            return '<td %s><span style="color:#999;">-</span></td>' % style
        if not hop["ips"]:
            return '<td %s><span style="color:#999;">* no reply</span></td>' % style
        names = hop.get("names") or []
        parts = []
        for i, ip in enumerate(hop["ips"]):
            name = names[i] if i < len(names) else ""
            part = '<code style="font-family:Consolas,Menlo,monospace;font-size:13px;">%s</code>' % html.escape(ip)
            if name:
                part += '<br><span style="color:#555;">%s</span>' % html.escape(name)
            parts.append('<div style="margin-bottom:2px;">%s</div>' % part)
        meta = hop_meta(hop)
        if meta:
            parts.append('<div style="color:#888;font-size:12px;">%s</div>' % html.escape(meta))
        return "<td %s>%s</td>" % (style, "".join(parts))

    @staticmethod
    def _html_kv_table(pairs):
        rows = []
        for key, value in pairs:
            rows.append(
                '<tr><td style="padding:3px 12px 3px 0;color:#555;white-space:nowrap;vertical-align:top;">%s</td>'
                '<td style="padding:3px 0;vertical-align:top;">%s</td></tr>' % (html.escape(key), html.escape(value)))
        return '<table cellpadding="0" cellspacing="0" style="border-collapse:collapse;margin:0 0 12px 0;">%s</table>' % "".join(rows)

    def _html_change(self, test, summary, prev, prev_details, curr, curr_details, changed, raw):
        esc = html.escape
        prev_map = {h["ttl"]: h for h in prev["hops"]}
        curr_map = {h["ttl"]: h for h in curr["hops"]}
        th = 'style="text-align:left;padding:8px;background:#2f3b4c;color:#ffffff;font-weight:bold;"'
        td_hop = 'style="padding:6px 8px;border-bottom:1px solid #e1e4e8;vertical-align:top;text-align:right;font-weight:bold;"'
        rows = []
        for i, ttl in enumerate(sorted(set(prev_map) | set(curr_map))):
            if ttl in changed:
                bg = "#fff3cd"
            else:
                bg = "#ffffff" if i % 2 == 0 else "#f6f8fa"
            rows.append('<tr style="background:%s;"><td %s>%d</td>%s%s</tr>' % (
                bg, td_hop, ttl, self._html_hop_cell(prev_map.get(ttl)), self._html_hop_cell(curr_map.get(ttl))))

        out = ['<html><body style="margin:0;padding:16px;font-family:Arial,Helvetica,sans-serif;font-size:14px;color:#222;">']
        if test:
            out.append('<p style="margin:0 0 12px 0;padding:8px;background:#e7f1ff;border:1px solid #b6d4fe;">'
                       '<b>TEST MESSAGE</b> - sample alert built from a live trace.</p>')
        out.append('<h2 style="margin:0 0 12px 0;font-size:18px;color:#b00020;">Network path change detected</h2>')
        out.append(self._html_kv_table(summary))
        out.append('<table cellpadding="0" cellspacing="0" style="border-collapse:collapse;margin:8px 0 16px 0;"><tr>')
        for title, obs, details in (("Previous path", prev, prev_details), ("Current path", curr, curr_details)):
            out.append('<td style="vertical-align:top;padding:0 24px 8px 0;">'
                       '<div style="font-weight:bold;margin-bottom:4px;">%s: %s</div>%s</td>' % (
                           esc(title), esc(obs["name"]), self._html_kv_table(details)))
        out.append("</tr></table>")
        out.append('<table cellpadding="0" cellspacing="0" style="border-collapse:collapse;border:1px solid #d0d7de;min-width:480px;">')
        out.append('<tr><th %s>Hop</th><th %s>Previous: %s</th><th %s>Current: %s</th></tr>' % (
            th, th, esc(prev["name"]), th, esc(curr["name"])))
        out.extend(rows)
        out.append("</table>")
        out.append('<p style="margin:6px 0 16px 0;color:#666;font-size:12px;">'
                   '<span style="background:#fff3cd;padding:0 4px;">Highlighted</span> rows changed between the two paths.</p>')
        if raw:
            out.append('<div style="font-weight:bold;margin:8px 0 4px 0;">Raw traceroute (current)</div>')
            out.append('<pre style="margin:0;padding:8px;background:#f6f8fa;border:1px solid #d0d7de;'
                       'font-family:Consolas,Menlo,monospace;font-size:12px;white-space:pre;">%s</pre>' % esc(raw))
        out.append('<p style="margin:16px 0 0 0;color:#999;font-size:11px;">pathmon %s on %s</p>' % (
            esc(__version__), esc(socket.gethostname())))
        out.append("</body></html>")
        return "\n".join(out)


# ---------------------------------------------------------------------------
# State and change detection
# ---------------------------------------------------------------------------

def load_state(path):
    try:
        with open(path) as fh:
            state = json.load(fh)
        return state if isinstance(state, dict) else {}
    except FileNotFoundError:
        return {}
    except ValueError:
        LOG.warning("State file %s is unreadable; starting a new baseline", path)
        return {}


def save_state(path, state):
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(state, fh, indent=2)
    os.replace(tmp, path)


def acquire_lock(state_file):
    lock_path = state_file + ".lock"
    os.makedirs(os.path.dirname(os.path.abspath(lock_path)), exist_ok=True)
    handle = open(lock_path, "w")
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        handle.close()
        return None
    return handle


def process_observation(cfg, state, obs, mailer):
    """Update state with one observation; send an alert on a confirmed change."""
    now = obs["time"]
    name = obs["name"]
    state["last_check"] = now
    state["last_seen_path"] = name
    reach = "destination reached" if obs["reached"] else "destination NOT reached"

    if name == NO_RESPONSE and not cfg["alert_on_no_response"]:
        LOG.warning("No hop answered; ignoring this check (--ignore-no-response)")
        return

    confirmed = state.get("confirmed")
    if not confirmed:
        obs["since"] = now
        state["confirmed"] = obs
        state["candidate"] = None
        LOG.info("Baseline path recorded: %s (%d hops, %s)", name, len(obs["hops"]), reach)
        return

    if name == confirmed["name"]:
        obs["since"] = confirmed.get("since") or now
        state["confirmed"] = obs
        candidate = state.get("candidate")
        if candidate:
            LOG.info("Path is back on %s; dropping unconfirmed change to %s", name, candidate["name"])
        state["candidate"] = None
        LOG.info("Path unchanged: %s (%d hops, %s)", name, len(obs["hops"]), reach)
        return

    candidate = state.get("candidate")
    if candidate and candidate.get("name") == name:
        obs["first_seen"] = candidate.get("first_seen") or now
        obs["count"] = int(candidate.get("count") or 0) + 1
    else:
        obs["first_seen"] = now
        obs["count"] = 1
    state["candidate"] = obs
    need = cfg["confirm_count"]
    LOG.warning("Path differs: %s -> %s (seen %d, need %d)", confirmed["name"], name, obs["count"], need)
    if obs["count"] < need:
        return

    try:
        mailer.send_change(confirmed, obs)
    except Exception as exc:
        LOG.error("Alert email failed; will retry on the next check: %s", exc)
        return

    obs["since"] = obs["first_seen"]
    state["confirmed"] = obs
    state["candidate"] = None
    history = state.setdefault("history", [])
    history.append({"time": now, "from": confirmed["name"], "to": name})
    del history[:-HISTORY_LIMIT]
    LOG.warning("Path change confirmed and alerted: %s -> %s", confirmed["name"], name)


def run_check(cfg, resolver, mailer, stop=None):
    path = cfg["state_file"]
    state = load_state(path)
    if state.get("destination") and state["destination"] != cfg["destination"]:
        LOG.warning("Destination changed (%s -> %s); starting a new baseline",
                    state["destination"], cfg["destination"])
        state = {}
    state["destination"] = cfg["destination"]

    try:
        obs = observe(cfg, resolver)
    except TraceError as exc:
        LOG.error("Trace failed: %s", exc)
        return False
    if stop is not None and stop.is_set():
        LOG.info("Shutdown requested during trace; discarding result")
        return True

    process_observation(cfg, state, obs, mailer)
    try:
        save_state(path, state)
    except OSError as exc:
        LOG.error("Cannot write state file %s: %s", path, exc)
        return False
    return True


def run_forever(cfg, resolver, mailer):
    stop = threading.Event()

    def _stop(signum, _frame):
        LOG.info("Signal %d received; shutting down", signum)
        stop.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    interval = cfg["interval_seconds"]
    email = "email via %s" % cfg["email"]["method"] if cfg["email"]["enabled"] else "email disabled"
    LOG.info("pathmon %s started: %s -> %s every %ds, %d known paths, confirm after %d, %s, state %s",
             __version__, cfg["source_label"], cfg["destination_label"], interval,
             len(cfg["paths"]), cfg["confirm_count"], email, cfg["state_file"])
    while not stop.is_set():
        started = time.monotonic()
        try:
            run_check(cfg, resolver, mailer, stop)
        except Exception:
            LOG.exception("Unexpected error during check")
        stop.wait(max(1.0, interval - (time.monotonic() - started)))
    return 0


# ---------------------------------------------------------------------------
# One-shot modes
# ---------------------------------------------------------------------------

def do_trace_only(cfg, resolver):
    try:
        obs = observe(cfg, resolver)
    except TraceError as exc:
        LOG.error("Trace failed: %s", exc)
        return 1
    label, dest = cfg["destination_label"], cfg["destination"]
    if obs["dest_ip"] and obs["dest_ip"] != dest:
        dest = "%s %s" % (dest, obs["dest_ip"])
    shown = label if label == dest else "%s (%s)" % (label, dest)
    print("Source:       %s" % cfg["source_label"])
    print("Destination:  %s, reached: %s" % (shown, yes_no(obs["reached"])))
    print("Matched path: %s" % obs["name"])
    print("")
    for row in text_table(HOP_HEADERS, hop_rows(obs["hops"])):
        print("  " + row)
    ips = unique_ips(obs["hops"])
    if cfg["paths"]:
        print("")
        print("Signature check:")
        _, results = score_paths(obs["hops"], cfg["paths"], ips=ips)
        width = max(len(p["name"]) for p in cfg["paths"])
        for path, hits in results:
            ok = len(hits) >= path["min_match"]
            line = "  %-*s  %d/%d hit (need %d)  %s" % (
                width, path["name"], len(hits), len(path["_networks"]), path["min_match"],
                "MATCH" if ok else "")
            print(line.rstrip())
    print("")
    print("Responding hop IPs (pick the ones unique to this path for its --path signature):")
    print("  " + ",".join(ips))
    return 0


def do_test_email(cfg, resolver, mailer):
    try:
        obs = observe(cfg, resolver)
    except TraceError as exc:
        LOG.warning("Trace failed (%s); sending a plain test message instead", exc)
        msg = mailer.build_plain_test(str(exc))
    else:
        state = load_state(cfg["state_file"])
        prev = state.get("confirmed") if state.get("destination") == cfg["destination"] else None
        if not prev:
            prev = dict(obs)
        prev.setdefault("since", prev.get("time"))
        obs.update({"first_seen": obs["time"], "count": cfg["confirm_count"]})
        msg = mailer.build_change_message(prev, obs, test=True)
    try:
        mailer.send(msg)
    except MailError as exc:
        LOG.error("Test email failed: %s", exc)
        return 1
    return 0


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def setup_logging(verbose):
    root = logging.getLogger()
    root.setLevel(logging.DEBUG if verbose else logging.INFO)
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(message)s"))
    root.addHandler(handler)


def add_file_logging(path):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    handler = logging.handlers.WatchedFileHandler(path)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(message)s"))
    logging.getLogger().addHandler(handler)


def main(argv=None):
    ap = build_parser()
    args = ap.parse_args(argv)
    setup_logging(args.verbose)
    cfg = build_config(args, ap)
    if cfg.get("log_file"):
        try:
            add_file_logging(cfg["log_file"])
        except OSError as exc:
            LOG.error("Cannot open log file %s: %s", cfg["log_file"], exc)

    resolver = Resolver(cfg["hostnames"], cfg["dns_lookup"], cfg["dns_timeout_seconds"])
    mailer = Mailer(cfg, dry_run=args.dry_run)
    try:
        if args.trace_only:
            return do_trace_only(cfg, resolver)
        if args.test_email:
            return do_test_email(cfg, resolver, mailer)
        try:
            lock = acquire_lock(cfg["state_file"])
        except OSError as exc:
            LOG.error("Cannot create lock file next to %s: %s", cfg["state_file"], exc)
            return 1
        if lock is None:
            LOG.error("Another pathmon instance is already using %s", cfg["state_file"])
            return 1
        if args.once:
            return 0 if run_check(cfg, resolver, mailer) else 1
        return run_forever(cfg, resolver, mailer)
    finally:
        resolver.close()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        # Output was piped into something like head that exited early.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(1)
