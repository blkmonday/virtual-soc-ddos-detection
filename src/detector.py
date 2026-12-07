#!/usr/bin/env python3
"""
Virtual SOC | DDoS Detection & Mitigation Engine  --  defender side

Runs ON the protected host (WebServer-VM). It taps the wire with AF_PACKET,
scores every WINDOW of inbound traffic for volumetric and source-diversity
anomalies, and answers offending sources through netfilter -- preferring an
ipset fast path so mitigation cost stays flat no matter how many sources
are being dropped.

Requires root: AF_PACKET capture, iptables and ipset all need it.

Mitigations are permanent by policy (BLOCK_TTL = 0). To release one by hand:

    ipset del soc_block <ip>                  # ipset fast path
    iptables -D INPUT -s <ip> -j DROP         # per-IP fallback

Permanence is per session: a clean shutdown (Ctrl-C / SIGTERM) runs teardown()
and removes every rule and the set this process created, so stopping the engine
releases all mitigations. Blocks do not survive a restart by design -- the lab
returns to a known state between runs.
"""

import os
import math
import time
import logging
import threading
import subprocess
import signal
import sys
from collections import deque
from datetime import datetime, timedelta

from scapy.all import AsyncSniffer, IP

# ----------------------------- capture / detection -----------------------
INTERFACE      = "ens160"
SERVER_IP      = "192.168.100.10"
WINDOW         = 5
PPS_THRESH     = 500
ENTROPY_THRESH = 1.5
MIN_PACKETS    = 100
BLOCK_SHARE    = 0.30      # share of a window that marks a source as hostile
WATCH_SHARE    = 0.10      # below this a source is not even considered
# SOC console, host adapter (.1) and the Fusion NAT gateway (.2). The
# attacker at .30 is deliberately absent.
NEVER_BLOCK    = {SERVER_IP, "192.168.100.20", "192.168.100.1",
                  "192.168.100.2", "127.0.0.1"}
HISTORY_LEN    = 720       # 720 x 5s = 60 minutes of retained samples
EVENT_LEN      = 250       # threshold events kept in the log
MAX_SOURCES    = 20000     # distinct sources tracked per window (bounds RAM)

# ----------------------------- mitigation --------------------------------
USE_IPSET      = True      # fall back to per-IP iptables rules if absent
IPSET_NAME     = "soc_block"
BLOCK_TTL      = 0         # 0 = permanent. A TTL is an operator safety
                           # valve that bounds YOUR OWN false positives, not
                           # leniency toward a sender; set it non-zero on
                           # NAT/CGNAT networks where one address is shared
                           # by many hosts, or while tuning thresholds.
MAX_BLOCKS     = 65536     # ipset ceiling: hash lookup, so size is ~free
MAX_RULE_BLOCKS = 512      # fallback ceiling: a linear chain must stay short
RATE_LIMIT_PPS = 50        # per-source allowance for the rate-limit tier
HARDEN         = True      # standing kernel + netfilter protections
SYN_RATE       = 25        # per-source SYN/sec allowed by the standing rule

# ----------------------------- dashboard ---------------------------------
DASH_BIND      = "0.0.0.0"
DASH_PORT      = 8050

OWNER  = "Jai Barber"
COURSE = "CMPS 450B Capstone"

# ----------------------------- shared state ------------------------------
lock          = threading.Lock()
counts        = {}         # src -> packets this window (capped at MAX_SOURCES)
total         = 0          # packets this window, including untracked overflow
overflow      = 0          # packets from sources we had no room to track
blocks        = {}         # ip -> {at, ttl, action, rule}
strikes       = {}         # ip -> consecutive windows as an offender
history       = deque(maxlen=HISTORY_LEN)
events        = deque(maxlen=EVENT_LEN)
peak_pps      = 0.0
peak_at       = None
packets_total = 0
revision      = 0          # bumped once per analysis window
start_time    = time.time()
sniffer       = None
mode          = "starting"
added_rules   = []         # iptables rules this process inserted, in order
rl_seq        = 0
status = {"state": "NORMAL", "reason": "", "pps": 0.0, "entropy": 0.0,
          "sources": 0, "truncated": False}


def log(msg):
    print(f"[{datetime.now():%H:%M:%S}] {msg}", flush=True)


def run_cmd(argv, check=True):
    """Run a command and never raise. Returns (ok, message).

    Every mitigation call goes through here: a missing binary, a bad exit
    status or a hung command must never be able to kill a worker thread.
    """
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=5)
    except FileNotFoundError:
        return False, f"{argv[0]}: not installed"
    except subprocess.TimeoutExpired:
        return False, f"{argv[0]}: timed out"
    except (subprocess.SubprocessError, OSError) as e:
        return False, f"{argv[0]}: {e}"
    if check and r.returncode != 0:
        return False, (r.stderr or r.stdout or f"exit {r.returncode}").strip()
    return True, (r.stdout or "").strip()


# ----------------------------- mitigation layer --------------------------
def insert_rule(args):
    """iptables -I <args>, remembered so shutdown can remove exactly it."""
    ok, err = run_cmd(["iptables", "-I"] + args)
    if ok:
        added_rules.append(args)
    return ok, err


def setup_mitigation():
    """Build the standing defences before any traffic is analysed."""
    global mode

    if USE_IPSET:
        ok, err = run_cmd(["ipset", "-exist", "create", IPSET_NAME, "hash:ip",
                           "timeout", str(BLOCK_TTL),
                           "maxelem", str(MAX_BLOCKS)])
        if ok:
            present, _ = run_cmd(["iptables", "-C", "INPUT", "-m", "set",
                                  "--match-set", IPSET_NAME, "src", "-j", "DROP"])
            if not present:
                insert_rule(["INPUT", "-m", "set", "--match-set", IPSET_NAME,
                             "src", "-j", "DROP"])
            mode = "ipset"
            log(f"mitigation: ipset '{IPSET_NAME}' active, one match-set rule, "
                + (f"{BLOCK_TTL}s TTL" if BLOCK_TTL else "blocks are permanent"))
        else:
            mode = "iptables"
            log(f"mitigation: ipset unavailable ({err}); "
                f"falling back to per-IP iptables rules")
    else:
        mode = "iptables"
        log("mitigation: per-IP iptables rules (ipset disabled in config)")

    if HARDEN:
        harden()

    # Allowlist goes in last so -I leaves it at the TOP of the chain, above
    # every drop and rate-limit rule we just installed.
    for ip in sorted(NEVER_BLOCK):
        insert_rule(["INPUT", "-s", ip, "-j", "ACCEPT"])
    log(f"mitigation: allowlisted {len(NEVER_BLOCK)} address(es) ahead of all drops")


def harden():
    """Kernel and netfilter protections that work without any detection."""
    for key, val in (("net.ipv4.tcp_syncookies", "1"),
                     ("net.ipv4.tcp_max_syn_backlog", "4096"),
                     ("net.ipv4.conf.all.rp_filter", "1")):
        ok, err = run_cmd(["sysctl", "-w", f"{key}={val}"])
        log(f"harden: {key}={val}" if ok else f"harden: {key} failed ({err})")

    ok, err = insert_rule(["INPUT", "-m", "conntrack", "--ctstate", "INVALID",
                           "-j", "DROP"])
    log("harden: dropping INVALID conntrack state" if ok
        else f"harden: conntrack rule failed ({err})")

    ok, err = insert_rule(["INPUT", "-p", "tcp", "--syn",
                           "-m", "hashlimit",
                           "--hashlimit-above", f"{SYN_RATE}/sec",
                           "--hashlimit-burst", str(SYN_RATE * 2),
                           "--hashlimit-mode", "srcip",
                           "--hashlimit-name", "soc_syn",
                           "-j", "DROP"])
    log(f"harden: per-source SYN cap at {SYN_RATE}/sec" if ok
        else f"harden: SYN hashlimit failed ({err})")


def apply_block(ip, ttl):
    """Drop everything from ip. Returns (ok, rule_or_None, message)."""
    if mode == "ipset":
        ok, err = run_cmd(["ipset", "-exist", "add", IPSET_NAME, ip,
                           "timeout", str(ttl)])
        return ok, None, err
    args = ["INPUT", "-s", ip, "-j", "DROP"]
    ok, err = insert_rule(args)
    return ok, (args if ok else None), err


def apply_ratelimit(ip):
    """Throttle ip to RATE_LIMIT_PPS instead of cutting it off entirely."""
    global rl_seq
    rl_seq += 1
    args = ["INPUT", "-s", ip, "-m", "hashlimit",
            "--hashlimit-above", f"{RATE_LIMIT_PPS}/sec",
            "--hashlimit-burst", str(RATE_LIMIT_PPS * 2),
            "--hashlimit-mode", "srcip",
            "--hashlimit-name", f"soc_rl{rl_seq}",
            "-j", "DROP"]
    ok, err = insert_rule(args)
    return ok, (args if ok else None), err


def undo(ip, rec):
    """Remove one mitigation. Safe to call even if the kernel already aged it out."""
    if rec.get("rule"):
        run_cmd(["iptables", "-D"] + rec["rule"], check=False)
        try:
            added_rules.remove(rec["rule"])
        except ValueError:
            pass
    elif mode == "ipset":
        run_cmd(["ipset", "del", IPSET_NAME, ip], check=False)


def expire_due(now):
    """Release mitigations past their TTL. Inert while BLOCK_TTL is 0, which
    is the configured default -- kept so the TTL knob stays functional."""
    due = []
    with lock:
        for ip, rec in blocks.items():
            if rec["ttl"] and (now - rec["at"]).total_seconds() >= rec["ttl"]:
                due.append((ip, dict(rec)))
    for ip, rec in due:
        undo(ip, rec)                      # subprocess work, lock not held
        with lock:
            blocks.pop(ip, None)
            strikes.pop(ip, None)
        log(f"release {ip} (TTL expired after {rec['ttl']}s)")


def teardown():
    """Undo everything this process installed, newest rule first."""
    with lock:
        held = {ip: dict(rec) for ip, rec in blocks.items()}
    for ip, rec in held.items():
        undo(ip, rec)
    for args in reversed(list(added_rules)):
        run_cmd(["iptables", "-D"] + args, check=False)
    added_rules.clear()
    if mode == "ipset":
        run_cmd(["ipset", "flush", IPSET_NAME], check=False)
        run_cmd(["ipset", "destroy", IPSET_NAME], check=False)
    log("mitigation: all rules installed this session removed")


# ----------------------------- response policy ---------------------------
def choose_response(share, strike_count, pps_ratio):
    """Decide how this host answers one offending source.

    share         fraction of the window's tracked packets from this source
    strike_count  consecutive windows this source has been an offender
    pps_ratio     window PPS / PPS_THRESH  (1.0 == exactly at threshold)

    Returns (action, ttl_seconds) -- see BLOCK_TTL for the TTL semantics.

    POLICY -- zero trust, permanent enforcement. A source still pushing
    volume while the host is in overload is treated as hostile, not as a busy
    client: from the defender's seat the benign reading is unfalsifiable, and
    anything softer is reusable as cover by a threat deliberately stressing
    the host just enough to degrade it. There is no escalation ladder and no
    repeat-offence tier, because a block is never released to re-offend
    against. "ratelimit" is never returned either -- a throttled attacker
    keeps its foothold and can pace itself under the thresholds -- but
    apply_ratelimit() stays implemented so this remains a policy choice
    rather than a missing capability.
    """
    dominant   = share >= BLOCK_SHARE                        # owns the window
    persistent = share >= WATCH_SHARE and strike_count >= 2  # keeps showing up
    if dominant or persistent:
        return "block", BLOCK_TTL
    return "watch", 0


# ----------------------------- capture -----------------------------------
def on_packet(pkt):
    """AF_PACKET callback. Runs per packet, so it stays cheap and cannot raise.

    Note: AF_PACKET taps the device layer, UPSTREAM of netfilter, so sources
    we have already dropped still arrive here. Skipping them is what keeps
    PPS and entropy honest once mitigation is live.
    """
    global total, overflow
    try:
        if IP not in pkt:
            return
        src = pkt[IP].src
        with lock:
            if src in blocks:
                return
            if src in counts:
                counts[src] += 1
            elif len(counts) < MAX_SOURCES:
                counts[src] = 1
            else:
                overflow += 1          # bounded: a spoofed flood cannot OOM us
            total += 1
    except Exception:
        return


def start_capture():
    global sniffer
    try:
        sniffer = AsyncSniffer(iface=INTERFACE,
                               filter=f"ip and dst host {SERVER_IP}",
                               prn=on_packet, store=False)
        sniffer.start()
        log(f"capture started on {INTERFACE} (ip and dst host {SERVER_IP})")
        return True
    except Exception as e:
        sniffer = None
        log(f"capture failed to start: {e!r}")
        return False


def shannon_entropy(count_map, n):
    if n <= 0:
        return 0.0
    h = 0.0
    for c in count_map.values():
        p = c / n
        h -= p * math.log2(p)
    return h


# ----------------------------- analysis ----------------------------------
def analyze_window():
    global total, overflow, peak_pps, peak_at, packets_total, revision

    with lock:
        snap = counts.copy()
        n = total
        ovf = overflow
        counts.clear()
        total = 0
        overflow = 0

    now = datetime.now()
    tracked = sum(snap.values())
    pps = n / WINDOW
    ent = shannon_entropy(snap, tracked)

    reasons = []
    if pps > PPS_THRESH:
        reasons.append(f"PPS {pps:.0f} > {PPS_THRESH}")
    if n >= MIN_PACKETS and ent < ENTROPY_THRESH:
        reasons.append(f"entropy {ent:.2f} < {ENTROPY_THRESH}")
    state = "UNDER ATTACK" if reasons else "NORMAL"

    top_src, top_share = "-", 0.0
    if tracked > 0 and snap:
        top_src, top_c = max(snap.items(), key=lambda kv: kv[1])
        top_share = top_c / tracked

    taken = []
    if reasons and tracked > 0:
        for ip, c in sorted(snap.items(), key=lambda kv: kv[1], reverse=True):
            share = c / tracked
            if share < WATCH_SHARE:
                break                      # sorted desc: nothing below matters
            if ip in NEVER_BLOCK:
                continue
            with lock:
                strikes[ip] = strikes.get(ip, 0) + 1
                s = strikes[ip]
                already = ip in blocks
                live = len(blocks)
            if already:
                continue
            action, ttl = choose_response(share, s, pps / PPS_THRESH)
            if action == "watch":
                taken.append(f"{ip} watched")
                continue
            ceiling = MAX_BLOCKS if mode == "ipset" else MAX_RULE_BLOCKS
            if live >= ceiling:
                log(f"mitigation ceiling of {ceiling} reached ({mode}); "
                    f"{ip} not mitigated")
                taken.append(f"{ip} deferred (ceiling)")
                continue
            if action == "block":
                ok, rule, err = apply_block(ip, ttl)
            else:
                ok, rule, err = apply_ratelimit(ip)
            if ok:
                with lock:
                    blocks[ip] = {"at": now, "ttl": ttl, "action": action,
                                  "rule": rule}
                taken.append(f"{ip} {action}")
                log(f"{action.upper()} {ip}  share={share:.0%} strikes={s} "
                    + (f"ttl={ttl}s" if ttl else "permanent") + f" via {mode}")
            else:
                taken.append(f"{ip} FAILED")
                log(f"mitigation FAILED for {ip}: {err}")

    # Keep the strike table bounded: forget sources that went quiet.
    with lock:
        for ip in [k for k in strikes if k not in snap and k not in blocks]:
            del strikes[ip]

        if pps > peak_pps:
            peak_pps, peak_at = pps, now
        packets_total += n
        status.update(state=state, reason="; ".join(reasons), pps=pps,
                      entropy=ent, sources=len(snap), truncated=bool(ovf))
        history.append((now, round(pps, 1), round(ent, 3), state, len(snap)))
        if reasons:
            events.append((now, pps, ent, "; ".join(reasons), top_src, top_share,
                           ", ".join(taken[:3]) if taken else "monitored"))
        revision += 1

    extra = f"  sources={len(snap)}" + (f" (+{ovf} untracked)" if ovf else "")
    tag = f"  ({'; '.join(reasons)})" if reasons else ""
    log(f"PPS={pps:7.0f}  entropy={ent:5.2f}  -> {state}{tag}{extra}")


def analyzer():
    """Window loop. Any single failure is logged and the loop continues --
    a dead analyzer thread is indistinguishable from a crashed dashboard."""
    while True:
        time.sleep(WINDOW)
        try:
            if sniffer is None or not getattr(sniffer, "running", False):
                log("capture is not running; attempting restart")
                start_capture()
            expire_due(datetime.now())
            analyze_window()
        except Exception as e:
            log(f"analyzer error, continuing: {e!r}")


# ----------------------------- dashboard ---------------------------------
from dash import Dash, dcc, html, Input, Output, State, no_update
import plotly.graph_objs as go

PAPER = "#ffffff"
INK   = "#000000"
MUTED = "#5a5a5a"
HAIR  = "#c6c6c6"
GRID  = "#e8e8e8"
WASH  = "rgba(0,0,0,0.06)"
BAND  = "rgba(0,0,0,0.09)"
RED   = "#c8102e"

SANS = ('-apple-system, BlinkMacSystemFont, "Segoe UI", "Helvetica Neue", Helvetica, '
        'Arial, "Liberation Sans", "DejaVu Sans", sans-serif')
MONO = ('"SF Mono", ui-monospace, "DejaVu Sans Mono", "Liberation Mono", Menlo, '
        'Consolas, monospace')

LABEL = {"color": MUTED, "fontSize": "11px", "fontWeight": "700",
         "letterSpacing": "0.09em", "textTransform": "uppercase"}

SPANS = [("2 min", 2), ("10 min", 10), ("30 min", 30), ("60 min", 60)]

GRAPH_CONFIG = {
    "displayModeBar": False,
    "scrollZoom": False,
    "doubleClick": False,
    "showAxisDragHandles": False,
    "editable": False,
    "displaylogo": False,
}

app = Dash(__name__)
app.title = "Virtual SOC | DDoS Monitor"

app.index_string = """<!DOCTYPE html>
<html lang="en">
<head>
{%metas%}
<title>{%title%}</title>
{%favicon%}
{%css%}
<style>
  *{box-sizing:border-box}
  html,body{margin:0;padding:0;background:#ffffff}
  body{-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale}
  .num{font-variant-numeric:tabular-nums;font-feature-settings:"tnum" 1}
  table{border-collapse:collapse}
  input[type=radio],input[type=checkbox]{accent-color:#000000}
  ::selection{background:#000000;color:#ffffff}
  .log{max-height:280px;overflow-y:auto}
  .log::-webkit-scrollbar{width:10px}
  .log::-webkit-scrollbar-thumb{background:#c6c6c6}
</style>
</head>
<body>
{%app_entry%}
<footer>{%config%}{%scripts%}{%renderer%}</footer>
</body>
</html>"""


def kpi(tile_id, label):
    return html.Div(
        style={"border": f"1px solid {HAIR}", "background": PAPER, "padding": "11px 13px"},
        children=[
            html.Div(label, style=LABEL),
            html.Div(id=tile_id, className="num",
                     style={"fontFamily": MONO, "fontSize": "25px", "color": INK,
                            "marginTop": "5px", "lineHeight": "1.1"}),
        ])


def meta(label, value=None, value_id=None):
    inner = (html.Span(id=value_id, className="num",
                       style={"fontFamily": MONO, "fontSize": "12px", "color": INK})
             if value_id else
             html.Span(value, className="num",
                       style={"fontFamily": MONO, "fontSize": "12px", "color": INK}))
    return html.Div(style={"display": "flex", "gap": "7px", "alignItems": "baseline"},
                    children=[html.Span(label, style=LABEL), inner])


def panel(title, body):
    return html.Div(
        style={"border": f"1px solid {HAIR}", "background": PAPER, "minWidth": "0"},
        children=[
            html.Div(title, style={**LABEL, "color": INK, "padding": "9px 13px",
                                   "borderBottom": f"1px solid {HAIR}"}),
            html.Div(body, style={"padding": "8px 10px"}),
        ])


app.layout = html.Div(
    style={"fontFamily": SANS, "background": PAPER, "color": INK,
           "minHeight": "100vh", "padding": "20px 24px 28px", "maxWidth": "1500px",
           "margin": "0 auto", "fontSize": "13px"},
    children=[
        html.Div(
            style={"display": "flex", "justifyContent": "space-between",
                   "alignItems": "flex-end", "gap": "24px", "flexWrap": "wrap",
                   "borderBottom": f"2px solid {INK}", "paddingBottom": "11px"},
            children=[
                html.Div(children=[
                    html.Div("VIRTUAL SOC",
                             style={"fontSize": "22px", "fontWeight": "700",
                                    "letterSpacing": "0.04em"}),
                    html.Div("DDoS Detection & Mitigation Console",
                             style={"color": MUTED, "fontSize": "13px", "marginTop": "2px"}),
                ]),
                html.Div(style={"textAlign": "right"}, children=[
                    html.Div(id="clock", className="num",
                             style={"fontFamily": MONO, "fontSize": "15px"}),
                    html.Div(f"{COURSE} · {OWNER}",
                             style={"color": MUTED, "fontSize": "12px", "marginTop": "3px"}),
                ]),
            ]),

        html.Div(
            style={"display": "flex", "flexWrap": "wrap", "gap": "10px 26px",
                   "padding": "9px 0", "borderBottom": f"1px solid {HAIR}"},
            children=[
                meta("Protected host", SERVER_IP),
                meta("Interface", INTERFACE),
                meta("Window", f"{WINDOW}s"),
                meta("PPS threshold", f"> {PPS_THRESH}"),
                meta("Entropy threshold", f"< {ENTROPY_THRESH}"),
                meta("Block share", f"≥ {BLOCK_SHARE:.0%}"),
                meta("Mitigation", value_id="mode"),
            ]),

        html.Div(id="banner"),

        html.Div(
            style={"display": "grid", "gap": "10px", "margin": "12px 0",
                   "gridTemplateColumns": "repeat(6, minmax(0, 1fr))"},
            children=[
                kpi("kpi-pps", "Current PPS"),
                kpi("kpi-peak", "Peak PPS"),
                kpi("kpi-ent", "Src-IP entropy"),
                kpi("kpi-total", "Packets analyzed"),
                kpi("kpi-blocked", "Active mitigations"),
                kpi("kpi-uptime", "Uptime"),
            ]),

        html.Div(
            style={"display": "flex", "alignItems": "center", "gap": "20px",
                   "flexWrap": "wrap", "border": f"1px solid {HAIR}",
                   "padding": "9px 13px", "marginBottom": "10px"},
            children=[
                html.Span("Time span", style=LABEL),
                dcc.RadioItems(
                    id="span",
                    options=[{"label": lbl, "value": val} for lbl, val in SPANS],
                    value=10, inline=True,
                    inputStyle={"marginRight": "5px"},
                    labelStyle={"display": "inline-block", "marginRight": "15px",
                                "fontSize": "12.5px", "cursor": "pointer"}),
                html.Span(style={"borderLeft": f"1px solid {HAIR}", "height": "18px"}),
                dcc.Checklist(
                    id="hold",
                    options=[{"label": "Hold chart", "value": "on"}], value=[],
                    inputStyle={"marginRight": "5px"},
                    labelStyle={"display": "inline-block", "fontSize": "12.5px",
                                "cursor": "pointer"}),
                html.Span(id="view-state", className="num",
                          style={"fontFamily": MONO, "fontSize": "11px",
                                 "border": f"1px solid {INK}", "padding": "2px 7px",
                                 "letterSpacing": "0.08em"}),
                html.Div(style={"marginLeft": "auto"}, children=[
                    html.Button("Export CSV", id="export", n_clicks=0,
                                style={"fontFamily": SANS, "fontSize": "12px",
                                       "fontWeight": "600", "color": INK,
                                       "background": PAPER, "border": f"1px solid {INK}",
                                       "borderRadius": "0", "padding": "6px 13px",
                                       "cursor": "pointer"}),
                ]),
            ]),

        html.Div(
            style={"display": "grid", "gap": "10px",
                   "gridTemplateColumns": "minmax(0, 1fr) minmax(0, 1fr)"},
            children=[
                panel("Packets per second",
                      dcc.Graph(id="pps-graph", config=GRAPH_CONFIG, animate=False,
                                responsive=True, style={"height": "300px"})),
                panel("Source-IP entropy",
                      dcc.Graph(id="ent-graph", config=GRAPH_CONFIG, animate=False,
                                responsive=True, style={"height": "300px"})),
            ]),

        html.Div(style={"marginTop": "10px"},
                 children=[panel("Threshold events",
                                 html.Div(id="events", className="log"))]),

        html.Div(style={"marginTop": "10px"},
                 children=[panel("Active mitigations", html.Div([
                     html.Div([
                         "Blocks are permanent by policy. Release one by hand on this "
                         "host with ",
                         html.Code(f"ipset del {IPSET_NAME} <ip>",
                                   style={"fontFamily": MONO, "fontSize": "11.5px",
                                          "background": "#f2f2f2",
                                          "border": f"1px solid {HAIR}",
                                          "padding": "1px 5px"}),
                         " on the ipset path, or ",
                         html.Code("iptables -D INPUT -s <ip> -j DROP",
                                   style={"fontFamily": MONO, "fontSize": "11.5px",
                                          "background": "#f2f2f2",
                                          "border": f"1px solid {HAIR}",
                                          "padding": "1px 5px"}),
                         " on the fallback path. Stopping the engine releases everything.",
                     ], style={"color": MUTED, "fontSize": "11.5px",
                               "lineHeight": "1.8", "padding": "2px 3px 9px"}),
                     html.Div(id="blocked"),
                 ]))]),

        html.Div(f"Samples retained: {HISTORY_LEN * WINDOW // 60} minutes at {WINDOW}s "
                 f"resolution; up to {MAX_SOURCES:,} distinct sources tracked per window. "
                 "Shaded bands mark windows that tripped a threshold; red rules mark "
                 "the thresholds themselves.",
                 style={"color": MUTED, "fontSize": "11.5px", "marginTop": "12px",
                        "borderTop": f"1px solid {HAIR}", "paddingTop": "9px"}),

        dcc.Store(id="seen", data={"rev": -1, "span": 0}),
        dcc.Download(id="download"),
        dcc.Interval(id="tick", interval=2000, n_intervals=0),
        dcc.Interval(id="tick-fast", interval=1000, n_intervals=0),
    ])


def nice_ceiling(v):
    """Round up to the next 1/1.5/2/3/4/5/6/8/10 x 10^n so the y-axis holds
    still for long stretches instead of rescaling on every window."""
    if v <= 0:
        return 1.0
    mag = 10.0 ** math.floor(math.log10(v))
    for step in (1, 1.5, 2, 3, 4, 5, 6, 8, 10):
        if v <= step * mag:
            return step * mag
    return 10.0 * mag


def attack_bands(pts):
    """Merge consecutive tripped windows into contiguous shaded ranges."""
    bands = []
    for p in pts:
        if p[3] != "UNDER ATTACK":
            continue
        start = p[0] - timedelta(seconds=WINDOW)
        if bands and abs((start - bands[-1][1]).total_seconds()) < 0.5:
            bands[-1][1] = p[0]
        else:
            bands.append([start, p[0]])
    return bands


def line_fig(x, y, threshold, unit, bands, callout, label):
    top = nice_ceiling(max([threshold] + list(y)) * 1.05)
    fig = go.Figure()
    for x0, x1 in bands:
        fig.add_vrect(x0=x0, x1=x1, fillcolor=BAND, line_width=0, layer="below")
    fig.add_trace(go.Scatter(
        x=x, y=y, mode="lines", line={"color": INK, "width": 1.6},
        fill="tozeroy", fillcolor=WASH,
        hovertemplate="%{x|%H:%M:%S}   %{y}<extra></extra>"))
    fig.add_hline(y=threshold, line={"color": RED, "dash": "dash", "width": 1.5},
                  annotation_text=f"threshold {threshold}",
                  annotation_position="top left",
                  annotation_font_color=RED, annotation_font_size=11,
                  annotation_font_family=MONO, annotation_bgcolor=PAPER)
    if y:
        pick = max(y) if callout == "max" else min(y)
        at = x[y.index(pick)]
        txt = f"{label} {pick:,.2f}" if callout == "min" else f"{label} {pick:,.0f}"
        fig.add_annotation(
            x=at, y=pick, text=txt,
            showarrow=True, arrowhead=0, arrowwidth=1, arrowcolor=INK,
            ax=0, ay=-26 if callout == "max" else 26,
            font={"family": MONO, "size": 10.5, "color": INK},
            bgcolor=PAPER, bordercolor=INK, borderwidth=1, borderpad=3)
    axis = {"gridcolor": GRID, "linecolor": INK, "linewidth": 1, "showline": True,
            "ticks": "outside", "tickcolor": INK, "ticklen": 4, "zeroline": False,
            "color": INK, "fixedrange": True,
            "tickfont": {"family": MONO, "size": 11}}
    fig.update_layout(
        dragmode=False,
        transition={"duration": 0},
        showlegend=False,
        hovermode="x",
        hoverlabel={"bgcolor": PAPER, "bordercolor": INK,
                    "font": {"family": MONO, "size": 12, "color": INK}},
        margin={"l": 62, "r": 14, "t": 22, "b": 34},
        paper_bgcolor=PAPER, plot_bgcolor=PAPER,
        font={"family": SANS, "color": INK, "size": 12},
        xaxis={**axis, "type": "date", "tickformat": "%H:%M:%S", "nticks": 7},
        yaxis={**axis, "range": [0, top],
               "title": {"text": unit, "font": {"family": SANS, "size": 11}}})
    return fig


def table(headers, rows, widths=None):
    head = {**LABEL, "textAlign": "left", "padding": "6px 10px",
            "borderBottom": f"1px solid {INK}", "background": PAPER,
            "position": "sticky", "top": "0"}
    cell = {"padding": "6px 10px", "borderBottom": f"1px solid {GRID}",
            "fontFamily": MONO, "fontSize": "12.5px", "color": INK,
            "whiteSpace": "nowrap"}
    widths = widths or [None] * len(headers)
    return html.Table(
        style={"width": "100%"},
        children=[
            html.Thead(html.Tr([
                html.Th(h, style={**head, **({"width": w} if w else {})})
                for h, w in zip(headers, widths)])),
            html.Tbody([html.Tr([html.Td(c, style=cell) for c in row])
                        for row in rows]),
        ])


def events_view(evs):
    if not evs:
        return html.Div("No threshold events recorded.",
                        style={"color": MUTED, "padding": "4px 3px"})
    rows = [[f"{t:%H:%M:%S}", f"{pps:,.0f}", f"{ent:.2f}", reason,
             src, f"{share:.0%}", act]
            for t, pps, ent, reason, src, share, act in reversed(evs)]
    return html.Div([
        html.Div(f"{len(evs)} event{'s' if len(evs) != 1 else ''} · newest first",
                 style={"color": MUTED, "fontSize": "11.5px", "padding": "2px 3px 8px"}),
        table(["Time", "PPS", "Entropy", "Trigger", "Top source", "Share", "Response"],
              rows, ["84px", "72px", "76px", None, "140px", "64px", "210px"]),
    ])


def mitigations_view(held, now):
    if not held:
        return html.Div("No active mitigations.",
                        style={"color": MUTED, "padding": "4px 3px"})
    rows = []
    for i, (ip, rec) in enumerate(sorted(held.items()), 1):
        if rec["ttl"]:
            left = max(0, int(rec["ttl"] - (now - rec["at"]).total_seconds()))
            expires = f"{left // 60}m {left % 60:02d}s"
        else:
            expires = "permanent"
        response = ("DROP all traffic" if rec["action"] == "block"
                    else f"RATE LIMIT {RATE_LIMIT_PPS}/s")
        enforced = "ipset" if rec["action"] == "block" and not rec["rule"] else "iptables"
        rows.append([f"{i:02d}", ip, response, enforced,
                     f"{rec['at']:%H:%M:%S}", expires])
    return table(["#", "Source address", "Response", "Enforced by", "Applied",
                  "Expires in"], rows,
                 ["48px", "150px", "190px", "110px", "100px", None])


@app.callback([Output("clock", "children"), Output("kpi-uptime", "children"),
               Output("mode", "children")],
              [Input("tick-fast", "n_intervals")])
def tick_clock(_):
    up = int(time.time() - start_time)
    hrs, rem = divmod(up, 3600)
    mins, secs = divmod(rem, 60)
    tag = f"{mode}" + (" + hardened" if HARDEN else "")
    return (datetime.now().strftime("%Y-%m-%d  %H:%M:%S"),
            f"{hrs}:{mins:02d}:{secs:02d}", tag)


@app.callback(
    [Output("banner", "children"), Output("banner", "style"),
     Output("pps-graph", "figure"), Output("ent-graph", "figure"),
     Output("events", "children"), Output("blocked", "children"),
     Output("view-state", "children"),
     Output("kpi-pps", "children"), Output("kpi-peak", "children"),
     Output("kpi-ent", "children"), Output("kpi-total", "children"),
     Output("kpi-blocked", "children"), Output("seen", "data")],
    [Input("tick", "n_intervals"), Input("span", "value"), Input("hold", "value")],
    [State("seen", "data")])
def refresh(_, span, hold, seen):
    with lock:
        rev = revision
        hist = list(history)
        evs = list(events)
        st = dict(status)
        held = {ip: dict(rec) for ip, rec in blocks.items()}
        pk = peak_pps
        pk_at = peak_at
        tot = packets_total

    now = datetime.now()
    is_held = "on" in (hold or [])
    seen = seen if isinstance(seen, dict) else {}
    span = span or 10

    if is_held or (seen.get("rev") == rev and seen.get("span") == span):
        pps_fig = ent_fig = no_update
        store = no_update
    else:
        pts = hist[-(span * 60 // WINDOW):]
        x = [p[0] for p in pts]
        bands = attack_bands(pts)
        pps_fig = line_fig(x, [p[1] for p in pts], PPS_THRESH,
                           "packets / s", bands, "max", "peak")
        ent_fig = line_fig(x, [p[2] for p in pts], ENTROPY_THRESH,
                           "bits", bands, "min", "low")
        store = {"rev": rev, "span": span}

    attack = st["state"] == "UNDER ATTACK"
    style = {"display": "flex", "justifyContent": "space-between",
             "alignItems": "baseline", "gap": "18px", "flexWrap": "wrap",
             "padding": "12px 14px", "marginTop": "12px",
             "border": f"1px solid {INK}",
             "borderLeft": f"6px solid {RED if attack else INK}",
             "background": INK if attack else PAPER,
             "color": PAPER if attack else INK}
    src_note = f"{st['sources']:,} sources" + (" (capped)" if st["truncated"] else "")
    detail = (f"{st['reason']} · {src_note}" if attack else
              f"{st['pps']:.0f} pps · entropy {st['entropy']:.2f} · {src_note}")
    banner = [
        html.Span(st["state"], style={"fontSize": "17px", "fontWeight": "700",
                                      "letterSpacing": "0.08em"}),
        html.Span(detail, className="num",
                  style={"fontFamily": MONO, "fontSize": "13px"}),
    ]

    peak_txt = [
        html.Span(f"{pk:.0f}"),
        html.Div(f"at {pk_at:%H:%M:%S}" if pk_at else "no samples yet",
                 style={"fontFamily": MONO, "fontSize": "11px", "color": MUTED,
                        "fontWeight": "400", "marginTop": "3px"}),
    ]

    return (banner, style, pps_fig, ent_fig, events_view(evs),
            mitigations_view(held, now), "HELD" if is_held else "LIVE",
            f"{st['pps']:.0f}", peak_txt, f"{st['entropy']:.2f}",
            f"{tot:,}", f"{len(held)}", store)


@app.callback(Output("download", "data"), [Input("export", "n_clicks")],
              prevent_initial_call=True)
def export_csv(_):
    with lock:
        rows = list(history)
    lines = ["timestamp,pps,entropy,state,distinct_sources"]
    lines += [f"{p[0]:%Y-%m-%d %H:%M:%S},{p[1]},{p[2]},{p[3]},{p[4]}" for p in rows]
    return {"content": "\n".join(lines) + "\n",
            "filename": f"soc-history-{datetime.now():%Y%m%d-%H%M%S}.csv",
            "type": "text/csv"}


# ----------------------------- entrypoint --------------------------------
def shutdown(*_):
    log("shutting down; reverting mitigation state ...")
    try:
        if sniffer is not None and getattr(sniffer, "running", False):
            sniffer.stop()
    except Exception:
        pass
    teardown()
    sys.exit(0)


if __name__ == "__main__":
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    if os.geteuid() != 0:
        log("WARNING: not running as root -- capture and mitigation will both fail")
    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    setup_mitigation()
    start_capture()
    threading.Thread(target=analyzer, daemon=True).start()

    log(f"protecting {SERVER_IP} on {INTERFACE}; window={WINDOW}s "
        f"pps>{PPS_THRESH} entropy<{ENTROPY_THRESH}")
    log(f"dashboard at http://{SERVER_IP}:{DASH_PORT}  (open from the SOC-VM)")
    log("policy: offenders are blocked permanently; release by hand with "
        f"'ipset del {IPSET_NAME} <ip>' or 'iptables -D INPUT -s <ip> -j DROP'")
    app.run(host=DASH_BIND, port=DASH_PORT, debug=False, threaded=True)
