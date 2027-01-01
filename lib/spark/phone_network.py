"""Opt-in following of approved, protected Wi-Fi profiles. An IP, SSID or
local name alone never grants permission. Other installations keep their
explicit bind or their existing address selection.
"""
import hashlib
import ipaddress
import os
import re
import socket
import threading
import time

from . import SPARK_ENV, lan_ip, hinted, own_hostnames, run, say, tls

KEY = "SPARK_FORGE_NETWORKS"
LOCAL = "127.0.0.1"


def _nm(*args):
    rc, out = run(["nmcli", "-t", "-e", "no", *args], timeout=2,
                  env=dict(os.environ, LC_ALL="C"))
    return out.strip() if rc == 0 else ""


def _private(ip):
    a, b, _, _ = ip.packed
    return a == 10 or a == 172 and 16 <= b < 32 or a == 192 and b == 168


def profile():
    """Match the outgoing address to one active, protected Wi-Fi connection.
    Ask only for public properties. No fall back to a name or saved SSID."""
    ip = lan_ip()
    try:
        private = _private(ipaddress.IPv4Address(ip))
    except ValueError:
        return "", "", None
    if not private:
        return "", "", None
    rows = _nm("-f", "GENERAL.DEVICE,GENERAL.TYPE,GENERAL.CON-UUID,IP4.ADDRESS", "device", "show")
    hits = []
    for part in rows.split("GENERAL.DEVICE:")[1:]:
        fields = dict(line.split(":", 1) for line in part.splitlines()[1:] if ":" in line)
        uid = fields.get("GENERAL.CON-UUID", "")
        if fields.get("GENERAL.TYPE") != "wifi" or not re.fullmatch(r"[0-9a-f-]{36}", uid):
            continue
        for k, v in fields.items():
            if k.startswith("IP4.ADDRESS") and v.split("/")[0] == ip:
                try:
                    subnet = ipaddress.IPv4Interface(v).network
                except ValueError:
                    continue
                if _private(subnet.network_address) and _private(subnet.broadcast_address):
                    hits.append((uid, subnet))
    if len(hits) != 1:
        return "", "", None
    uid, subnet = hits[0]
    mode = _nm("-g", "802-11-wireless-security.key-mgmt", "connection", "show", "uuid", uid)
    if mode not in ("wpa-psk", "sae", "wpa-eap", "wpa-eap-suite-b-192") or lan_ip() != ip:
        return "", "", None
    return ip, uid, subnet


def _id(cfg, uid):
    return hashlib.sha256(("%s:%d/%s" % (cfg.forge_name, cfg.forge_port, uid)).encode()).hexdigest()


def named(cfg):
    if cfg.forge_scheme != "https" or not cfg.forge_name.endswith(".local") or cfg.forge_name not in own_hostnames():
        return False
    try:
        return cfg.forge_name in tls.read_cert(cfg.forge_cert)["dns"]
    except tls.TlsError:
        return False


def select(cfg, override="", watch=None):
    if cfg.own(KEY) == "local" or not named(cfg):
        return LOCAL
    ip, uid, subnet = profile()
    fixed = override or cfg.forge_host
    if not uid or (fixed and fixed != ip) or _id(cfg, uid) not in cfg.own(KEY).split(","):
        return LOCAL
    if watch is not None:
        watch.subnet = subnet
    return ip


def scope(cfg, host, peer, name, watch):
    """Family access is local to this computer or its approved subnet.
    A general HTTPS listener, even at a private address, is not consent."""
    try:
        here, client = ipaddress.IPv4Address(host), ipaddress.IPv4Address(peer)
    except ValueError:
        return "network"
    if not cfg.own(KEY):
        if (here.is_loopback and client.is_loopback and name in (host, "localhost")
                and cfg.forge_name in ("", host, "localhost")):
            return "local"
    elif (watch and not watch.stop.is_set() and watch.subnet and _private(here)
          and here in watch.subnet and client in watch.subnet and name in (host, cfg.forge_name)):
        return "wifi"
    return "network"


def command(cfg, args, restart):
    from . import site
    saved = cfg.own(KEY)
    if not args or args == ["status"]:
        if not saved:
            say("* Wi-Fi following is off -- the configured page address applies")
            return 0
        ip = select(cfg)
        if ip == LOCAL:
            say("* local only -- check the secure name and approve a protected Wi-Fi here")
            return 0
        say("* approved Wi-Fi -- %s on %s" % (cfg.forge_name, ip))
        try:
            addresses = {row[4][0] for row in socket.getaddrinfo(cfg.forge_name, None, type=socket.SOCK_STREAM)}
        except OSError:
            addresses = set()
        if addresses != {ip}:
            say("! check local DNS -- this page needs its current IPv4 address on the phone")
        return 0
    try:
        snapshot = site._config_lines(SPARK_ENV, "spark.env")
    except (OSError, UnicodeError):
        say("! cannot read spark.env -- check file permissions")
        return 1
    if args == ["add"]:
        if not named(cfg) or cfg.forge_host:
            say("! use this computer's .local name on the certificate and page, without a fixed host")
            return 2
        ip, uid, _ = profile()
        if not uid:
            say("! no protected Wi-Fi profile -- check NetworkManager on this computer")
            return 2
        ids = set(saved.split(",")) - {"", "local"}
        ids.add(_id(cfg, uid))
        if len(ids) > 16 or any(not re.fullmatch("[a-f0-9]{64}", i) for i in ids):
            say(hinted("! check saved networks -- sk serve https --wifi pause clears the list"))
            return 2
        value = ",".join(sorted(ids))
        say("* approving the current Wi-Fi for %s at %s" % (cfg.forge_name, ip))
    elif args == ["pause"]:
        value = "local"
    else:
        say(hinted("sk serve https --wifi [status|add|pause]"))
        return 2
    try:
        site.set_keys(_file=SPARK_ENV, _quiet=True, _expected=snapshot[0] if snapshot else "",
                      SPARK_FORGE_NETWORKS=value)
    except ValueError:
        say("! settings changed -- check the current Wi-Fi and try again")
        return 1
    if restart():
        say(hinted("! saved but could not confirm the restart -- check sk serve"))
        return 1
    say("* Wi-Fi list saved" if value != "local" else "* list cleared -- local only")
    return 0


class Watch:
    """One watcher for the existing pair of listeners. Recheck before
    accepting a remote connection too. Coalesce concurrent checks."""
    def __init__(self, server, select_host):
        self.server = server
        self.select_host = select_host
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.checked = 0.0
        self.subnet = None

    def current(self, *unused):
        now = time.monotonic()
        with self.lock:
            if self.checked < now and not self.stop.is_set():
                if self.select_host() != self.server.host:
                    self.stop.set()
                self.checked = time.monotonic()
        return not self.stop.is_set()

    def watch(self):
        while not self.stop.wait(5) and self.current():
            pass
        self.server.shutdown()
