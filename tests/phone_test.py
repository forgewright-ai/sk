#!/usr/bin/env python3
"""Phone enrollment and return across real Forge restarts on scratch TLS."""
import errno
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest

import smoke
from spark import qr

ROOT = Path(__file__).resolve().parents[1]
SPARK = [sys.executable, str(ROOT / "bin/spark")]


@unittest.skipUnless(shutil.which("openssl"), "the TLS fixture needs openssl")
class Phones(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = home = Path(folder.name)
        self.state = home / ".local/state/spark"
        certs = home / "certs"
        smoke.mint_pair(shutil.which("openssl"), str(certs),
                        {"leaf": (["fixture.local"], ["127.0.0.1"])}, ["fixture.local"])
        self.ctx = ssl.create_default_context(cafile=str(certs / "root.crt"))
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        self.url = "https://127.0.0.1:%d" % self.port
        stub, base = smoke.start_stub()
        original = stub.handle_error

        def handle_error(request, address):
            if not isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError)):
                original(request, address)

        stub.handle_error = handle_error
        self.addCleanup(stub.server_close)
        self.addCleanup(stub.shutdown)
        self.env = dict(PATH=os.environ["PATH"], HOME=str(home), XDG_CONFIG_HOME=str(home / ".config"),
                        XDG_STATE_HOME=str(home / ".local/state"), XDG_DATA_HOME=str(home / ".local/share"),
                        SPARK_API_KEY=smoke.TOKEN, SPARK_BASE_URL=base, SPARK_FORGE_CERT=str(certs / "leaf.crt"), SPARK_FORGE_KEY=str(certs / "leaf.key"),
                        SPARK_FORGE_HOST="127.0.0.1", SPARK_FORGE_PORT=str(self.port),
                        SPARK_CA_FILE=str(certs / "root.crt"), SPARK_NO_APPLY="1", SPARK_NO_REFRESH="1",
                        SPARK_SERVICE="none", SPARK_SERVE_HOST="127.0.0.1")
        self.start()
        self.admin = {"Authorization": "Bearer " + (self.state / "forge-token").read_text().strip()}

    def start(self):
        p = self.proc = subprocess.Popen(SPARK + ["forge", "--foreground"], env=self.env,
                                         stdout=subprocess.DEVNULL)
        self.addCleanup(self.stop, p)
        for _ in range(100):
            if p.poll() is not None:
                self.fail("fixture page stopped")
            try:
                self.call("/api/health")
                return
            except OSError:
                time.sleep(.1)
        self.fail("no page")

    def stop(self, p):
        if p.poll() is None:
            p.terminate()
            p.wait(timeout=10)

    def call(self, path, body=None, headers=None, expect=200, delete=False):
        conn = http.client.HTTPSConnection("127.0.0.1", self.port, context=self.ctx, timeout=10)
        try:
            h = dict({"Content-Type": "application/json", "X-Spark": "1", "Origin": self.url}, **(headers or {}))
            method = "DELETE" if delete else "GET" if body is None else "POST"
            conn.request(method, path, None if body is None else json.dumps(body), h)
            r = conn.getresponse()
            raw = r.read()
            self.assertEqual(r.status, expect, path)
            data = json.loads(raw) if path.startswith("/api/") else raw.decode()
            if r.getheader("Set-Cookie"):
                self.assertIn("; Secure", r.getheader("Set-Cookie"))
                data["headers"] = {"Cookie": r.getheader("Set-Cookie").split(";")[0]}
            return data
        finally:
            conn.close()

    def owner(self, action, **fields):
        return self.call("/api/phones", dict(action=action, name="guest", **fields), self.admin)

    def invite(self):
        link = self.owner("invite")["link"]
        self.assertEqual(link, self.url + "/login#phone")
        req = self.call("/api/phone", {"action": "start"})
        self.assertEqual(self.owner("status")["digits"], req["digits"])
        self.owner("approve", digits=req["digits"], invitation=self.owner("status")["invitation"])
        return req["ticket"]

    def test_return(self):
        secret = secrets.token_hex(32)
        ticket = self.invite()
        claim = dict(action="claim", ticket=ticket, secret=secret, label="first")
        first = self.call("/api/phone", claim)["headers"]
        self.call("/api/phone", claim, expect=409)
        self.call("/api/phones", {"action": "list"}, first, 403)
        self.call("/api/user/token", {}, first, 403)
        self.call("/api/phones", dict(action="power-request", choice="on"), first, 403)
        self.call("/api/threads", {"id": "old-chat"}, first, 201)
        self.call("/api/threads/old-chat/append", {"role": "user", "text": "sample"}, first)
        self.stop(self.proc)
        self.start()
        self.call("/api/me", headers=first, expect=401)
        back = dict(action="return", name="guest", secret=secret)
        restored = self.call("/api/phone", back)["headers"]
        self.assertIn("sample", json.dumps(self.call("/api/threads/old-chat", headers=restored)))
        device = self.owner("list")["devices"][0]["id"]
        self.owner("rename", id=device, label="new label")
        self.assertEqual(self.owner("list")["devices"][0]["label"], "new label")
        self.owner("remove", id=device)
        self.call("/api/me", headers=restored, expect=401)
        self.call("/api/phone", back, expect=401)
        self.assertFalse((self.state / "account").exists())
        for path in self.state.rglob("*"):
            if path.is_file():
                self.assertFalse(any(s.encode() in path.read_bytes() for s in (secret, ticket)), path.name)

    def test_revoke_stream(self):
        self.stop_stream(revoke=True)

    def test_loading(self):
        """One phone turn per send. A loading reply leaves nothing to resume."""
        login = self.call("/api/phone", dict(action="claim", ticket=self.invite(),
                                             secret=secrets.token_hex(32), label="first"))["headers"]
        h = dict({"Content-Type": "application/json", "X-Spark": "1", "Origin": self.url}, **login)

        def send():
            c = http.client.HTTPSConnection("127.0.0.1", self.port, context=self.ctx, timeout=10)
            self.addCleanup(c.close)
            c.request("POST", "/api/chat", json.dumps({"text": "sample"}), h)
            response = c.getresponse()
            self.assertEqual(response.status, 200)
            return response.read()

        smoke.STATE["busy_n"] = 1
        self.addCleanup(smoke.STATE.pop, "busy_n", None)
        waiting = send()
        self.assertIn(b'event: error', waiting)
        self.assertIn(b'"loading"', waiting)
        self.assertNotIn(b'event: done', waiting)
        self.assertEqual(self.call("/api/threads", headers=login)["threads"], [])
        self.assertIn(b'event: done', send())
        self.assertEqual(len(self.call("/api/threads", headers=login)["threads"]), 1)

    def test_pause_stream(self):
        self.stop_stream(revoke=False)

    def stop_stream(self, revoke):
        """The second sentence waits for removal or a change of scope."""
        first = self.call("/api/phone", dict(action="claim", ticket=self.invite(),
                                             secret=secrets.token_hex(32), label="first"))["headers"]
        conn = http.client.HTTPSConnection("127.0.0.1", self.port, context=self.ctx, timeout=12)
        self.addCleanup(conn.close)
        done = self.home / "continue"
        smoke.STATE["voice_file"] = str(done)
        self.addCleanup(smoke.STATE.pop, "voice_file", None)
        h = dict({"Content-Type": "application/json", "X-Spark": "1", "Origin": self.url}, **first)
        conn.request("POST", "/api/chat", json.dumps({"text": "slowtalk"}), h)
        response = conn.getresponse()
        self.assertEqual(response.status, 200)
        self.assertIn(b"delta", response.readline())
        self.assertIn(b"first sentence", response.readline())
        if revoke:
            self.owner("remove", id=self.owner("list")["devices"][0]["id"])
        else:
            settings = self.home / ".config/spark/spark.env"
            settings.parent.mkdir(parents=True, exist_ok=True)
            settings.write_text("SPARK_PREFER_URL=https://model.invalid\n")
        done.write_text("The first sentence is here.\n")
        rest = response.read()
        self.assertNotIn(b"event: delta", rest)
        self.assertNotIn(b"event: done", rest)
        self.call("/api/me", headers=first, expect=401)

    def test_access(self):
        req = dict(action="claim", ticket=self.invite(), secret=secrets.token_hex(32), label="first")
        first = self.call("/api/phone", req)["headers"]
        other = dict(req, ticket=self.invite(), secret=secrets.token_hex(32), label="next")
        self.call("/api/phone", other, expect=409)
        pending = self.call("/api/my-phone", {"action": "status"}, first)
        self.call("/api/my-phone", dict(action="approve", **pending), first)
        second = self.call("/api/phone", other)["headers"]
        card = secrets.token_hex(20)
        self.call("/api/my-phone", dict(action="card", card=card), second)
        self.call("/api/logout", {}, first)
        self.call("/api/phone", dict(action="return", name="guest", secret=req["secret"]), expect=401)
        self.call("/api/me", headers=second)
        new = dict(req, ticket=self.invite(), secret=secrets.token_hex(32), card=card)
        self.call("/api/phone", new)
        self.assertEqual(len(self.owner("list")["devices"]), 2)
        self.assertNotIn(card, (self.state / "users/guest/phones").read_text())
        replacement = secrets.token_hex(20)
        self.call("/api/my-phone", dict(action="card", card=replacement), second)
        request = dict(req, ticket=self.invite(), secret=secrets.token_hex(32), card=card)
        self.call("/api/phone", request, expect=401)
        self.call("/api/phone", dict(request, card=replacement))
        self.call("/api/users/guest", headers=self.admin, expect=200, delete=True)
        self.call("/api/me", headers=second, expect=401)

    def test_card_code(self):
        """The card's QR signs a browser in with no invitation."""
        req = dict(action="claim", ticket=self.invite(), secret=secrets.token_hex(32), label="first")
        first = self.call("/api/phone", req)["headers"]
        card, old = secrets.token_hex(20), secrets.token_hex(20)
        drawn = self.call("/api/my-phone", {"action": "card-link", "card": card}, first)
        self.assertEqual(drawn, {"qr": qr.encode("%s/#c=%sguest" % (self.url, card))})
        self.assertTrue(drawn["qr"])
        scan = dict(action="card", name="guest", card=card, secret=secrets.token_hex(32), label="next")
        self.call("/api/phone", scan, expect=401)       # drawn, not kept yet
        self.call("/api/my-phone", dict(action="card", card=old), first)
        self.call("/api/my-phone", dict(action="card", card=card), first)
        for wrong in ({"card": old}, {"name": "nobody"}):
            self.call("/api/phone", dict(scan, **wrong), expect=401)
        self.assertEqual(self.call("/api/me", headers=self.call("/api/phone", scan)["headers"])["user"], "guest")
        self.call("/api/phone", dict(action="return", name="guest", secret=scan["secret"]))

    def test_card_found(self):
        """Whoever finds a card gets in, and no further: they cannot replace
        it, and a new card or the computer's owner puts them out."""
        first = self.call("/api/phone", dict(action="claim", ticket=self.invite(),
                                             secret=secrets.token_hex(32), label="first"))["headers"]

        def scan(card, expect=200):
            body = dict(action="card", name="guest", card=card, secret=secrets.token_hex(32), label="found")
            return body["secret"], self.call("/api/phone", body, expect=expect).get("headers")

        def out(secret, login):
            self.call("/api/me", headers=login, expect=401)
            self.call("/api/phone", dict(action="return", name="guest", secret=secret), expect=401)

        card, new = secrets.token_hex(20), secrets.token_hex(20)
        self.call("/api/my-phone", dict(action="card", card=card), first)
        secret, found = scan(card)
        self.assertTrue(self.call("/api/me", headers=found)["scanned"])
        self.assertFalse(self.call("/api/me", headers=first)["scanned"])
        self.call("/api/my-phone", dict(action="card", card=new), found, 409)
        self.call("/api/my-phone", dict(action="remember", secret=secrets.token_hex(32), label="x"), found, 409)
        self.call("/api/my-phone", dict(action="card", card=new), first)
        out(secret, found)
        scan(card, 401)
        secret, found = scan(new)
        self.assertTrue(self.owner("list")["card"])
        self.owner("remove", id="card")
        out(secret, found)
        scan(new, 401)
        self.assertEqual((self.owner("list")["card"], len(self.owner("list")["devices"])), (False, 1))
        self.call("/api/me", headers=first)

    def test_upgrade(self):
        legacy = self.call("/api/users", {"name": "guest"}, self.admin)["token"]
        old = self.call("/api/login", {"token": legacy})["headers"]
        secret = secrets.token_hex(32)
        stored = dict(action="remember", secret=secret, label="older phone")
        fresh = self.call("/api/my-phone", stored, old)["headers"]
        self.assertTrue(self.call("/api/me", headers=fresh)["phone"])
        self.call("/api/me", headers=old, expect=401)
        personal = self.call("/api/login", {"token": legacy})["headers"]
        self.call("/api/user/token", {}, personal)
        self.call("/api/me", headers=fresh, expect=401)
        self.call("/api/phone", dict(action="return", name="guest", secret=secret), expect=401)

    def test_own_login(self):
        """The computer's own login is never saved on a phone, and the page is told."""
        mine = self.call("/api/users", {"name": "mine"}, self.admin)["token"]
        other = self.call("/api/users", {"name": "other"}, self.admin)["token"]
        (self.state / "account").write_text("name=mine\ntoken=%s\n" % mine)
        login = self.call("/api/login", {"token": mine})["headers"]
        self.assertTrue(self.call("/api/me", headers=login).get("computer"))
        self.call("/api/my-phone", dict(action="remember", secret=secrets.token_hex(32), label="first"), login, 409)
        self.call("/api/my-phone", dict(action="card", card=secrets.token_hex(20)), login, 409)
        login = self.call("/api/login", {"token": other})["headers"]
        self.assertNotIn("computer", self.call("/api/me", headers=login))

    def test_temporary(self):
        secret = secrets.token_hex(32)
        claim = dict(action="claim", ticket=self.invite(), secret=secret, label="first", temporary=True)
        login = self.call("/api/phone", claim)["headers"]
        self.call("/api/me", headers=login)
        self.call("/api/phone", dict(action="return", name="guest", secret=secret), expect=401)
        self.call("/api/logout", {}, login)
        self.assertFalse(self.owner("list")["devices"])

    def test_cancel(self):
        old = self.owner("invite")["invitation"]
        self.owner("cancel", invitation=old)
        fresh = self.owner("invite")["invitation"]
        self.call("/api/phones", dict(action="cancel", invitation=old), self.admin, 409)
        self.assertEqual(self.owner("status")["invitation"], fresh)

    @unittest.skipUnless(sys.platform.startswith("linux"), "additional loopback addresses on Linux")
    def test_roam(self):
        """Fake the network report only. Real service, listeners and TLS."""
        import hashlib
        self.stop(self.proc)
        self.env.pop("SPARK_FORGE_HOST")
        self.env["SPARK_FORGE_NAME"] = "fixture.local"
        cfg = self.home / ".config/spark/spark.env"
        cfg.parent.mkdir(parents=True, exist_ok=True)
        approved = hashlib.sha256(("fixture.local:%d/approved" % self.port).encode()).hexdigest()
        cfg.write_text("SPARK_FORGE_NETWORKS=" + approved + "\n")
        selected = self.home / "profile"
        selected.write_text("127.0.0.2 approved")
        boot = """
import sys, pathlib
sys.path.insert(0, 'lib')
from spark import phone_network, forgeserve
phone_network.own_hostnames = lambda: {'fixture.local'}
phone_network.profile = lambda: (*pathlib.Path(sys.argv[1]).read_text().split(), None)
sys.exit(forgeserve.cmd_foreground([]))
"""
        proc = subprocess.Popen([sys.executable, "-c", boot, str(selected)], env=self.env,
                                cwd=ROOT, stdout=subprocess.DEVNULL)
        self.addCleanup(self.stop, proc)

        def wait(ip):
            for _ in range(100):
                self.assertIsNone(proc.poll())
                try:
                    with socket.create_connection((ip, self.port), timeout=1) as sock:
                        with self.ctx.wrap_socket(sock, server_hostname="fixture.local") as secure:
                            secure.sendall(b"GET /api/health HTTP/1.0\r\nHost: fixture.local\r\n\r\n")
                            if b" 200 " in secure.recv(200):
                                return
                except OSError:
                    pass
                time.sleep(.1)
            self.fail("no page at " + ip)

        wait("127.0.0.2")
        for address, profile, expected in [("127.0.0.3", "approved", "127.0.0.3"),
                                           ("127.0.0.3", "unknown", "127.0.0.1")]:
            old = selected.read_text().split()[0]
            temp = self.home / "next"
            temp.write_text(address + " " + profile)
            temp.replace(selected)
            # A connection also wakes the watcher.
            try:
                socket.create_connection((old, self.port), timeout=1).close()
            except OSError:
                pass
            wait(expected)
            with self.assertRaises(OSError):
                socket.create_connection((old, self.port), timeout=1).close()

    def test_network_pause(self):
        self.stop(self.proc)
        p = subprocess.run(SPARK + ["serve", "https", "--wifi", "pause"], env=self.env,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=20)
        self.assertEqual(p.returncode, 0, p.stdout)
        self.start()
        self.call("/api/phones", dict(action="invite", name="guest"), self.admin, 409)
        self.assertNotIn("SPARK_FORGE_NETWORKS", json.dumps(self.call("/api/config", headers=self.admin)))
        self.assertFalse(self.owner("status")["active"])

    def test_power_confirmation(self):
        """Use the production CLI, a simulated manager and no real apply."""
        import pty
        import select
        self.stop(self.proc)
        shim = """
import sys, runpy
sys.path.insert(0, 'lib')
from spark import site
site.power_supported = lambda: True
sys.argv[0] = 'bin/spark'
runpy.run_path('bin/spark', run_name='__main__')
"""
        cmd = [sys.executable, "-c", shim]
        self.proc = subprocess.Popen(cmd + ["forge", "--foreground"], env=self.env, cwd=ROOT,
                                     stdout=subprocess.DEVNULL)
        self.addCleanup(self.stop, self.proc)
        for _ in range(100):
            try:
                self.call("/api/health")
                break
            except OSError:
                time.sleep(.1)
        path = self.home / ".config/spark/site.env"
        a = self.owner("power-request", choice="on")
        self.assertFalse(path.exists())
        self.owner("power-request", choice="off")
        self.call("/api/phones", dict(action="power-cancel", id=a["id"]), self.admin, 409)
        self.assertEqual(self.owner("power-review")["choice"], "off")

        def approve(answer):
            self.owner("power-request", choice="on")
            master, slave = pty.openpty()
            self.addCleanup(os.close, master)
            self.addCleanup(os.close, slave)
            p = subprocess.Popen(cmd + ["serve", "boot", "--confirm"], env=self.env, cwd=ROOT,
                                 stdin=slave, stdout=slave, stderr=slave)
            self.addCleanup(self.stop, p)
            buf = b""
            while b"yes/NO" not in buf:
                self.assertTrue(select.select([master], [], [], 8)[0])
                buf += os.read(master, 1024)
            self.assertIn(b"bag", buf)
            os.write(master, answer)
            return p.wait(timeout=10)

        self.assertNotEqual(approve(b"n\n"), 0)
        self.assertFalse(path.exists())
        self.assertEqual(approve(b"y\n"), 0)
        self.assertIn("SITE_HEADLESS=yes", path.read_text())
        self.call("/api/phones", dict(action="power-review"), self.admin, 409)

    def test_local_scope(self):
        """Settings can change while a saved browser is already signed in."""
        self.stop(self.proc)
        settings = self.home / ".config/spark/spark.env"
        settings.parent.mkdir(parents=True, exist_ok=True)
        local = "SPARK_BASE_URL=" + self.env.pop("SPARK_BASE_URL") + "\n"
        settings.write_text(local)
        self.start()
        login = self.call("/api/users", {"name": "previous"}, self.admin)["token"]
        previous = self.call("/api/login", {"token": login})["headers"]
        secret = secrets.token_hex(32)
        first = self.call("/api/phone", dict(action="claim", ticket=self.invite(),
                                             secret=secret, label="first"))["headers"]
        pending = self.invite()
        settings.write_text("SPARK_BASE_URL=https://model.invalid\n")
        self.assertEqual(self.call("/api/phone", {"action": "scope"})["scope"], "model")
        self.call("/api/me", headers=first, expect=401)
        self.call("/api/chat", {"text": "sample"}, first, 401)
        self.call("/api/phone", dict(action="claim", ticket=pending, secret=secrets.token_hex(32),
                                     label="other", temporary=True), expect=409)
        self.call("/api/phone", dict(action="return", name="guest", secret=secret), expect=409)
        self.call("/api/my-phone", dict(action="remember", label="personal", secret=secrets.token_hex(32)),
                  previous, 409)
        self.call("/api/me", headers=previous)
        self.assertEqual(len(self.owner("list")["devices"]), 1)
        self.assertFalse(self.owner("status")["active"])
        self.call("/api/phones", dict(action="invite", name="new"), self.admin, 409)
        settings.write_text(local)
        back = self.call("/api/phone", dict(action="return", name="guest", secret=secret))["headers"]
        self.call("/api/me", headers=back)
        settings.write_text(local + "SPARK_FORGE_NETWORKS=local\n")
        self.call("/api/me", headers=back, expect=401)
        self.assertEqual(self.owner("status")["scope"], "network")
        self.call("/api/me", headers=previous)
        self.owner("remove", id=self.owner("list")["devices"][0]["id"])

    def test_engine_choice(self):
        self.stop(self.proc)
        record = self.state / "serve-url"
        local = self.env.pop("SPARK_BASE_URL")
        record.write_text(local)
        self.start()
        temp = self.call("/api/phone", dict(action="claim", ticket=self.invite(), temporary=True,
                                            label="one visit", secret=secrets.token_hex(32)))["headers"]
        record.write_text("http://192.0.2.8:8080")
        self.call("/api/me", headers=temp, expect=401)
        self.assertEqual(self.owner("status")["scope"], "model")
        self.call("/api/phones", dict(action="invite", name="other"), self.admin, 409)
        record.write_text(local)
        self.assertEqual(self.owner("status")["scope"], "local")

    def start_guide(self):
        # A parallel suite can take the second port before Forge binds it.
        # Page health alone does not mean the guide is listening.
        log = self.state / "forge.log"
        for _ in range(12):
            # Keep rejected first ports bound: macOS can immediately
            # hand the same port back when its neighbour is busy.
            first = socket.socket()
            self.addCleanup(first.close)
            first.bind(("127.0.0.1", 0))
            self.port = first.getsockname()[1]
            if self.port == 65535:
                continue
            with socket.socket() as second:
                try:
                    second.bind(("127.0.0.1", self.port + 1))
                except OSError as e:
                    if e.errno != errno.EADDRINUSE:
                        raise
                    continue
            self.url = "https://127.0.0.1:%d" % self.port
            self.env["SPARK_FORGE_PORT"] = str(self.port)
            offset = log.stat().st_size if log.exists() else 0
            first.close()
            self.start()
            scope = self.owner("status")["scope"]
            if scope == "local":
                return
            self.assertEqual(scope, "guide")
            self.stop(self.proc)  # flush this launch's log before checking it
            collision = b" warning: root listener: [Errno %d]" % errno.EADDRINUSE
            if collision not in log.read_bytes()[offset:]:
                self.fail("guide unavailable without a recorded port conflict")
        self.fail("no pair of local ports")

    def test_guide(self):
        """The QR and both owner labels agree with the actual guide and login."""
        from spark import qr
        self.stop(self.proc)
        for key in ("SPARK_FORGE_CERT", "SPARK_FORGE_KEY", "SPARK_CA_FILE"):
            self.env.pop(key)
        # Match the Forge TLS fixture. The certificate label belongs to
        # the disposable account and no host service is queried or changed.
        bins = self.home / "bin"
        bins.mkdir()
        for name in ("launchctl", "systemctl"):
            tool = bins / name
            tool.write_text("#!/bin/sh\nexit 1\n")
            tool.chmod(0o755)
        self.env.update(smoke.init_env(str(self.home)), SITE_NAME="fixture", LANG="C.UTF-8",
                        SHELL="/bin/bash", PATH=str(bins) + os.pathsep + self.env["PATH"])
        (self.state / "serve-url").write_text(self.env.pop("SPARK_BASE_URL") + "\n")
        setup = subprocess.run(SPARK + ["serve", "https", "own"], env=self.env, capture_output=True)
        self.assertEqual(setup.returncode, 0, (setup.stdout + setup.stderr)[-500:])
        self.ctx = ssl.create_default_context(cafile=str(self.state / "https/root.crt"))
        self.start_guide()
        invite = self.owner("invite")
        guide = "http://127.0.0.1:%d/" % (self.port + 1)
        self.assertEqual(invite["link"], guide)
        self.assertEqual(invite["qr"], qr.encode(guide))
        self.assertTrue(invite["root"])
        self.assertEqual(invite["page"], self.url + "/login#phone")
        for lang in ("en", "pt-BR", "es"):
            c = http.client.HTTPConnection("127.0.0.1", self.port + 1, timeout=5)
            try:
                c.request("GET", "/?lang=" + lang)
                page = c.getresponse().read().decode()
            finally:
                c.close()
            self.assertIn('lang="%s"' % lang, page)
            self.assertIn('href="%s"' % invite["page"], page)
            self.assertIn("SHA-256", page)
        self.owner("cancel", invitation=invite["invitation"])
        for language, label, page in (("en", b"setup guide", b"sign in"), ("pt_BR", b"guia", b"entrar"),
                                      ("es", "gu\xeda".encode(), b"iniciar")):
            self.terminal(language, label, page, guide)
            self.owner("cancel", invitation=self.owner("status")["invitation"])

    def test_terminal(self):
        for language, page in (("en", b"sign in"), ("pt_BR", b"entrar"), ("es", b"iniciar")):
            self.terminal(language, b"(QR)", page, "")
            self.owner("cancel", invitation=self.owner("status")["invitation"])

    def terminal(self, language, label, page, guide):
        import pty
        import select
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        p = subprocess.Popen(SPARK + ["user", "invite", "guest"], env=dict(self.env, LC_MESSAGES=language),
                             stdin=slave, stdout=slave, stderr=slave)
        self.addCleanup(self.stop, p)

        def wait_for(marker):
            seen = b""
            deadline = time.monotonic() + 12
            while marker not in seen:
                if time.monotonic() > deadline or p.poll() is not None:
                    self.fail("invitation did not reach %s" % marker)
                if select.select([master], [], [], .2)[0]:
                    seen += os.read(master, 8192)
            return seen

        output = wait_for(b"/login#phone")
        self.assertIn(page, output)
        if guide:
            self.assertIn(label, output)
            self.assertIn(guide.encode(), output)
        else:
            self.assertNotIn(label, output)
            self.assertEqual(output.count(self.url.encode()), 1)
        self.assertNotIn(b"#t=", output)
        self.assertIn((self.url + "/login#phone").encode(), output)
        req = self.call("/api/phone", {"action": "start"})
        prompt, reply = {"en": ("yes/NO:", "y"), "pt_BR": ("sim/N\xc3O:", "sim"), "es": ("s\xed/NO:", "s\xed")}[language]
        self.assertIn(req["digits"].encode(), wait_for(prompt.encode()))
        os.write(master, (reply + "\n").encode())
        self.assertEqual(p.wait(timeout=10), 0)
        self.assertTrue(self.call("/api/phone", dict(action="poll", ticket=req["ticket"]))["approved"])

    def test_invitation(self):
        self.owner("invite")
        ticket = self.call("/api/phone", {"action": "start"})["ticket"]
        self.stop(self.proc)
        self.start()
        self.call("/api/phone", dict(action="poll", ticket=ticket), expect=409)
        self.assertFalse((self.state / "users/guest").exists())


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux systemd rows")
class Power(unittest.TestCase):
    def test_restore(self):
        """Run the bootstrap power rows in a disposable tree, no sudo."""
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            system = base / "system"
            system.mkdir()
            lid = base / "logind.conf.d/spark.conf"
            script = (ROOT / "bootstrap.sh").read_text()
            rows = script[script.index("power_mark() {"):script.index("root_pending() {")]
            rows = rows.replace("/etc/systemd", '"$HOME"')
            funcs = script[script.index("todo=0 "):script.index("as_root() {")]
            made = script[script.index("made() {"):script.index("power_mark() {")]
            shell = funcs + made + rows + """
set -eu
MODE=apply
VERBOSE=1
SPARK_STATE_DIR=$HOME
SPARK_HEADLESS_UNDO=1
is_wsl() { return 1; }
as_root() { "$@"; }
systemctl() {
    case "$1" in
        mask) ln -s /dev/null "$HOME/system/$2" ;;
        unmask) unlink "$HOME/system/$2" ;;
        is-enabled) if [ -L "$HOME/system/$2" ]; then echo masked; else echo static; fi ;;
        kill) : ;;
        *) exit 1 ;;
    esac
}
headless=$1
power_rows
"""

            def apply(mode):
                return subprocess.run(["sh", "-c", shell, "test", mode], check=True,
                                      env={"HOME": temp, "PATH": "/bin:/usr/bin"}, capture_output=True).stdout

            (system / "suspend.target").symlink_to("/dev/null")
            apply("1")
            self.assertTrue(lid.is_file())
            self.assertEqual(len(list(system.iterdir())), 4)
            apply("1")
            applied = system / "sleep.target"
            applied.rename(system / "saved")
            applied.symlink_to("/dev/null")
            apply("0")
            self.assertFalse(lid.exists())
            self.assertTrue(applied.is_symlink())
            self.assertTrue((system / "suspend.target").is_symlink())
            self.assertFalse((system / "hibernate.target").is_symlink())
            lid.write_text("other policy\n")
            apply("1")
            apply("0")
            self.assertEqual(lid.read_text(), "other policy\n")


class Network(unittest.TestCase):
    def test_policy(self):
        from unittest.mock import patch
        from spark import config, phone_network as net

        cfg = config.Config()
        cfg._file.update(SPARK_FORGE_NAME="fixture.local", SPARK_FORGE_CERT="fixture.crt", SPARK_FORGE_HOST="")
        ip = ".".join(map(str, [10, 0, 7, 19]))
        uid = "1" * 36
        cfg._file.pop(net.KEY, None)
        self.assertEqual(net.scope(cfg, ip, ip, cfg.forge_name, None), "network")
        self.assertEqual(net.scope(cfg, "192.0.2.1", ip, cfg.forge_name, None), "network")
        cfg._file[net.KEY] = net._id(cfg, uid)
        rows = ("GENERAL.DEVICE:wifi0\nGENERAL.TYPE:wifi\nGENERAL.CON-UUID:" + uid +
                "\nIP4.ADDRESS[1]:" + ip + "/24\n")
        with patch.object(net, "lan_ip", return_value=ip), patch.object(net, "named", return_value=True), \
                patch.object(net, "_nm", side_effect=[rows, "sae", rows, "none", "", rows, "sae", rows, "sae"]):
            watch = net.Watch(None, None)
            self.assertEqual(net.select(cfg, watch=watch), ip)
            peer = ip.rsplit(".", 1)[0] + ".20"
            self.assertEqual(net.scope(cfg, ip, peer, cfg.forge_name, watch), "wifi")
            self.assertEqual(net.scope(cfg, ip, peer, cfg.forge_name, None), "network")
            self.assertEqual(net.scope(cfg, ip, "192.0.2.1", cfg.forge_name, watch), "network")
            self.assertEqual(net.scope(cfg, ip, peer, "other.invalid", watch), "network")
            self.assertEqual(net.scope(cfg, ip, peer.replace(".7.", ".8."), ip, watch), "network")
            watch.stop.set()
            self.assertEqual(net.scope(cfg, ip, peer, cfg.forge_name, watch), "network")
            self.assertEqual(net.select(cfg), net.LOCAL)
            self.assertEqual(net.select(cfg), net.LOCAL)
            self.assertEqual(net.select(cfg, net.LOCAL), net.LOCAL)
            cfg._file["SPARK_FORGE_NAME"] = "moved.local"
            self.assertEqual(net.select(cfg), net.LOCAL)

    def test_family_requests(self):
        """No sockets. Check the actual model handoff and normal client isolation."""
        import urllib.request
        from unittest.mock import patch
        from spark import wire

        base = "http://127.0.0.1:8080"
        local = urllib.request.Request(base + "/health")
        other = urllib.request.Request("https://other.invalid/health")
        with patch.object(wire._DIRECT_MODEL, "open") as direct, patch.object(urllib.request, "urlopen") as usual:
            token = wire.MODEL_SCOPE.set(lambda target: target == base)
            try:
                wire.open_request(local, 1)
                direct.assert_called_once()
                self.assertTrue(local._spark_private_forge)
                with self.assertRaises(wire.ForgeTransportError):
                    wire.open_request(other, 1)
                direct.assert_called_once()
                usual.assert_not_called()
            finally:
                wire.MODEL_SCOPE.reset(token)
            wire.open_request(other, 1)
            usual.assert_called_once()

    def test_move(self):
        from unittest.mock import Mock
        from spark import phone_network as net

        server = Mock(host="127.0.0.2")
        addresses = iter([server.host, net.LOCAL])
        watcher = net.Watch(server, lambda: next(addresses))
        self.assertTrue(watcher.current())
        self.assertFalse(watcher.current())
        watcher.watch()
        server.shutdown.assert_called_once()
        self.assertFalse(watcher.current())


if __name__ == "__main__":
    unittest.main()
