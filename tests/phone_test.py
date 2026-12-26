#!/usr/bin/env python3
"""Phone enrollment and return across real Forge restarts on scratch TLS."""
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
        self.addCleanup(stub.server_close)
        self.addCleanup(stub.shutdown)
        self.env = dict(PATH=os.environ["PATH"], HOME=str(home), XDG_CONFIG_HOME=str(home / ".config"),
                        XDG_STATE_HOME=str(home / ".local/state"), XDG_DATA_HOME=str(home / ".local/share"),
                        SPARK_BASE_URL=base, SPARK_FORGE_CERT=str(certs / "leaf.crt"), SPARK_FORGE_KEY=str(certs / "leaf.key"),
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

    def call(self, path, body=None, headers=None, expect=200):
        conn = http.client.HTTPSConnection("127.0.0.1", self.port, context=self.ctx, timeout=10)
        try:
            h = dict({"Content-Type": "application/json", "X-Spark": "1", "Origin": self.url}, **(headers or {}))
            conn.request("GET" if body is None else "POST", path, None if body is None else json.dumps(body), h)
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
        self.owner("approve", digits=req["digits"])
        return req["ticket"]

    def test_return(self):
        secret = secrets.token_hex(32)
        ticket = self.invite()
        claim = dict(action="claim", ticket=ticket, secret=secret, label="first")
        first = self.call("/api/phone", claim)["headers"]
        self.call("/api/phone", claim, expect=409)
        self.call("/api/phones", {"action": "list"}, first, 403)
        self.call("/api/user/token", {}, first, 403)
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

    def test_access(self):
        req = dict(action="claim", ticket=self.invite(), secret=secrets.token_hex(32), label="first")
        first = self.call("/api/phone", req)["headers"]
        other = dict(req, ticket=self.invite(), secret=secrets.token_hex(32), label="next")
        self.call("/api/phone", other, expect=409)
        pending = self.call("/api/my-phone", {"action": "status"}, first)
        self.call("/api/my-phone", dict(action="approve", digits=pending["digits"]), first)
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

    def test_invitation(self):
        self.owner("invite")
        ticket = self.call("/api/phone", {"action": "start"})["ticket"]
        self.stop(self.proc)
        self.start()
        self.call("/api/phone", dict(action="poll", ticket=ticket), expect=409)
        self.assertFalse((self.state / "users/guest").exists())


if __name__ == "__main__":
    unittest.main()
