"""Family browsers. One independent key wrap per browser, one optional
private recovery wrap. No session, invitation or open key survives a restart.
The account verifier is the generation: a personal rotation ends them all.
"""
import json
import os
import re
import secrets
import stat
import tempfile
import threading
import time

from . import STATE_DIR, USERS_DIR, state_dir, users, vault

LIMIT = 20
LIFETIME = 600
SESSION = 12 * 60 * 60
MAX_BYTES = 32768


class Refused(Exception):
    """Public failure kind only. Never include input in a diagnostic."""


def require(condition, kind="invalid"):
    if not condition:
        raise Refused(kind)


def _hex(value, size):
    return isinstance(value, str) and len(value) == size and re.fullmatch("[a-f0-9]+", value)


def _label(value):
    require(isinstance(value, str) and 0 < len(value.strip()) <= 40 and value.isprintable())
    return value.strip()


def _read(name, generation):
    path = os.path.join(users.user_dir(name), "phones")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | vault.PRIVATE_FLAGS)
    except FileNotFoundError:
        return {}
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and info.st_nlink == 1 and not info.st_mode & 0o077, "store")
        raw = f.read(MAX_BYTES + 1)
    require(len(raw) <= MAX_BYTES, "store")
    try:
        obj = json.loads(raw)
    except (ValueError, RecursionError):
        raise Refused("store")
    require(isinstance(obj, dict) and obj.get("version") == 1, "store")
    if obj.get("account") != generation:
        return {}
    rows = obj.get("devices")
    require(isinstance(rows, dict) and len(rows) <= LIMIT + 1, "store")
    for ident, record in rows.items():
        require((ident == "card" or _hex(ident, 64)) and isinstance(record, dict)
                and isinstance(record.get("label"), str) and isinstance(record.get("key"), str), "store")
        require(type(record.get("until", 0)) is int, "store")
    return {i: row for i, row in rows.items() if not row.get("until") or row["until"] > time.time()}


def _write(directory, generation, rows):
    raw = json.dumps(dict(version=1, account=generation, devices=rows)).encode()
    require(len(raw) <= MAX_BYTES, "full")
    vault.write_private(os.path.join(directory, "phones"), raw, durable=True)


def _aad(name, generation, ident):
    return "phone-v1 %s %s %s" % (name, generation, ident)


def _add(rows, name, generation, dk, body):
    secret = body.get("secret")
    require(_hex(secret, 64))
    ident = vault.token_hash(secret)
    require(ident not in rows, "used")
    require(len(rows) - int("card" in rows) < LIMIT, "full")
    label = _label(body.get("label"))
    if body.get("temporary") is True:
        # Revocable for this session, with no way to start another one.
        rows[ident] = dict(label=label, key="", until=int(time.time()) + SESSION)
    else:
        rows[ident] = dict(label=label, key=vault.wrap_key(dk, secret, _aad(name, generation, ident)))
    return ident


def new_account(name, body):
    """Publish a complete, chat-only account in one rename. Its random
    legacy wrapping secret is discarded, never handed to the owner."""
    state_dir()
    os.makedirs(USERS_DIR, mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=STATE_DIR) as folder:
        stage = os.path.join(folder, "new")
        os.mkdir(stage, 0o700)
        os.mkdir(os.path.join(stage, "threads"), 0o700)
        token, dk = secrets.token_urlsafe(32), vault.new_key()
        generation = vault.token_hash(token)
        rows = {}
        ident = _add(rows, name, generation, dk, body)
        users.write_key(name, dk, token, directory=stage)
        _write(stage, generation, rows)
        require(not os.path.lexists(users.user_dir(name)), "expired")
        os.rename(stage, users.user_dir(name))
        vault.sync_dir(USERS_DIR)
    return dk, (generation, ident)


def active(name, marker):
    generation, ident = marker
    try:
        return users.verifier(name) == generation and ident in _read(name, generation)
    except (OSError, Refused):
        return False


def scanned(name, marker):
    """Did this browser come in with the card alone? Whoever finds a card
    can, so such a browser never replaces it, and leaves with it."""
    try:
        return _read(name, marker[0]).get(marker[1], {}).get("scanned") is True
    except (OSError, Refused):
        return False


def _drop_card(rows):
    return {i: row for i, row in rows.items() if i != "card" and not row.get("scanned")}


def _open(rows, name, generation, ident, secret):
    require(ident in rows and rows[ident]["key"], "denied")
    try:
        return vault.unwrap_line(rows[ident]["key"], secret, _aad(name, generation, ident))
    except vault.SealError:
        raise Refused("denied")


def resume(name, secret):
    require(isinstance(name, str) and users.NAME_RE.fullmatch(name) and _hex(secret, 64))
    generation = users.verifier(name)
    require(generation, "denied")
    ident = vault.token_hash(secret)
    dk = _open(_read(name, generation), name, generation, ident, secret)
    return dk, (generation, ident)


def change(name, body, *, marker=None, dk=None):
    """Callers gate owner-only list/rename/remove separately from personal
    operations. Recheck the authorizing login under the store lock."""
    from .forge import _directory_lock
    require(isinstance(name, str) and users.NAME_RE.fullmatch(name) and users.exists(name))
    directory = users.user_dir(name)
    with _directory_lock(directory):
        generation = users.verifier(name)
        require(generation, "expired")
        rows = _read(name, generation)
        if marker is not None:
            if isinstance(marker, tuple):
                require(marker[1] in rows, "expired")
                require(body.get("action") != "card" or not rows[marker[1]].get("scanned"), "card")
                marker = marker[0]
            require(generation == marker, "expired")
        action = body.get("action")
        result = {"ok": True}
        if action == "list":
            return {"card": "card" in rows,
                    "devices": [{"id": i[:24], "label": v["label"]}
                                for i, v in rows.items() if i != "card"]}
        if action == "remove" and body.get("id") == "card":
            rows = _drop_card(rows)
        elif action in ("remove", "rename"):
            ident = next((i for i in rows if i != "card" and i[:24] == body.get("id")), None)
            require(ident, "expired")
            if action == "remove":
                del rows[ident]
            else:
                rows[ident]["label"] = _label(body.get("label"))
        elif action == "card":
            card = body.get("card")
            require(dk and marker and _hex(card, 40))
            rows = _drop_card(rows)
            rows["card"] = dict(label="", key=vault.wrap_key(
                dk, card, _aad(name, generation, "card")))
        elif action in ("claim", "remember", "scan"):
            require(marker)
            if dk is None:
                card = body.get("card")
                require(_hex(card, 40), "locked")
                dk = _open(rows, name, generation, "card", card)
            ident = _add(rows, name, generation, dk, body)
            if action == "scan":
                rows[ident]["scanned"] = True
            result = dk, (generation, ident)
        else:
            raise Refused("invalid")
        _write(directory, generation, rows)
        return result


class Invitations:
    """One owner, one person, one pending browser at a time. The QR is a
    public address. Only the requesting browser receives the random ticket."""
    def __init__(self):
        self.lock = threading.Lock()
        self.clear()

    def clear(self):
        self.deadline = 0
        self.invitation = self.name = self.generation = self.ticket = self.digits = self.sponsor = ""
        self.approved = False

    def current(self):
        if self.deadline <= time.monotonic():
            self.clear()
        return bool(self.name)

    def owner(self, body):
        action = body.get("action")
        if action == "invite":
            name = body.get("name")
            require(isinstance(name, str) and users.NAME_RE.fullmatch(name))
            require(name != users.account()[0], "personal")
            require(not self.current(), "busy")
            self.invitation = secrets.token_hex(12)
            self.name = name
            self.generation = users.verifier(name)
            self.deadline = time.monotonic() + LIFETIME
        elif action in ("cancel", "approve"):
            require(self.current() and body.get("invitation") == self.invitation, "expired")
        if action == "cancel":
            self.clear()
        elif action == "approve":
            require(self.current() and self.digits and self.digits == body.get("digits")
                    and not self.approved, "expired")
            self.approved = True
        else:
            require(action in ("invite", "status"))
        if not self.current():
            return {"active": False}
        return dict(active=True, invitation=self.invitation, name=self.name, digits=self.digits, approved=self.approved)

    def personal(self, name, sid, body):
        match = self.current() and self.name == name and self.approved and self.generation
        if body.get("action") == "approve":
            require(match and sid and self.digits == body.get("digits")
                    and self.invitation == body.get("invitation"), "expired")
            self.sponsor = sid
        return {"digits": self.digits, "invitation": self.invitation} if match and not self.sponsor else {}

    def guest(self, body, session_of):
        action = body.get("action")
        if action == "return":
            name = body.get("name")
            return (name,) + resume(name, body.get("secret"))
        if action == "card":
            # the card's QR: it signs a browser in on its own, as the
            # card says. An unknown name and a wrong card look the same.
            name = body.get("name")
            require(isinstance(name, str) and users.NAME_RE.fullmatch(name) and _hex(body.get("card"), 40))
            generation = users.verifier(name)
            require(generation and name != users.account()[0], "denied")
            return (name,) + change(name, dict(body, action="scan"), marker=generation)
        require(self.current(), "expired")
        if action == "start":
            require(not self.ticket, "busy")
            self.ticket = secrets.token_urlsafe(32)
            self.digits = "%06d" % secrets.randbelow(1000000)
            return dict(ticket=self.ticket, digits=self.digits)
        require(self.ticket and self.ticket == body.get("ticket"), "expired")
        name = self.name
        require(users.verifier(name) == self.generation and name != users.account()[0], "expired")
        sponsor = session_of(self.sponsor) if self.sponsor else None
        if action == "poll":
            if not self.approved:
                return dict(approved=False)
            return dict(approved=True, name=name, locked=bool(self.generation and not sponsor))
        require(action == "claim" and self.approved, "expired")
        if self.generation:
            dk = sponsor[2] if sponsor and sponsor[:2] == ("user", name) else None
            result = change(name, body, marker=self.generation, dk=dk)
        else:
            result = new_account(name, body)
        self.clear()
        return (name,) + result
