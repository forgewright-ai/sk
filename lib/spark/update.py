# spark.update -- `spark update`: move this checkout to the newest tag (a
# release clone) or pull main (a developer clone on a branch), then
# converge -- bootstrap.sh applies whatever changed and check re-reads.
# The converge runs in a fresh exec of the NEW tree: this process was
# imported from the old one, and mixing the two ends in ImportError.
#
# A release is a signed tag: before a release clone moves, the tag's ssh
# signature is verified against the tree's own `allowed-signers` (one
# line per key, principal `spark-release`), and a tag nobody known
# signed is refused with nothing moved. Whoever can push a tag does not
# thereby run code on every install; whoever holds a key in that file does.
# The signature covers the tag object, not the ref that names it: an old
# signed release pushed again as `v99.0` verifies. So the name inside the
# object must be the ref's name, the tag must be at or ahead of HEAD
# (forward only), and the walk takes the newest tag that passes all
# three, saying which newer ones it passed over and why -- a bad tag is
# skipped, never a freeze.

import contextlib
import fcntl
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap

from . import MARK, REPO, STATE_DIR, hinted, run, say, state_dir
from . import vault, wizard
from .text import scrub
from .text import pulse as _pulse   # the fetch, the pull, the move

UPDATE_LOCK = os.path.join(STATE_DIR, "update.lock")
SIGNERS = "allowed-signers"     # at the repo root: `spark-release namespaces="git" <keytype> <base64>`

USAGE = hinted("""%s update -- get the newest sk and set it up

  sk update                the newest signed release, or main on a branch
  sk update --dry-run      preview the release and check server settings
  sk update --plain        plain lines, as in a pipe

  Ends with what is new since your version, from the changelog.
  If asked, choose local access, keep the current address or cancel.
""") % MARK


def _git(args, timeout=15):
    return run(["git", "-C", REPO] + list(args), timeout=timeout)


_USERINFO = re.compile(r"://[^/@\s]+@")    # a credential in a remote URL never reaches the terminal


def _git_said(args, timeout=15, env=None):
    """(rc, git's own last line) of `git ARGS`, for a refusal that says
    why. rc is -1 when git hangs or is missing; the line is "" then."""
    try:
        p = subprocess.run(["git", "-C", REPO] + list(args), capture_output=True, text=True,
                           errors="replace", timeout=timeout, env=env)
    except (OSError, subprocess.TimeoutExpired):
        return -1, ""
    lines = [ln.strip() for ln in p.stderr.splitlines() if ln.strip()]
    # git's own verdict is its last fatal: or error: line; the lines after
    # it are advice ("and the repository exists.")
    said = [ln for ln in lines if ln.startswith(("fatal:", "error:"))] or lines
    return p.returncode, _USERINFO.sub("://", said[-1]) if said else ""


NOT_SIGNED = "not signed by a known key"
BEHIND = "behind this checkout"


def _named(tag, repo=None):
    """"" when `tag` is an annotated tag whose object says `tag <tag>`,
    else one short reason. A lightweight tag carries no signature; an
    object named otherwise is another release under a new name."""
    repo = repo or REPO
    ref = "refs/tags/" + tag
    rc, kind = run(["git", "-C", repo, "cat-file", "-t", ref], timeout=15)
    if rc != 0 or kind.strip() != "tag":
        return NOT_SIGNED
    rc, body = run(["git", "-C", repo, "cat-file", "tag", ref], timeout=15)
    name = ""
    for line in body.splitlines():
        if not line:
            break               # the headers end at the first blank line
        if line.startswith("tag "):
            name = line[4:]
            break
    if rc == 0 and name == tag:
        return ""
    return "named %s inside" % (re.sub(r"[^A-Za-z0-9._+-]", "?", name)[:40] or "nothing")


def verified(tag, repo=None):
    """(principal, why): who signed `tag` per the tree's allowed-signers
    ("spark-release", ""), or ("", one short reason) when nobody known
    did or the object inside names another tag (_named). `git
    verify-tag` reads the ssh signature itself (git >= 2.34) and hands
    it to ssh-keygen; its verdict comes back on stderr, so this is the
    one git call here that does not go through run()."""
    repo = repo or REPO
    if not shutil.which("ssh-keygen"):
        return "", "unverifiable: no ssh-keygen here (openssh)"
    why = _named(tag, repo)
    if why:
        return "", why
    cmd = ["git", "-C", repo, "-c", "gpg.ssh.allowedSignersFile=" + os.path.join(repo, SIGNERS),
           "verify-tag", tag]
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return "", "unverifiable: git verify-tag did not run"
    m = re.search(r'^Good "git" signature for (\S+) with ', p.stdout, re.M)
    if p.returncode == 0 and m:
        return m.group(1), ""
    _, v = run(["git", "--version"])
    m = re.search(r"(\d+)\.(\d+)", v)
    if m and (int(m.group(1)), int(m.group(2))) < (2, 34):
        return "", "unverifiable by git %s.%s: an ssh signature needs git >= 2.34" % m.groups()
    return "", NOT_SIGNED


def here(repo=None):
    """The release tag HEAD sits on: the newest v* tag at HEAD whose
    object names it, else what `git describe --exact-match` says (a
    lightweight tag, put there by hand), else ""."""
    repo = repo or REPO
    rc, out = run(["git", "-C", repo, "tag", "--points-at", "HEAD", "-l", "v[0-9]*",
                   "--sort=-v:refname"], timeout=15)
    for t in out.split() if rc == 0 else []:
        if not _named(t, repo):
            return t
    rc, out = run(["git", "-C", repo, "describe", "--tags", "--exact-match"], timeout=15)
    return out.strip() if rc == 0 else ""


def pick(tags, repo=None, forward=True):
    """(tag, principal, skipped): the first of `tags` (newest first) that
    is a release to land on -- named as its object says, at or ahead of
    HEAD when `forward` (an update; a fresh clone has nothing to be
    ahead of), signed by a known key -- and [(tag, why)] for each one
    passed over on the way. ("", "", skipped) when none passes. An
    unverifiable signature (no ssh-keygen, an old git) ends the walk:
    no other tag would fare better."""
    repo = repo or REPO
    skipped = []
    for t in tags:
        why = _named(t, repo)
        if not why and forward:
            rc, _ = run(["git", "-C", repo, "merge-base", "--is-ancestor", "HEAD", t], timeout=15)
            why = "" if rc == 0 else BEHIND
        who = ""
        if not why:
            who, why = verified(t, repo)
        if who:
            return t, who, skipped
        skipped.append((t, why))
        if why.startswith("unverifiable"):
            break
    return "", "", skipped


def skipped_line(skipped):
    """The tags a walk passed over, each with its reason, three at most."""
    shown = ", ".join("%s (%s)" % tw for tw in skipped[:3])
    more = len(skipped) - 3
    return shown + (" and %d more" % more if more > 0 else "")


def _style(code, s):
    """`s` in an SGR code at a terminal, plain in a pipe or with NO_COLOR."""
    if not wizard.drawn() or os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb":
        return s
    return "\033[%sm%s\033[0m" % (code, s)


def _row(word, name, text):
    """One step: a line for the eye at a terminal, bootstrap's shape in a pipe."""
    if wizard.drawn():
        mark = _style("33", "! ") if word == "todo" else _style("32", word)
        say("  %s  %s%s" % (mark, name.capitalize().ljust(19), text))
    else:
        say("%-6s %-12s %s" % (word, name, text))


def _bar(name, downloads=()):
    """The step's line moving at a terminal while it runs, gone after: its
    row takes the place. Elsewhere today's pulse."""
    if not wizard.able():
        return _pulse()
    return wizard.moving(name, downloads)


NEWS_MAX = 10


def _notes(rev, repo=None):
    """[(version, [change])] of the changelog at `rev`, newest first; []
    when git has none. It moved out of docs/ after v1.134."""
    for path in ("CHANGELOG.md", "docs/CHANGELOG.md"):
        rc, text = run(["git", "-C", repo or REPO, "show", "%s:%s" % (rev, path)], timeout=15)
        if rc == 0:
            break
    else:
        return []
    found, item = [], None
    for line in text.splitlines():
        if line.startswith("## "):
            found.append((_plain(line[3:]).lstrip("v"), []))
            item = None
        elif found and line.startswith("- "):
            item = found[-1][1]
            item.append(line[2:])
        elif item and line.startswith("  "):
            item[-1] += " " + line
        else:
            item = None
    return [(v, [_change(c) for c in changes]) for v, changes in found]


def _plain(text):
    """`text` on one line, without a terminal code or a control character,
    in letters the output can write."""
    enc = sys.stdout.encoding or "utf-8"
    return " ".join(scrub(text, " ").split()).encode(enc, "replace").decode(enc)


def _change(text):
    """One change on one line: no severity mark, no issue number."""
    text = re.sub(r"\s*\(#\d+(?:, #\d+)*\)$", "", re.sub(r"^S\d: ", "", _plain(text)))
    if text[-1:].isalnum():
        text += "."
    return text[:1].upper() + text[1:]


def _news(old, new, repo=None):
    """The list of what is new; it never fails an update."""
    try:
        _list(old, new, repo)
    except Exception:       # noqa: BLE001 -- the release is in place by now
        pass


def _list(old, new, repo):
    """What is new at `new` for someone at `old`: the versions the older
    changelog does not have, NEWS_MAX changes at most."""
    had = {v for v, _ in _notes(old, repo)}
    if not had:
        return
    fresh = [(v, c) for v, changes in _notes(new, repo) if v not in had for c in changes]
    if not fresh:
        return
    tty, last = wizard.drawn(), ""
    if tty:
        say("\n  " + _style("1", "What's new"))
    for v, change in fresh[:NEWS_MAX]:
        if not tty:
            _row("new", v, change)
            continue
        if v != last:
            say("\n  " + _style("1;33", v))
            last = v
        width = max(20, min(74, shutil.get_terminal_size((80, 24)).columns - 2))
        say(textwrap.fill(change, width, initial_indent="  - ", subsequent_indent="    ",
                          break_long_words=False, break_on_hyphens=False))
    more = len(fresh) - NEWS_MAX
    if more > 0:
        text = "%d more in %s" % (more, os.path.join(REPO, "CHANGELOG.md"))
        say("\n  " + text) if tty else _row("note", "changelog", text)
    if tty:
        say()


def _checked():
    """The check's verdict in one row; its snapshot is the fresh one."""
    from . import check
    if os.environ.get("SPARK_NO_REFRESH"):
        return
    try:
        with _bar("check"):
            p = subprocess.run([sys.executable, os.path.join(REPO, "bin", "spark"), "check", "--porcelain", "--fresh"],
                               stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        p = None
    rows = [ln.split("\t") for ln in p.stdout.splitlines()] if p else []
    rows = [r for r in rows if len(r) > 2]
    if not rows:
        _row("todo", "check", hinted("did not finish -- sk check"))
        return
    n = sum(1 for r in rows if r[1] in check.NEEDS_YOU)
    if n:
        _row("todo", "check", hinted("%d thing%s to look at -- sk check") % (n, "" if n == 1 else "s"))
    else:
        _row("ok", "check", "all is well")


def _door():
    """The suggestion to awaken, once ever (setup.door marks it offered)."""
    try:
        from . import setup
        setup.door(once=True)
    except Exception:       # noqa: BLE001 -- a suggestion is never a reason to fail
        pass


def _notice():
    """The notice, once ever on a machine installed before it: the three
    lines, no question, a terminal or not (setup.notice marks it shown)."""
    try:
        from . import setup
        setup.notice()
    except Exception:       # noqa: BLE001 -- the notice is never a reason to fail
        pass


def _voice_pins(cfg):
    """The voice follows its pins: with it on or clear, a part whose pin
    changed (its sha file differs) is fetched again, the old one removed
    (voice._fetch_said: the size said first). A failure is said, never
    the update's."""
    try:
        from . import voice
        if voice.mode(cfg) != "off" and voice.missing() and not os.environ.get("SPARK_NO_APPLY"):
            voice._fetch_said(cfg)
    except Exception:       # noqa: BLE001 -- the voice never fails an update
        pass


def _preflight(dry):
    """Before checkout on new updaters, before bootstrap on old ones.
    Never take a network decision from a pipe, a default or a model."""
    from . import SPARK_ENV, config, engine, lifecycle, site
    if os.environ.get("SPARK_NO_APPLY"):
        return
    try:
        lifecycle.activation(False, updating=True)
        if dry:
            cfg = config.load()
            if not (cfg.client or cfg.base_url) and engine.own_pids(cfg):
                host = cfg.own("SPARK_SERVE_HOST", "127.0.0.1")
                if engine.bound_host(cfg) != host:
                    say(hinted("! running engine differs from spark.env -- sk update"))
    except lifecycle.AddressChoice as choice:
        if dry or not (sys.stdin.isatty() and sys.stdout.isatty()):
            raise
        snapshot = site._config_lines(SPARK_ENV, "spark.env")
        cfg = config.load()
        if cfg.own("SPARK_SERVE_HOST"):
            raise ValueError(hinted("settings changed -- retry sk update"))
        old = choice.host if choice.host and engine.bound_host(cfg) == choice.host else ""
        options = "local (127.0.0.1)"
        if old:
            options += ", keep %s (network)" % old
        try:
            answer = input("engine access -- %s or cancel [cancel]? " % options).strip().lower()
        except (EOFError, KeyboardInterrupt):
            answer = ""
        if answer == "local":
            host = "127.0.0.1"
        elif answer == "keep" and old and engine.bound_host(cfg) == old:
            host = old
        else:
            raise ValueError(hinted("address unchanged -- run sk update to choose again")) from None
        site.set_keys(_file=SPARK_ENV, _quiet=True, _expected=snapshot[0] if snapshot else "",
                      SPARK_SERVE_HOST=host)


def _pending():
    from . import version
    say("! sk %s installed, setup pending -- services may still be running"
        % version.version())
    return 1


def _converge(moved):
    """bootstrap.sh over the tree, under the step's moving line: sudo is
    asked before it, a download fills it. A plain terminal is bootstrap's
    own (a sudo prompt, curl's bar); captured, the pulse shows the wait.
    After a move the setup row stands for what went well."""
    from . import config, progress, setup, site
    if wizard.able() and not os.environ.get("SPARK_NO_APPLY"):
        said = io.StringIO()
        with tempfile.TemporaryDirectory(prefix="spark-update-") as tmp:
            try:
                with _bar("setup"):
                    plan = setup._plan()
                setup._sudo(plan, False, every=True)
                downloads = progress.planned(config.load(), plan, tmp)
            except (setup.Abort, ValueError) as exc:
                say("! %s" % exc)
                return 1
            rc = 1
            try:
                with _bar("setup", downloads), contextlib.redirect_stdout(said):
                    rc = site.apply((), setup_tmp=tmp, updating=True)
            finally:
                for line in said.getvalue().splitlines():
                    if rc or not moved or line.strip() and not re.match(r"ok |\d+ changed$|Nothing to do$", line):
                        say(line)
            return rc
    if sys.stdout.isatty():
        return site.apply((), stream=True, updating=True)
    with _pulse():
        return site.apply((), stream=True, updating=True)


def _ready(cfg, unit):
    """An accepted restart need not produce a running or answering service."""
    import time
    from . import engine, forge_url, wire
    deadline = time.monotonic() + (180 if unit == "serve" else 30)
    while time.monotonic() < deadline:
        state = engine.unit_state(cfg, unit)[0]
        if state == "down" and engine.init_shape() == "systemd":
            break
        if state == "run":
            if unit == "check":
                return True
            if unit == "serve":
                host = cfg.own("SPARK_SERVE_HOST", "127.0.0.1")
                url = "http://%s:%d" % (host, cfg.port)
                if wire.serve_url() == url and engine.bound_host(cfg) == host and wire.health(url) == "ok":
                    from . import site
                    key = wire._read_file(cfg.local_token_file)
                    anonymous = site._key_status(host, cfg.port, None)
                    if anonymous == 200:
                        raise ValueError("engine accepts requests without an API key")
                    if anonymous not in (401, 403) or not key or engine.bound_host(cfg) != host:
                        raise ValueError("cannot verify engine authentication")
                    status = site._key_status(host, cfg.port, key)
                    if status in (401, 403):
                        raise ValueError("engine rejected the local API key")
                    if status != 200:
                        raise ValueError("cannot verify engine authentication")
                    return True
            else:
                from . import version
                url = forge_url()
                health = wire.forge_health(url) if url else None
                if isinstance(health, dict) and health.get("version") == version.version():
                    return True
        time.sleep(1)
    return False


def _restart_units(cfg, *, restart=True, expected=(), states=None, stale_page=False):
    """Check or restart each loaded unit on this tree: the engine, the page,
    and on runit spark-check too (runit has no timer: that loop holds the
    old tree and its environment until runsv restarts it)."""
    from . import engine, wire
    if cfg.client or cfg.base_url:
        return 0
    failed = False
    units = ["serve", "forge"] + (["check"] if engine.init_shape() == "runit" else [])
    verify = not os.environ.get("SPARK_NO_APPLY")
    for unit in units:
        if (unit == "serve" and (cfg.service != "auto" or cfg.model_choice == "none")) or (
                unit == "forge" and (cfg.model_choice == "none" or cfg.forge == "off")):
            if verify and unit == "serve" and engine.own_pids(cfg):
                say(hinted("! engine still running -- sk serve"))
                return 1
            continue
        loaded = engine.service_state(cfg, unit) == "loaded"
        name = engine.unit_name(unit)
        if states and name in states:
            # A boot schedule does not authorize starting a stopped unit.
            _, state = states[name]
            if state not in ("active", "inactive"):
                raise ValueError(hinted("%s is %s -- run sk check services") % (name, state))
            loaded = state == "active"
        if unit == "forge" and stale_page and not loaded and unit not in expected:
            say("%s update -- older version running -- restart the page with its original command" % MARK)
        bounce = restart
        if unit == "serve" and verify and (engine.unit_state(cfg, unit)[0] == "run" or engine.own_pids(cfg)):
            host = cfg.own("SPARK_SERVE_HOST", "127.0.0.1")
            url = "http://%s:%d" % (host, cfg.port)
            changed = wire.serve_url() != url or engine.bound_host(cfg) != host
            bounce = bounce or changed
            if not loaded and changed:
                say(hinted("! engine address differs -- sk serve"))
                return 1
        if not loaded:
            if unit in expected:
                say(hinted("! cannot confirm %s service -- sk check services") % unit)
                return 1
            continue
        if bounce and not engine.kickstart(cfg, unit, restart=True, only_running=True):
            failed = True
            continue
        if verify:
            try:
                with _pulse(words="loading" if unit == "serve" else ""):
                    ready = _ready(cfg, unit)
            except ValueError as exc:
                say("! %s" % exc)
                failed = True
                continue
            if not ready:
                say(hinted("! cannot verify %s -- sk check %s") % (unit, "services" if unit == "check" else unit))
                failed = True
                continue
        if bounce:
            say("* the %s restarted" % {"serve": "engine", "forge": "page"}.get(unit, unit))
    return int(failed)


def _page_is_stale():
    """True when the page's server here answers /api/health with a version
    other than this tree's; False when it matches, or nothing answers."""
    from . import forge_url, version, wire
    url = forge_url()
    h = wire.forge_health(url) if url else None
    return isinstance(h, dict) and bool(h.get("version")) and h.get("version") != version.version()


def _lock():
    """Take the update lock, or None when another update holds it. The
    lock covers the half that cannot be run twice -- the fetch and the
    move -- and is dropped before the converge exec: two bootstraps at
    once are idempotent, two checkouts of the same tree are not."""
    state_dir()
    fd = vault.open_private(UPDATE_LOCK, os.O_WRONLY | os.O_CREAT)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return None
    return fd


def _finish(moved):
    from . import check, config, engine, lifecycle
    try:
        if moved:
            _preflight(False)
        cfg = config.load()
        expected = set()
        if not (cfg.client or cfg.base_url or os.environ.get("SPARK_NO_APPLY")):
            for unit in ("serve", "forge"):
                if engine.unit_state(cfg, unit)[0] == "run":
                    expected.add(unit)
        if _converge(moved):
            return _pending()
        cfg = config.load()
        _voice_pins(cfg)
        if moved:
            try:
                from . import look
                look.fresh(cfg)
            except Exception:       # noqa: BLE001 -- derived state, rebuilt at the next look
                pass
        _notice()
        states = None
        if not (cfg.client or cfg.base_url or os.environ.get("SPARK_NO_APPLY")):
            states = lifecycle.check_units(applying=True)
        stale = not moved and not (cfg.client or cfg.base_url) and _page_is_stale()
        # The page can be this process's parent, so restart it last.
        if _restart_units(cfg, restart=moved or stale, expected=expected, states=states, stale_page=stale):
            return _pending()
    except SystemExit as exc:
        # Settings errors from die() already have a diagnostic and exit code.
        if moved and exc.code:
            _pending()
        raise
    except (ValueError, OSError) as exc:
        say("! %s" % (exc if isinstance(exc, ValueError) else "cannot read service settings"))
        return _pending()
    if moved:
        if not os.environ.get("SPARK_NO_APPLY"):
            _row("ok", "setup", "applied")
            _checked()
        _door()
        # the move was HEAD's last step, so its reflog knows the version
        # before it, whichever version's updater made the move
        _news("HEAD@{1}", "HEAD")
        return 0
    if not os.environ.get("SPARK_NO_APPLY"):
        check.refresh()
    _door()
    return 0


def cmd_update(args):
    if list(args) == ["--converge"]:
        return _finish(True)
    dry = False
    for a in args:
        if a in ("-h", "--help"):
            say(USAGE.rstrip())
            return 0
        if a == "--dry-run":
            dry = True
            continue
        if a == "--plain":
            os.environ["SPARK_PLAIN"] = "1"
            continue
        say(hinted("%s update -- no word %s; sk update -h lists them") % (MARK, a))
        return 2
    lock = None if dry else _lock()
    if not dry and lock is None:
        say(hinted("%s update -- another sk update is running") % MARK)
        return 2

    rc, out = _git(["--no-optional-locks", "status", "--porcelain"])
    if rc != 0:
        say("%s update -- not a git checkout: %s" % (MARK, REPO))
        return 1
    if out.strip():
        say("%s update -- the clone is dirty: commit or stash first (git -C %s status)" % (MARK, REPO))
        return 1

    try:
        _preflight(dry)
    except (ValueError, OSError) as exc:
        say("! %s" % (exc if isinstance(exc, ValueError) else "cannot read service settings"))
        return 1

    if dry:
        # Preview signatures and ancestry without publishing tags, tracking
        # refs or FETCH_HEAD. Borrow the installed objects and trust file.
        try:
            with tempfile.TemporaryDirectory(prefix="spark-preview-") as repo:
                rc, url = _git(["remote", "get-url", "origin"])
                if rc or _git(["clone", "-q", "--bare", "--shared", ".", repo])[0]:
                    say("! cannot preview this checkout -- check git remote -v")
                    return 1
                if os.path.isfile(os.path.join(REPO, SIGNERS)):
                    shutil.copyfile(os.path.join(REPO, SIGNERS), os.path.join(repo, SIGNERS))
                return _release(repo, None, url.strip())
        except OSError:
            say("! cannot create a temporary checkout for the preview")
            return 1
    return _release(REPO, lock)


def _release(repo, lock, origin=None):
    dry = origin is not None
    moved = False
    with _bar("release"):
        if dry:
            # Keep credentials out of argv. A relative origin is relative
            # to the installed checkout, even for this temporary fetch.
            # An install holds no old file contents (get's blob:none), and a
            # small fetch can build on one: promisor lets git ask for it.
            rc, why = _git_said(["--git-dir", repo, "--config-env=remote.preview.url=SPARK_PREVIEW_URL",
                                "-c", "remote.preview.promisor=true",
                                "fetch", "-q", "--tags", "preview", "+refs/heads/*:refs/remotes/origin/*"],
                               timeout=30, env=dict(os.environ, SPARK_PREVIEW_URL=origin))
        else:
            rc, why = _git_said(["fetch", "-q", "--tags", "origin"], timeout=30)
    if rc != 0:
        say("%s update -- could not reach origin (git fetch failed)" % MARK)
        say("  " + (why or "git fetch did not finish in 30 seconds"))
        return 1
    # a fetched tag can land on the sha already cached: drop the version
    # cache so `spark ver` says the release, not <old>+N (the box said
    # 1.2+29 at the very commit v1.3 pointed to)
    if not dry:
        try:
            os.unlink(os.path.join(STATE_DIR, "version"))
        except OSError:
            pass

    rc, _ = _git(["symbolic-ref", "-q", "HEAD"])
    if rc == 0:
        rc, upstream = _git(["rev-parse", "--symbolic-full-name", "@{upstream}"])
        if rc != 0:
            say("%s update -- no upstream: git -C %s branch --set-upstream-to=origin/<branch>" % (MARK, REPO))
            return 1
        _, branch = _git(["symbolic-ref", "--short", "HEAD"])
        branch = branch.strip()
        rc, out = _git(["-C", repo, "rev-list", "--count", "HEAD.." + upstream.strip()])
        if rc or not out.strip().isdigit():
            say("! cannot compare the upstream branch")
            return 1
        n = int(out.strip())
        if n == 0:
            say("%s update -- up to date" % MARK)
        elif dry:
            say("%s update -- would pull %s: %d new commit%s" % (MARK, branch, n, "" if n == 1 else "s"))
            _news("HEAD", upstream.strip(), repo)
        else:
            with _pulse():
                rc, _ = _git(["pull", "-q", "--ff-only"])
            if rc != 0:
                say("%s update -- git pull failed: git -C %s status" % (MARK, REPO))
                return 1
            say("%s update -- %s: %d new commit%s" % (MARK, branch, n, "" if n == 1 else "s"))
            moved = True
    else:
        cur = here()
        rc, tags = _git(["-C", repo, "tag", "-l", "v[0-9]*", "--sort=-v:refname"])
        tags = tags.split() if rc == 0 else []
        if not tags:
            say("%s update -- no release found: git -C %s checkout main" % (MARK, REPO))
            return 1
        # the name, the direction and the signature, --dry-run or not: a
        # tag that fails one moves nothing and the walk goes on to the
        # next newest, so a bad tag is skipped, never a freeze; a dry run
        # says the same
        newest, _who, skipped = pick(tags, repo)
        if skipped and skipped[-1][1].startswith("unverifiable"):
            say("%s update -- %s is %s: refused" % ((MARK,) + skipped[-1]))
            return 1
        if skipped:
            say("! skipped %s" % skipped_line(skipped))
        if not newest:
            say("%s update -- no signed release ahead of this checkout: it stays at %s"
                % (MARK, cur or "an untagged commit"))
            return 1
        _, at = _git(["rev-parse", "HEAD"])
        _, there = _git(["-C", repo, "rev-parse", newest + "^{commit}"])
        if at.strip() == there.strip():
            say("sk %s is the newest release." % newest[1:])
        else:
            was = cur[1:] if cur else "an untagged commit"
            if wizard.drawn():
                say("\n  %s  %s > %s\n" % (_style("1", "Updating sk"), was, newest[1:]))
            signed = "signature verified" + ("" if wizard.drawn() else "; was " + was)
            if dry:
                _row("would", "release", "%s, %s" % (newest[1:], signed))
                _news(at.strip(), newest, repo)
            else:
                with _bar("release"):
                    rc, _ = _git(["checkout", "-q", "--detach", newest])
                if rc != 0:
                    say("%s update -- could not move to %s (git checkout failed)" % (MARK, newest))
                    return 1
                _row("ok", "release", "%s, %s" % (newest[1:], signed))
                moved = True

    if dry:
        return 0
    # the move is done: the converge is idempotent, and holding a lock
    # across an exec only leaks it into bootstrap's own children
    os.close(lock)
    if moved:
        os.execv(sys.executable, [sys.executable, os.path.join(REPO, "bin", "spark"),
                                  "update", "--converge"])
    return _finish(False)
