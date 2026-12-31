# spark.version -- the version, straight from git: no constant to keep in
# sync with the tag. "1.0" exactly at a tag, "1.0+3" three commits past it,
# "0+<sha7>" with no tag reachable (a shallow clone), "dev" with no git at
# all. Cached in STATE_DIR/version, keyed to the sha HEAD resolves to (two
# file reads, no subprocess), so an unchanged HEAD never runs `git describe`
# again -- version() is called only by `spark ver`, `spark check` and
# `spark forge`; nothing on the `spark line` path touches it.

import json
import os
import re

from . import REPO, STATE_DIR, run, state_dir
from . import bounded, vault


def _git_dir():
    """REPO's .git: a directory in a plain checkout, or the file a linked
    worktree leaves behind (`gitdir: <path>`) -- read either way."""
    p = os.path.join(REPO, ".git")
    if os.path.isdir(p):
        return p
    try:
        with open(p, encoding="utf-8") as f:
            line = f.read().strip()
    except OSError:
        return p
    if line.startswith("gitdir:"):
        gd = line[len("gitdir:"):].strip()
        return gd if os.path.isabs(gd) else os.path.normpath(os.path.join(REPO, gd))
    return p


def _common_dir(git_dir):
    """The shared repo dir (refs, packed-refs): git_dir itself, or the one a
    worktree's private gitdir points back to via `commondir`."""
    try:
        with open(os.path.join(git_dir, "commondir"), encoding="utf-8") as f:
            cd = f.read().strip()
    except OSError:
        return git_dir
    return cd if os.path.isabs(cd) else os.path.normpath(os.path.join(git_dir, cd))


def _head_sha():
    """The sha HEAD resolves to: read .git/HEAD; a ref (the normal case)
    names a file under refs/ or, once git has packed it, a line in
    packed-refs. "" when this is not a git checkout at all (a tarball)."""
    git_dir = _git_dir()
    try:
        with open(os.path.join(git_dir, "HEAD"), encoding="utf-8") as f:
            head = f.read().strip()
    except OSError:
        return ""
    if not head.startswith("ref:"):
        return head          # detached: HEAD holds the sha directly
    ref = head[4:].strip()
    common = _common_dir(git_dir)
    for base in (git_dir, common):
        try:
            with open(os.path.join(base, ref), encoding="utf-8") as f:
                return f.read().strip()
        except OSError:
            pass
    try:
        with open(os.path.join(common, "packed-refs"), encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line.endswith(" " + ref):
                    return line.split()[0]
    except OSError:
        pass
    return ""


def _describe(sha):
    """One `git describe`, and the only git subprocess version() ever runs
    (2 s timeout, never blocks). It stays one call because tags here are
    annotated: peeling a tag object down to the commit it names, and
    counting commits back to the nearest reachable one, is exactly what
    `git describe` already does; walking that by hand without git is not
    simple, so one bounded subprocess buys it instead."""
    rc, out = run(["git", "-C", REPO, "describe", "--tags", "--abbrev=7"], timeout=2)
    if rc == -1:
        return "dev"
    out = out.strip()
    if rc != 0 or not out:
        return "0+" + sha[:7]
    if out.startswith("v"):
        out = out[1:]
    # a release is X.Y, a patch of it X.Y.Z (docs/REFERENCE.md, Releasing)
    m = re.match(r"^(\d+\.\d+(?:\.\d+)?)-(\d+)-g[0-9a-f]+$", out)
    if m:
        return "%s+%s" % (m.group(1), m.group(2))
    if re.match(r"^\d+\.\d+(?:\.\d+)?$", out):
        return out
    return "0+" + sha[:7]


def newest():
    """The newest release tag this checkout knows, "X.Y" or "X.Y.Z": the
    v* names under refs/tags and in packed-refs (two reads, no
    subprocess), "" with none. The check's git row fetches them; the
    page's header says `newest vX.Y` when it is newer than version()."""
    common = _common_dir(_git_dir())
    names = set()
    try:
        names.update(os.listdir(os.path.join(common, "refs", "tags")))
    except OSError:
        pass
    try:
        with open(os.path.join(common, "packed-refs"), encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                if len(parts) == 2 and parts[1].startswith("refs/tags/"):
                    names.add(parts[1][len("refs/tags/"):])
    except OSError:
        pass
    best = None
    for n in names:
        m = re.match(r"^v(\d+)\.(\d+)(?:\.(\d+))?$", n)
        if m:
            t = (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
            best = t if best is None or t > best else best
    if best is None:
        return ""
    return "%d.%d" % best[:2] + (".%d" % best[2] if best[2] else "")


def version():
    """The version string, cached by sha so an unchanged checkout never pays
    for `git describe` twice. Never raises: any failure yields the best
    fallback for what could be read."""
    sha = _head_sha()
    if not sha:
        return "dev"          # no checkout, or a branch with no commit yet
    path = os.path.join(STATE_DIR, "version")
    try:
        cached = bounded.cached_object(path)
        if isinstance(cached, dict) and cached.get("sha") == sha and isinstance(cached.get("v"), str) and cached["v"]:
            return cached["v"]
    except (OSError, ValueError, KeyError):
        pass
    v = _describe(sha)
    try:
        state_dir()
        vault.write_private(path, json.dumps({"sha": sha, "v": v}).encode())
    except OSError:
        pass
    return v


def source_url(v, configured="", repo=REPO):
    """Public link for the loaded server. Resolve once at startup, offline.
    A packager may specify its own complete source, including build scripts.
    Never fall back to an upstream claim for an invalid operator setting."""
    if configured:
        from urllib.parse import urlsplit
        if len(configured) > 2048 or not re.fullmatch(
                r"https://[a-zA-Z0-9.-]+(?::[0-9]{1,5})?/[a-zA-Z0-9._~+/-]+", configured):
            return ""
        try:
            target = urlsplit(configured)
            if target.port == 0 or not target.hostname.strip(".") or any(
                    part in (".", "..") for part in target.path.split("/")):
                return ""
        except ValueError:
            return ""
        return configured
    if not re.fullmatch(r"[0-9]+\.[0-9]+(?:\.[0-9]+)?", v):
        return ""
    from . import update

    def git(*args):
        rc, text = run(["git", "--no-replace-objects", "--no-optional-locks", "-C", repo,
                        "-c", "core.fsmonitor=false", *args], timeout=2,
                       env=dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL=""))
        return text.rstrip("\n") if rc == 0 else None

    origin = git("config", "--get", "remote.origin.url")
    for upstream in ("github.com/forgewright-ai/spark", "github.com/forgewright-ai/sk"):
        if origin in ("https://" + upstream, "https://" + upstream + ".git",
                      "git@" + upstream.replace("/", ":", 1) + ".git"):
            break
    else:
        return ""
    tag = "v" + v
    sha = git("rev-parse", "--verify", "refs/tags/" + tag + "^{commit}")
    if not sha or sha != git("rev-parse", "--verify", "HEAD") or git("replace", "-l") != "":
        return ""
    # Exclude sparse and assume-unchanged checkouts where status may
    # overlook local edits. A lightweight or unsigned tag cannot qualify.
    tracked = git("ls-files", "-v", "-z")
    if (not tracked or any(not path.startswith("H ") for path in tracked.split("\0") if path)
            or git("status", "--porcelain", "--untracked-files=normal") != ""
            or update.verified(tag, repo)[0] != "spark-release"):
        return ""
    return "https://github.com/forgewright-ai/sk/tree/" + sha      # an older origin redirects there
