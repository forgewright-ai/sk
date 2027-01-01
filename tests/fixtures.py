"""Host facts for tests, never imported by production code."""
import atexit
import os
import shutil
import sys
import tempfile


def init_env(root, **overrides):
    """Pin absent init markers and an absent user bus, so no case asks
    the real service manager; a case's explicit seams always win.

    On macOS a seam pointing at an absent directory selects systemd,
    so leave the seam unset unless the case explicitly asks for it.
    """
    env = {"SPARK_OS": "Darwin" if sys.platform == "darwin" else "Linux",
           "SPARK_VAR_SERVICE": os.path.join(root, "no-service"),
           "XDG_RUNTIME_DIR": os.path.join(root, "no-runtime"),
           "DBUS_SESSION_BUS_ADDRESS": "unix:path=" + os.path.join(root, "no-runtime", "bus")}
    if overrides.get("SPARK_OS", env["SPARK_OS"]) != "Darwin":
        env["SPARK_ETC_RUNIT"] = os.path.join(root, "no-runit")
    env.update(overrides)
    return env


def sk_first():
    """This tree's `sk` first on PATH: the hints give the name the machine
    has, so an installed copy, or none, would change what a case reads."""
    at = tempfile.mkdtemp(prefix="spark-sk-")
    atexit.register(shutil.rmtree, at, True)
    os.symlink(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin", "spark"),
               os.path.join(at, "sk"))
    os.environ["PATH"] = at + os.pathsep + os.environ.get("PATH", os.defpath)


def chat_readline_unavailable(platform, backend):
    """The chat input hooks support GNU readline, or Apple's libedit."""
    if backend == "no readline":
        return "Python has no readline module"
    if backend == "libedit" and platform != "darwin":
        return "the libedit input hook requires macOS TIOCSTI"
    return ""
