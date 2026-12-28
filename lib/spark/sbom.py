# spark.sbom -- what the tree depends on, as one CycloneDX 1.5 JSON
# document (`spark ver --sbom`; the release carries it as sbom.cdx.json).
# Built from the tree's own data files, never from a network or a live
# machine: the llama.cpp engine per flavour from engine.env, the voice's
# pins from voice.env (the sherpa-onnx runtime per flavour, its three
# models), every model row config.model_tables() holds (the repo's list
# and yours), the bundled works, the archive contents and the
# packages every distro/<id>.env names, the python floor, and the GitHub
# Actions the workflows pin by sha. The order is fixed, so two runs of
# the same tree differ only in the timestamp -- tests/smoke.py holds it
# to that, and tests/docs_test.py to the model set and the flavours.

import hashlib
import json
import os
import re
import time

from . import REPO, config, packages, version
from .engine import FLAVOURS

PYTHON_FLOOR = ">=3.9"        # stdlib >= 3.9: Apple's /usr/bin/python3 is the floor
LLAMA_REPO = "ggml-org/llama.cpp"
_USES = re.compile(r"^\s*-?\s*uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)(?:/[A-Za-z0-9_./-]+)?@([0-9a-f]{40})\b", re.M)


def _prop(name, value):
    return {"name": name, "value": str(value)}


def _engine(repo):
    """One library component per pinned flavour: the release the tree
    pins, its tarball's sha256, the flavour as a property."""
    pins = config.parse_env(os.path.join(repo, "engine.env"))
    pin = pins.get("LLAMA_VERSION", "")
    out = []
    for name, key in sorted(FLAVOURS.values()):
        sha = pins.get(key, "")
        if not pin or not sha:
            continue            # not pinned yet: the engine step skips it too
        out.append({"type": "library", "name": "llama.cpp", "version": pin,
                    "purl": "pkg:github/%s@%s" % (LLAMA_REPO, pin),
                    "hashes": [{"alg": "SHA-256", "content": sha}],
                    "properties": [_prop("spark:flavour", name)]})
    return out


VOICE_REPO = "k2-fsa/sherpa-onnx"
# voice.env's model rows: the key, the component's name
VOICE_MODELS = (("VOICE_MOUTH", "Kokoro-82M v1.0"), ("VOICE_EARS", "Whisper base"),
                ("VOICE_VAD", "Silero VAD"))


def _license(text):
    words = (text or "").split()
    lic = {"name": words[0] if words else "unknown"}
    if len(words) > 1:
        lic["url"] = words[1]
    return [{"license": lic}]


def _voice(repo):
    """The voice's pins: one library component per sherpa-onnx flavour
    (the release, the tarball's sha256, the flavour as a property), then
    one machine-learning-model component per model row, each with its
    sha256, its license and its download URL."""
    try:
        pins = config.parse_env(os.path.join(repo, "voice.env"))
    except SystemExit:
        return []
    pin = pins.get("VOICE_RUNTIME_VERSION", "")
    out = []
    for key in sorted(k for k in pins if k.startswith("VOICE_RUNTIME_")
                      and k not in ("VOICE_RUNTIME_LICENSE", "VOICE_RUNTIME_VERSION")):
        words = pins[key].split()
        if not pin or len(words) != 3:
            continue
        out.append({"type": "library", "name": "sherpa-onnx", "version": pin,
                    "purl": "pkg:github/%s@%s" % (VOICE_REPO, pin),
                    "hashes": [{"alg": "SHA-256", "content": words[2]}],
                    "licenses": _license(pins.get("VOICE_RUNTIME_LICENSE")),
                    "externalReferences": [{"type": "distribution", "url": words[0]}],
                    "properties": [_prop("spark:flavour", key[len("VOICE_RUNTIME_"):].lower().replace("_", "-"))]})
    for key, name in VOICE_MODELS:
        words = pins.get(key, "").split()
        if len(words) != 3:
            continue
        out.append({"type": "machine-learning-model", "name": name, "version": words[2][:12],
                    "hashes": [{"alg": "SHA-256", "content": words[2]}],
                    "licenses": _license(pins.get(key + "_LICENSE")),
                    "externalReferences": [{"type": "distribution", "url": words[0]}],
                    "properties": [_prop("spark:bytes", words[1])]})
    return out


def _models(repo):
    """One data component per model row, in the table's order: the sha256
    the download is verified against (its first 12 as the version), the
    license as models.env states it, the download URL, the RAM it takes."""
    out = []
    for name, _file, url, _bytes, sha, ram_gb, source, _tested, license_, _note, _ground in config.model_tables(repo):
        words = license_.split()
        lic = {"name": words[0]}
        if len(words) > 1:
            lic["url"] = words[1]
        out.append({"type": "data", "name": name, "version": sha[:12],
                    "hashes": [{"alg": "SHA-256", "content": sha}],
                    "licenses": [{"license": lic}],
                    "externalReferences": [{"type": "distribution", "url": url}],
                    "properties": [_prop("spark:ram_gb", "%g" % ram_gb)]})
        if source == "user":
            # Keep the operator's declaration even for a known artifact.
            out[-1]["properties"].append(_prop("spark:declared", words[0]))
    return out


def _distro(repo):
    """One library component per package a family installs, family by
    family (the file's name), in the group order the file lists them."""
    out = []
    ddir = os.path.join(repo, "distro")
    for fname in sorted(os.listdir(ddir)):
        if not fname.endswith(".env"):
            continue
        family = fname[:-4]
        table = config.parse_env(os.path.join(ddir, fname))
        for group in packages.GROUPS:
            for name in table.get(group, "").split():
                out.append({"type": "library", "name": name,
                            "properties": [_prop("spark:family", family)]})
    return out


_IMAGE = re.compile(r"^\s*(?:container|image):\s+([a-z0-9./-]+):([\w.-]+)(?:@sha256:([a-f0-9]{64}))?\s*(?:#|$)", re.M)


def _actions(repo):
    """The GitHub Actions the workflows pin by sha, each once."""
    seen, images = set(), set()
    wdir = os.path.join(repo, ".github", "workflows")
    try:
        names = sorted(os.listdir(wdir))
    except OSError:
        names = []
    for fname in names:
        if fname.endswith((".yml", ".yaml")):
            with open(os.path.join(wdir, fname), encoding="utf-8") as f:
                text = f.read()
                seen.update(_USES.findall(text))
                images.update(_IMAGE.findall(text))
    return [{"type": "library", "name": name, "version": sha,
             "purl": "pkg:github/%s@%s" % (name, sha)}
            for name, sha in sorted(seen)] + [
        {"type": "container", "name": name, "version": tag, **(_hash(sha) if sha else {})}
        for name, tag, sha in sorted(images)]


def _hash(digest):
    return {"hashes": [{"alg": "SHA-256", "content": digest}]}


def _terms(item, delivery, evidence):
    # NOASSERTION is a status, never an SPDX license identifier.
    term = evidence.get("license", "NOASSERTION")
    item["licenses"] = [{"license": {"name" if term == "NOASSERTION" else "id": term}}]
    props = item.setdefault("properties", [])
    props.append(_prop("spark:delivery", delivery))
    for key in ("source", "base", "baseLicense", "member", "notice", "noticeSha256",
                "upstream", "observedSha256", "observedBytes", "review"):
        if key in evidence:
            props.append(_prop("spark:" + key, evidence[key]))
    if "bytes" in evidence and not any(p["name"] == "spark:bytes" for p in props):
        props.append(_prop("spark:bytes", evidence["bytes"]))
    for key, kind in (("source", "evidence"), ("base", "model-card"), ("notice", "license")):
        if evidence.get(key, "").startswith("https://"):
            item.setdefault("externalReferences", []).append({"type": kind, "url": evidence[key]})


def _contents(item, row, runtime):
    # Inspected files in optional downloads, not installed host libraries.
    # The enclosing project's declaration is not evidence for every binary.
    for name, digest in row.get("members", {}).items():
        child = {"type": "file", "name": name, **_hash(digest)}
        if name in ("lib/libonnxruntime.so", "lib/libonnxruntime.dylib"):
            child.update(type="library", version=runtime["version"])
            terms = runtime
        elif name.startswith("test_wavs/"):
            terms = {"review": "Whisper examples; no file-specific declaration"}
        else:
            terms = {"upstream": row["license"], "review": "No separate declaration for this archive member"}
        _terms(child, "archive-member", terms)
        item.setdefault("components", []).append(child)
    for name, target in row.get("links", {}).items():
        item["properties"].append(_prop("spark:link:" + name, target))
    for name in row.get("linked", []):
        item["properties"].append(_prop("spark:linked", name))
    for name, terms in row.get("dependencies", {}).items():
        child = {"type": "file", "name": name}
        _terms(child, "expected", terms)
        item.setdefault("components", []).append(child)


def _inventory(repo, components):
    with open(os.path.join(repo, "lib", "spark", "rights.json"), encoding="utf-8") as f:
        rights = json.load(f)
    packages_by_name = {n: entry for entry in rights["distro"] for n in entry["names"]}
    unknown = {"review": "No matching reviewed record"}
    for item in components:
        name = item["name"]
        if item["type"] == "container":
            _terms(item, "ci", {"review": "Mixed image; inspect the image used by the runner"})
        elif item["type"] == "platform":
            _terms(item, "system", dict(packages_by_name["python"], license="PSF-2.0"))
        elif "version" not in item:
            # Distro versions, patches and package composition are unpinned.
            _terms(item, "distro", dict(packages_by_name.get(name, {}),
                                         review="Consult the installed package notices"))
        elif "hashes" not in item:
            action = rights["actions"].get(name, {})
            _terms(item, "ci", action if action.get("revision") == item["version"] else unknown)
        else:
            sha = item["hashes"][0]["content"]
            row = rights["downloads"].get(sha, unknown)
            if name == "llama.cpp":
                flavour = item["properties"][0]["value"]
                url = ("https://github.com/%s/releases/download/%s/llama-%s-bin-%s.tar.gz"
                       % (LLAMA_REPO, item["version"], item["version"], flavour))
                item["externalReferences"] = [{"type": "distribution", "url": url}]
            if row.get("url") != item["externalReferences"][0]["url"]:
                row = unknown
            if row is unknown and "licenses" in item and not any(
                    p["name"] == "spark:declared" for p in item.get("properties", [])):
                item.setdefault("properties", []).append(_prop("spark:declared", item["licenses"][0]["license"]["name"]))
            _terms(item, row.get("acquisition", "download"), row)
            _contents(item, row, rights["onnxruntime"])
    for tool in rights["ciArtifacts"]:
        item = {"type": "application", "name": tool["name"], "version": tool["version"],
                "externalReferences": [{"type": "distribution", "url": tool["url"]}], **_hash(tool["sha256"])}
        _terms(item, "ci-build" if tool["name"] == "bubblewrap" else "ci-install", tool)
        components.append(item)
    for family, packages_ in rights["ciPackages"].items():
        required = set(packages_.split())
        optional = set(rights["helpPackages"].get(family, []))
        for name in sorted(required | optional):
            item = {"type": "application", "name": name, "scope": "required" if name in required else "optional",
                    "properties": [_prop("spark:family", family)]}
            _terms(item, "ci-package", {"review": "Unpinned CI package; consult the runner's package notices"})
            components.append(item)
    for name, row in rights["bundled"].items():
        # These paths are fixed repository files. Never scan the user's home.
        with open(os.path.join(repo, name), "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        item = {"type": "file", "name": name, **_hash(digest)}
        if row["sha256"] != digest:
            row = unknown
        if "version" in row:
            item["version"] = row["version"]
        _terms(item, "bundled", row)
        components.append(item)
    return components


def build(repo=REPO):
    """The document as a dict: bomFormat, specVersion, version, metadata
    (the UTC timestamp and spark itself as the component), components."""
    application = {"type": "application", "name": "spark", "version": version.version()}
    _terms(application, "source", {"license": "AGPL-3.0-only", "notice": "NOTICE"})
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "component": application,
            "properties": [_prop("spark:ciScope", "Declared tools, package requests and images only. "
                                 "Preinstalled runner tools and transitive packages are outside this inventory.")],
        },
        "components": _inventory(repo, _engine(repo) + _voice(repo) + _models(repo) + _distro(repo)
                       + [{"type": "platform", "name": "python", "version": PYTHON_FLOOR}]
                       + _actions(repo)),
    }


def dumps(repo=REPO):
    """The document as text: the JSON, indented, and one newline."""
    return json.dumps(build(repo), indent=2) + "\n"
