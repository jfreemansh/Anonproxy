"""
Trained models for the ``ner`` backend, kept under ``~/.anonproxy/models``.

Each model is a folder holding ``model.onnx`` and/or ``model.int8.onnx`` next
to ``tokenizer.json`` and ``labels.json`` - what ``training/train_ner.py``
exports and the Colab notebook zips. ``anonproxy model install <zip|folder>``
copies one in; a profile, the menu bar app and ``ANONPROXY_NER_MODEL`` can then
name it, and when nothing names one the default (the last one installed) is
used. That is what lets an app started from Finder, with no shell environment,
find its model.

Models are too large for the git repository, so they are published as an asset
of a GitHub release whose tag starts with ``models-`` (``models-v1``).
``anonproxy model fetch`` downloads the newest one, checks it against the
SHA-256 GitHub records for the asset, and installs it.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import zipfile
from pathlib import Path, PurePosixPath

from .profiles import sanitize_name

DEFAULT_REPO = "jfreemansh/Anonproxy"            # override with ANONPROXY_MODELS_REPO
RELEASE_PREFIX = "models-"
MAX_DOWNLOAD = 2 * 1024 ** 3                     # GitHub's own ceiling for one release asset

WEIGHTS = ("model.onnx", "model.int8.onnx")      # full precision first: fewer misses, about twice the time
REQUIRED = ("tokenizer.json", "labels.json")
FILES = WEIGHTS + REQUIRED + ("metrics.json",)


def models_dir() -> Path:
    return Path(os.environ.get("ANONPROXY_MODELS_DIR") or Path.home() / ".anonproxy" / "models").expanduser()


def model_file(folder: Path) -> Path | None:
    """The weights file to load from ``folder``, or None if it is not a model."""
    if not all((folder / f).is_file() for f in REQUIRED):
        return None
    return next((folder / w for w in WEIGHTS if (folder / w).is_file()), None)


def installed() -> list[dict]:
    """Installed models, the default first, then newest first."""
    root, out = models_dir(), []
    if root.is_dir():
        for d in root.iterdir():
            if d.is_dir() and not d.name.startswith(".") and model_file(d):
                files = [f for f in FILES if (d / f).is_file()]
                out.append({"name": d.name, "path": str(d), "file": model_file(d).name, "files": files,
                            "mtime": max((d / f).stat().st_mtime for f in files)})
    chosen = _default_name()
    out.sort(key=lambda m: (m["name"] != chosen, -m["mtime"], m["name"]))
    for m in out:
        m["default"] = m is out[0]
    return out


def _default_name() -> str:
    try:
        return (models_dir() / "default").read_text().strip()
    except OSError:
        return ""


def set_default(name: str) -> None:
    if not model_file(models_dir() / name):
        raise RuntimeError(f"no installed model {name!r} (see: anonproxy model list)")
    (models_dir() / "default").write_text(name + "\n")


def resolve(raw: str = "") -> Path:
    """Weights file for a setting value: a file, a folder, an installed model's
    name, or empty for the default installed model."""
    raw = (raw or "").strip()
    if not raw:
        found = installed()
        if not found:
            raise RuntimeError(
                f"no trained model installed in {models_dir()} and ANONPROXY_NER_MODEL is not set - "
                "run: anonproxy model fetch  (or: anonproxy model install <zip or folder>)")
        return Path(found[0]["path"]) / found[0]["file"]
    path = Path(raw).expanduser()
    if path.is_file():
        return path
    for folder in (path, models_dir() / raw):
        found = model_file(folder) if folder.is_dir() else None
        if found:
            return found
    raise RuntimeError(f"no model at {raw!r}: expected a folder with {' or '.join(WEIGHTS)}, "
                       f"{' and '.join(REQUIRED)}, or the name of a model in {models_dir()}")


def _check_labels(data: bytes, where: str) -> None:
    try:
        ok = isinstance(json.loads(data)["labels"], list)
    except (ValueError, KeyError, TypeError):
        ok = False
    if not ok:
        raise RuntimeError(f"{where}: labels.json is not a model label file")


def install(src: str | Path, name: str = "", default_name: str = "") -> list[Path]:
    """Copy the model(s) in a zip or folder into the models directory and make
    the (last) one the default. An installed model of the same name is replaced.
    Only the known model files are taken, by base name, whatever else the
    archive holds."""
    if re.match(r"(?i)https?://", str(src)):
        return _install_from_url(str(src), name)
    # the name: --name, else the model's folder inside the archive, else the
    # archive's own name (default_name stands in for it after a download)
    src = Path(src).expanduser()
    if src.is_dir():
        groups = {d: {f: d / f for f in FILES if (d / f).is_file()}
                  for d in [src, *sorted(p for p in src.rglob("*") if p.is_dir())]}
        groups = {str(d.relative_to(src)): files for d, files in groups.items()}
        archive = None
    elif zipfile.is_zipfile(src):
        archive = zipfile.ZipFile(src)
        groups = {}
        for info in archive.infolist():
            p = PurePosixPath(info.filename)
            if not info.is_dir() and p.name in FILES:
                groups.setdefault(str(p.parent), {})[p.name] = info
    else:
        raise RuntimeError(f"{src}: not a folder or a zip file")
    groups = {g: f for g, f in groups.items()
              if all(r in f for r in REQUIRED) and any(w in f for w in WEIGHTS)}
    if not groups:
        raise RuntimeError(f"{src}: no model found (need {' or '.join(WEIGHTS)} with {' and '.join(REQUIRED)})")

    root, done = models_dir(), []
    root.mkdir(parents=True, exist_ok=True)
    try:
        for group, files in sorted(groups.items()):
            inner = "" if group == "." else PurePosixPath(group).name
            fallback = default_name or (src.stem if archive else src.name)
            label = sanitize_name(name if name and len(groups) == 1 else inner or name or fallback)
            staging = root / f".installing-{label}"
            shutil.rmtree(staging, ignore_errors=True)
            staging.mkdir()
            for fname, item in files.items():
                with (archive.open(item) if archive else open(item, "rb")) as fin, \
                        open(staging / fname, "wb") as fout:
                    shutil.copyfileobj(fin, fout, 1 << 20)
            _check_labels((staging / "labels.json").read_bytes(), f"{src} ({group})")
            shutil.rmtree(root / label, ignore_errors=True)
            staging.rename(root / label)
            done.append(root / label)
    finally:
        if archive:
            archive.close()
    set_default(done[-1].name)
    return done


# -- download --------------------------------------------------------------------
def _client():
    import httpx
    return httpx.Client(follow_redirects=True, timeout=httpx.Timeout(30.0, read=120.0),
                        headers={"User-Agent": "anonproxy-model-fetch"})


def release_asset(repo: str = "", tag: str = "", asset: str = "") -> dict:
    """The model zip to download: ``{name, url, size, sha256, tag, repo}``.

    ``tag`` empty = the newest published release whose tag starts with
    ``models-``. ``asset`` narrows by a part of the file name; without it a
    release with several zips yields the one named "...normal...", the model
    trained on the synthetic corpus alone.
    """
    repo = (repo or os.environ.get("ANONPROXY_MODELS_REPO") or DEFAULT_REPO).strip().strip("/")
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo):
        raise RuntimeError(f"not a GitHub repository: {repo!r} (expected owner/name)")
    api = f"https://api.github.com/repos/{repo}/releases"
    with _client() as client:
        r = client.get(f"{api}/tags/{tag}" if tag else f"{api}?per_page=50",
                       headers={"Accept": "application/vnd.github+json"})
    if r.status_code == 404:
        raise RuntimeError(f"nothing found at github.com/{repo}" + (f" for release {tag!r}" if tag else "")
                           + " (private repositories are not supported: download the zip and use `model install`)")
    if r.status_code != 200:
        raise RuntimeError(f"GitHub answered {r.status_code} for {repo} (rate limit? try again later)")
    releases = [r.json()] if tag else [x for x in r.json()
                                       if str(x.get("tag_name", "")).startswith(RELEASE_PREFIX) and not x.get("draft")]
    if not releases:
        raise RuntimeError(f"github.com/{repo} has no release tagged {RELEASE_PREFIX}* yet")
    release = releases[0]                            # the API lists newest first
    zips = [a for a in release.get("assets", []) if str(a.get("name", "")).lower().endswith(".zip")]
    names = ", ".join(a["name"] for a in zips) or "(no zip files)"
    if asset:
        zips = [a for a in zips if asset.lower() in a["name"].lower()]
    elif len(zips) > 1:
        zips = [a for a in zips if "normal" in a["name"].lower()]
    if len(zips) != 1:
        raise RuntimeError(f"release {release.get('tag_name')} of {repo}: cannot pick one model zip from: {names} "
                           "(use --asset with part of the file name)")
    a = zips[0]
    digest = str(a.get("digest") or "")
    return {"name": a["name"], "url": a["browser_download_url"], "size": int(a.get("size") or 0),
            "sha256": digest.split(":", 1)[1].lower() if digest.startswith("sha256:") else "",
            "tag": release.get("tag_name", ""), "repo": repo}


def download(url: str, dest: Path, sha256: str = "", size: int = 0, progress=None) -> Path:
    """Stream ``url`` to ``dest``; refuse anything but https, an oversized body,
    a short read, or a checksum that does not match."""
    if not url.lower().startswith("https://"):
        raise RuntimeError("models are only downloaded over https")
    digest, got = hashlib.sha256(), 0
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        with _client() as client, client.stream("GET", url) as r:
            if r.status_code != 200:
                raise RuntimeError(f"download failed: HTTP {r.status_code}")
            total = size or int(r.headers.get("content-length") or 0)
            with open(dest, "wb") as out:
                for chunk in r.iter_bytes(1 << 20):
                    got += len(chunk)
                    if got > MAX_DOWNLOAD:
                        raise RuntimeError("download is larger than 2 GiB: not a model archive")
                    digest.update(chunk)
                    out.write(chunk)
                    if progress:
                        progress(got, total)
        if size and got != size:
            raise RuntimeError(f"download incomplete: {got} of {size} bytes")
        if sha256 and digest.hexdigest() != sha256:
            raise RuntimeError("download does not match the SHA-256 GitHub records for this file - not installed")
    except BaseException:
        dest.unlink(missing_ok=True)
        raise
    return dest


def _install_from_url(url: str, name: str = "", sha256: str = "", size: int = 0, progress=None,
                      file_name: str = "") -> list[Path]:
    tmp = models_dir() / f".download-{os.getpid()}.zip"
    try:
        download(url, tmp, sha256, size, progress)
        shown = file_name or PurePosixPath(url.split("?", 1)[0]).name
        try:
            return install(tmp, name, default_name=PurePosixPath(shown).stem)
        except RuntimeError as e:                    # name the download, not the temporary file
            raise RuntimeError(str(e).replace(str(tmp), shown)) from None
    finally:
        tmp.unlink(missing_ok=True)


def fetch(repo: str = "", tag: str = "", asset: str = "", name: str = "", progress=None) -> tuple[dict, list[Path]]:
    """Download and install the published model. Returns (asset info, installed folders)."""
    info = release_asset(repo, tag, asset)
    return info, _install_from_url(info["url"], name, info["sha256"], info["size"], progress, info["name"])
