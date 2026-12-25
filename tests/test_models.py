"""Installed models for the ner backend, profile wiring, and the start-up chain check."""
import json
import os
import sys
import zipfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from anonproxy import cli, models
from anonproxy.config import Settings
from anonproxy.detectors import chain_problems
from anonproxy.detectors.ner_detector import NerDetector
from anonproxy.profiles import Profile, ProfileStore

LABELS = json.dumps({"labels": ["O", "B-PERSON", "I-PERSON"], "max_length": 1024})


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("ANONPROXY_MODELS_DIR", str(tmp_path / "models"))
    monkeypatch.setenv("ANONPROXY_PROFILE_DIR", str(tmp_path / "profiles"))
    monkeypatch.delenv("ANONPROXY_NER_MODEL", raising=False)
    monkeypatch.delenv("ANONPROXY_ALLOW_DEGRADED", raising=False)
    monkeypatch.setattr(cli, "_load_dotenv", lambda *a, **kw: None)     # never read the developer's .env
    return tmp_path


def _folder(path, weights=("model.onnx", "model.int8.onnx")):
    path.mkdir(parents=True)
    for w in weights:
        (path / w).write_bytes(b"onnx:" + w.encode())
    (path / "tokenizer.json").write_text("{}")
    (path / "labels.json").write_text(LABELS)
    (path / "metrics.json").write_text("{}")
    (path / "training_args.bin").write_bytes(b"not wanted")
    return path


def _zip(path, folders):
    with zipfile.ZipFile(path, "w") as z:
        for folder, weights in folders.items():
            prefix = f"{folder}/" if folder else ""
            for w in weights:
                z.writestr(prefix + w, b"onnx:" + w.encode())
            z.writestr(prefix + "tokenizer.json", "{}")
            z.writestr(prefix + "labels.json", LABELS)
            z.writestr(f"__MACOSX/{prefix}._labels.json", "junk")
            z.writestr(prefix + "notes.txt", "not wanted")
    return path


def test_install_from_a_zip_takes_only_model_files_and_becomes_the_default(home):
    src = _zip(home / "pentest-ner-normal.zip", {"pentest-ner-normal": ["model.onnx", "model.int8.onnx"]})
    [dest] = models.install(src)
    assert dest == home / "models" / "pentest-ner-normal"
    assert sorted(p.name for p in dest.iterdir()) == ["labels.json", "model.int8.onnx", "model.onnx", "tokenizer.json"]
    [m] = models.installed()
    assert m["name"] == "pentest-ner-normal" and m["default"] and m["file"] == "model.onnx"
    assert models.resolve("") == dest / "model.onnx"                    # nothing configured: the default
    assert models.resolve("pentest-ner-normal") == dest / "model.onnx"   # by name
    assert models.resolve(str(dest)) == dest / "model.onnx"              # by folder
    assert models.resolve(str(dest / "model.int8.onnx")) == dest / "model.int8.onnx"   # an exact file wins


def test_zip_with_two_models_a_flat_zip_and_a_folder(home):
    both = _zip(home / "ab.zip", {"pentest-ner-normal": ["model.onnx"], "pentest-ner-pii": ["model.int8.onnx"]})
    assert [p.name for p in models.install(both)] == ["pentest-ner-normal", "pentest-ner-pii"]
    assert models.installed()[0]["name"] == "pentest-ner-pii"            # the last one installed is the default
    flat = _zip(home / "run 20261225.zip", {"": ["model.int8.onnx"]})
    assert [p.name for p in models.install(flat)] == ["run-20261225"]
    assert [p.name for p in models.install(flat, name="mine")] == ["mine"]
    folder = _folder(home / "dl" / "my.model")
    [dest] = models.install(folder)
    assert dest.name == "my.model" and not (dest / "training_args.bin").exists()
    assert [m["name"] for m in models.installed()][0] == "my.model"
    models.set_default("mine")
    assert models.installed()[0]["name"] == "mine" and models.resolve("").parent.name == "mine"


def test_reinstall_replaces_and_bad_sources_change_nothing(home):
    src = _folder(home / "dl" / "m", weights=("model.onnx",))
    models.install(src)
    (src / "model.onnx").write_bytes(b"newer")
    [dest] = models.install(src)
    assert (dest / "model.onnx").read_bytes() == b"newer"

    (home / "evil").mkdir()
    with zipfile.ZipFile(home / "evil.zip", "w") as z:                  # tries to climb out of the models folder
        for f in ("model.onnx", "tokenizer.json"):
            z.writestr(f"../../evil/escape/{f}", "x")
        z.writestr("../../evil/escape/labels.json", LABELS)
    [dest] = models.install(home / "evil.zip")
    assert dest == home / "models" / "escape" and not any((home / "evil").iterdir())

    for bad in (home / "nope.zip", home / "evil"):
        with pytest.raises(RuntimeError):
            models.install(bad)
    (home / "notmodel").mkdir()
    (home / "notmodel" / "labels.json").write_text("{}")
    with pytest.raises(RuntimeError):
        models.install(home / "notmodel")
    broken = _folder(home / "broken")
    (broken / "labels.json").write_text("[1, 2]")
    with pytest.raises(RuntimeError):
        models.install(broken)
    assert "broken" not in [m["name"] for m in models.installed()]
    with pytest.raises(RuntimeError):
        models.set_default("ghost")
    with pytest.raises(RuntimeError):
        models.resolve("ghost")


def test_no_model_anywhere_says_how_to_get_one(home):
    assert models.installed() == []
    with pytest.raises(RuntimeError, match="anonproxy model install"):
        models.resolve("")
    s = Settings()
    s.detectors = ["regex", "ner", "nosuch"]
    problems = chain_problems(s)
    assert len(problems) == 2
    # with the packages present the reason is the missing model; without them, the missing package
    assert problems[0].startswith("ner:") and ("model install" in problems[0] or "pip install" in problems[0])
    assert problems[1].startswith("nosuch: unknown detector")
    s.detectors = ["regex", "ollama"]                                    # network backends are not probed
    assert chain_problems(s) == []


def test_profile_carries_the_model_and_old_profiles_still_load(home):
    store = ProfileStore()
    store.save(Profile(name="acme", detectors=["regex", "ner"], ner_model="pentest-ner-normal"))
    s = store.get("acme").apply(Settings())
    assert s.detectors == ["regex", "ner"] and s.ner_model == "pentest-ner-normal"
    old = {"name": "old", "detectors": ["regex", "ollama"], "port": 8099}     # written before ner_model existed
    store.path("old").write_text(json.dumps(old))
    prof = store.get("old")
    assert prof.ner_model == "" and prof.apply(Settings()).detectors == ["regex", "ollama"]


def test_cli_model_and_profile_commands(home, capsys):
    src = _zip(home / "pentest-ner-normal.zip", {"pentest-ner-normal": ["model.int8.onnx"]})
    assert cli.main(["model", "install", str(src)]) == 0
    assert cli.main(["model", "list"]) == 0
    out = capsys.readouterr().out
    assert "installed pentest-ner-normal" in out and "* pentest-ner-normal" in out and "model.int8.onnx" in out
    assert cli.main(["model", "list", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["default"] is True
    with pytest.raises(SystemExit, match="model:"):
        cli.main(["model", "install", str(home / "missing.zip")])

    assert cli.main(["profile", "new", "acme", "--detectors", "regex,ner", "--ner-model", "pentest-ner-normal"]) == 0
    assert ProfileStore().get("acme").ner_model == "pentest-ner-normal"
    assert cli.main(["profile", "set", "acme", "--detectors", "regex,ollama", "--ner-model", ""]) == 0
    prof = ProfileStore().get("acme")
    assert prof.detectors == ["regex", "ollama"] and prof.ner_model == ""


def test_start_is_refused_when_the_chain_cannot_load(home, capsys, monkeypatch):
    served = []
    monkeypatch.setattr(cli, "_serve", lambda settings: served.append(list(settings.detectors)))
    assert cli.main(["profile", "new", "acme", "--detectors", "regex,ner"]) == 0
    capsys.readouterr()
    assert cli.main(["up", "acme"]) == 3 and served == []
    err = capsys.readouterr().err
    assert "Not started" in err and err.rstrip().splitlines()[-1].strip().startswith("ner:")   # the reason comes last
    assert cli.main(["verify", "--profile", "acme"]) == 3
    assert cli.main(["serve"]) == 0 and len(served) == 1          # the default chain is unaffected
    capsys.readouterr()

    monkeypatch.setenv("ANONPROXY_ALLOW_DEGRADED", "1")                  # explicit opt-out
    assert cli.main(["up", "acme"]) == 0 and len(served) == 2
    assert "WARNING: running without ner" in capsys.readouterr().err
    monkeypatch.delenv("ANONPROXY_ALLOW_DEGRADED")

    monkeypatch.setattr(NerDetector, "available", lambda self: True)     # model present and loadable
    assert cli.main(["up", "acme"]) == 0 and served[-1] == ["regex", "ner"]


def test_verify_uses_the_profile_chain(home, capsys, monkeypatch):
    from anonproxy import verify
    seen = {}

    def fake_run(settings, use_llm=True):
        seen.update(detectors=list(settings.detectors), scope=list(settings.scope_terms), llm=use_llm)
        return {"total_leaks": 0, "roundtrip_failures": 0, "preserved_failures": 0,
                "adversarial": {"leaked": []},
                "tool_call_probe": {"anthropic_tool_use_leak": False, "openai_tool_call_leak": False}}
    monkeypatch.setattr(verify, "run", fake_run)
    monkeypatch.setattr(verify, "print_report", lambda *a, **k: None)
    assert cli.main(["profile", "new", "acme", "--detectors", "regex", "--scope", "acme.com,DC01"]) == 0
    assert cli.main(["verify", "--profile", "acme"]) == 0
    assert seen == {"detectors": ["regex"], "scope": ["acme.com", "DC01"], "llm": True}


# -- download from a GitHub release (no network: a mock transport answers) -------------
def _github(monkeypatch, releases, files):
    """Serve ``releases`` from the GitHub API and ``files`` ({url: bytes}) as downloads."""
    import httpx
    seen = []

    def handler(request):
        url = str(request.url)
        seen.append(url)
        if url in files:
            return httpx.Response(200, content=files[url])
        if "/releases/tags/" in url:
            tag = url.rsplit("/", 1)[1]
            hit = [r for r in releases if r["tag_name"] == tag]
            return httpx.Response(200, json=hit[0]) if hit else httpx.Response(404, json={})
        if url.startswith("https://api.github.com/repos/jfreemansh/Anonproxy/releases"):
            return httpx.Response(200, json=releases)
        return httpx.Response(404, json={})
    monkeypatch.setattr(models, "_client", lambda: httpx.Client(transport=httpx.MockTransport(handler),
                                                                follow_redirects=True))
    return seen


def _asset(name, data, digest=True):
    import hashlib
    return {"name": name, "size": len(data), "browser_download_url": f"https://github.com/dl/{name}",
            "digest": "sha256:" + hashlib.sha256(data).hexdigest() if digest else None}


def test_fetch_downloads_the_newest_models_release_checks_it_and_installs(home, monkeypatch, capsys):
    data = _zip(home / "a.zip", {"pentest-ner-normal": ["model.onnx", "model.int8.onnx"]}).read_bytes()
    old = _zip(home / "b.zip", {"old-model": ["model.onnx"]}).read_bytes()
    releases = [
        {"tag_name": "v0.4.0", "assets": [_asset("Anonbar-macos-arm64.zip", b"app")]},   # an app release: skipped
        {"tag_name": "models-v2", "assets": [_asset("pentest-ner.zip", data), _asset("notes.txt", b"x")]},
        {"tag_name": "models-v3", "draft": True, "assets": [_asset("draft.zip", b"zz")]},      # unpublished: skipped
        {"tag_name": "models-v1", "assets": [_asset("old.zip", old)]},
    ]
    seen = _github(monkeypatch, releases, {"https://github.com/dl/pentest-ner.zip": data,
                                           "https://github.com/dl/old.zip": old})
    assert cli.main(["model", "fetch", "--check"]) == 0
    assert "pentest-ner.zip" in capsys.readouterr().out and models.installed() == []          # --check installs nothing
    assert cli.main(["model", "fetch"]) == 0
    out = capsys.readouterr().out
    assert "release models-v2 of github.com/jfreemansh/Anonproxy" in out and "installed pentest-ner-normal" in out
    assert models.resolve("").parent.name == "pentest-ner-normal"
    assert not list((home / "models").glob(".download-*"))    # the download is cleaned up
    assert all(u.startswith("https://") for u in seen)
    assert cli.main(["model", "fetch", "--tag", "models-v1", "--name", "older"]) == 0          # a specific release
    assert [m["name"] for m in models.installed()] == ["older", "pentest-ner-normal"]


def test_fetch_refuses_a_download_that_does_not_match(home, monkeypatch):
    data = _zip(home / "a.zip", {"m": ["model.onnx"]}).read_bytes()
    release = {"tag_name": "models-v1", "assets": [_asset("m.zip", data)]}
    _github(monkeypatch, [release], {"https://github.com/dl/m.zip": data[:-7] + b"tamper!"})   # same size, other bytes
    with pytest.raises(RuntimeError, match="SHA-256"):
        models.fetch()
    _github(monkeypatch, [release], {"https://github.com/dl/m.zip": data[:100]})                # cut short
    with pytest.raises(RuntimeError, match="incomplete"):
        models.fetch()
    assert models.installed() == [] and not list((home / "models").glob(".download-*"))
    with pytest.raises(RuntimeError, match="https"):
        models.install("http://example.test/m.zip")
    with pytest.raises(RuntimeError, match="owner/name"):
        models.release_asset(repo="not a repo")


def test_fetch_picks_among_several_zips_and_reports_what_is_missing(home, monkeypatch):
    normal = _zip(home / "n.zip", {"": ["model.int8.onnx"]}).read_bytes()
    pii = _zip(home / "p.zip", {"": ["model.int8.onnx"]}).read_bytes()
    release = {"tag_name": "models-v1", "assets": [_asset("pentest-ner-pii.zip", pii, digest=False),
                                                   _asset("pentest-ner-normal.zip", normal)]}
    files = {"https://github.com/dl/pentest-ner-pii.zip": pii, "https://github.com/dl/pentest-ner-normal.zip": normal}
    _github(monkeypatch, [release], files)
    assert models.release_asset()["name"] == "pentest-ner-normal.zip"              # the synthetic-only model by default
    info, paths = models.fetch(asset="pii")
    assert info["sha256"] == "" and [p.name for p in paths] == ["pentest-ner-pii"]   # a flat zip takes the file's name
    with pytest.raises(RuntimeError, match="--asset"):
        models.release_asset(asset="nothing-like-this")
    _github(monkeypatch, [{"tag_name": "v1.0.0", "assets": []}], {})
    with pytest.raises(RuntimeError, match="no release tagged models-"):
        models.release_asset()
    with pytest.raises(RuntimeError, match="private repositories"):
        models.release_asset(tag="models-v9")
    with pytest.raises(SystemExit, match="model:"):
        cli.main(["model", "fetch"])
