"""Setup wizard: the trained model is offered first and only enters the chain when it is really usable."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from anonproxy import models, wizard


@pytest.fixture
def desk(tmp_path, monkeypatch):
    """Run the wizard in an empty folder, offline, answering prompts by keyword."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ANONPROXY_MODELS_DIR", str(tmp_path / "models"))
    monkeypatch.setattr(wizard, "_ollama_tags", lambda host: None)
    monkeypatch.setattr(wizard, "_gliner2_installed", lambda: True)
    monkeypatch.setattr(wizard, "_ner_packages_missing", lambda: [])
    installs = []
    monkeypatch.setattr(wizard, "_pip_install", lambda extra: installs.append(extra) or True)
    monkeypatch.setattr(wizard, "_pip_install_packages", lambda pkgs: installs.append(tuple(pkgs)) or True)
    asked = []

    def run(**answers):
        replies = {"Launch the proxy": "n", **answers}

        def fake_input(prompt):
            asked.append(prompt)
            return next((v for k, v in replies.items() if k in prompt), "")      # "" = take the default
        monkeypatch.setattr("builtins.input", fake_input)
        assert wizard.run() == 0
        env = dict(line.split("=", 1) for line in (tmp_path / ".env").read_text().splitlines())
        return env["ANONPROXY_DETECTORS"].split(","), env
    run.asked, run.installs, run.tmp = asked, installs, tmp_path
    return run


def _install_fake_model(tmp_path):
    d = tmp_path / "models" / "pentest-ner-normal"
    d.mkdir(parents=True)
    (d / "model.onnx").write_bytes(b"x")
    (d / "tokenizer.json").write_text("{}")
    (d / "labels.json").write_text('{"labels": ["O"]}')
    return d


def test_installed_model_is_the_default_choice_and_nothing_else_is_pushed(desk, capsys):
    _install_fake_model(desk.tmp)
    detectors, env = desk()
    assert detectors == ["regex", "ner"] and env["LLM_ENABLED"] == "false"       # all defaults: trained model only
    out = capsys.readouterr().out
    assert "Found installed model: pentest-ner-normal" in out
    assert any("Also enable GLiNER2-PII?" in p and "y/N" in p for p in desk.asked)
    assert any("Also stack a local Ollama model?" in p and "y/N" in p for p in desk.asked)
    assert desk.installs == []


def test_model_is_downloaded_when_missing(desk, monkeypatch, capsys):
    info = {"name": "m.zip", "size": 640_000_000, "repo": "jfreemansh/Anonproxy", "tag": "models-v1", "sha256": "ab"}
    monkeypatch.setattr(models, "release_asset", lambda *a, **k: info)

    def fake_fetch(progress=None, **kw):
        progress(320_000_000, 640_000_000)
        return info, [_install_fake_model(desk.tmp)]
    monkeypatch.setattr(models, "fetch", fake_fetch)
    detectors, _ = desk()
    out = capsys.readouterr().out
    assert detectors == ["regex", "ner"]
    assert "about 640 MB" in out and "release models-v1" in out and "installed pentest-ner-normal" in out


def test_declined_or_unavailable_model_falls_back_to_the_old_recommendation(desk, monkeypatch, capsys):
    def offline(*a, **k):
        raise RuntimeError("GitHub answered 503")
    monkeypatch.setattr(models, "release_asset", offline)
    detectors, _ = desk()
    assert detectors == ["regex", "gliner2"]                         # never "ner" without a model
    assert "Not available right now: GitHub answered 503" in capsys.readouterr().out
    assert any("Enable GLiNER2-PII (recommended)?" in p and "Y/n" in p for p in desk.asked)

    _install_fake_model(desk.tmp)
    detectors, _ = desk(**{"Use the trained pentest model": "n"})
    assert detectors == ["regex", "gliner2"]


def test_missing_packages_are_installed_or_the_model_is_left_out(desk, monkeypatch):
    _install_fake_model(desk.tmp)
    monkeypatch.setattr(wizard, "_ner_packages_missing", lambda: ["onnxruntime", "tokenizers"])
    detectors, _ = desk()
    assert detectors == ["regex", "ner"] and desk.installs == [("onnxruntime", "tokenizers")]
    detectors, _ = desk(**{"install now": "n"})
    assert "ner" not in detectors

    def failed_download(*a, **k):
        raise RuntimeError("download incomplete")
    for f in (desk.tmp / "models" / "pentest-ner-normal").iterdir():
        f.unlink()
    monkeypatch.setattr(wizard, "_ner_packages_missing", lambda: [])
    monkeypatch.setattr(models, "release_asset", lambda *a, **k: {"size": 0, "repo": "o/r", "tag": "models-v1"})
    monkeypatch.setattr(models, "fetch", failed_download)
    detectors, _ = desk()
    assert "ner" not in detectors
