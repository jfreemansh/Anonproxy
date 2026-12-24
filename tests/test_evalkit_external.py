"""ai4privacy adapter: label mapping, span hygiene, name merging."""
import json
import os
import subprocess
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from anonproxy.evalkit import harness
from anonproxy.evalkit.external import from_ai4privacy, map_ai4privacy_label

TEXT = "Hi Jan Novák, your login is jnovak7 and the password is Leto2025! Call +421 900 111 222."


def _mask(*items):
    return [{"value": TEXT[s:e], "start": s, "end": e, "label": lab} for s, e, lab in items]


ROW = {"source_text": TEXT, "language": "en", "id": 7, "privacy_mask": _mask(
    (3, 6, "GIVENNAME1"), (7, 12, "LASTNAME1"), (28, 35, "USERNAME"), (56, 65, "PASS"), (71, 87, "TEL"))}


def test_label_mapping_covers_the_release_variants():
    assert {map_ai4privacy_label(x) for x in ("GIVENNAME1", "LASTNAME3", "SURNAME", "FIRSTNAME", "given_name")} \
        == {"PERSON"}
    assert map_ai4privacy_label("PASS") == map_ai4privacy_label("PASSWORD") == "CREDENTIAL"
    assert map_ai4privacy_label("COMPANYNAME") == "ORGANIZATION"
    assert map_ai4privacy_label("TEL") is None and map_ai4privacy_label("ACCOUNTNAME") is None


def test_row_converts_merges_names_and_drops_unmapped_labels():
    stats = Counter()
    rec = from_ai4privacy(ROW, stats=stats)
    got = [(TEXT[s["start"]:s["end"]], s["label"]) for s in rec["spans"]]
    assert got == [("Jan Novák", "PERSON"), ("jnovak7", "USERNAME"), ("Leto2025!", "CREDENTIAL")]
    assert stats["TEL -> plain text"] == 1 and rec["template"] == "ai4privacy"


def test_mask_stored_as_a_string_is_accepted():
    rec = from_ai4privacy({**ROW, "privacy_mask": json.dumps(ROW["privacy_mask"])})
    assert len(rec["spans"]) == 3


def test_misaligned_rows_are_dropped_whole():
    bad = {**ROW, "privacy_mask": [{"value": "Novák", "start": 0, "end": 5, "label": "LASTNAME1"}]}
    assert from_ai4privacy(bad) is None
    assert from_ai4privacy({"source_text": TEXT, "privacy_mask": [{"start": 5, "end": 500, "label": "PASS"}]}) is None
    assert from_ai4privacy({"source_text": "", "privacy_mask": []}) is None


def test_converter_script_output_loads_in_the_harness(tmp_path):
    src, out = tmp_path / "in.jsonl", tmp_path / "extra.jsonl"
    src.write_text("\n".join(json.dumps(r) for r in (ROW, {**ROW, "language": "fr"}, {"source_text": "x"})) + "\n")
    script = os.path.join(os.path.dirname(__file__), "..", "training", "convert_ai4privacy.py")
    res = subprocess.run([sys.executable, script, "--jsonl", str(src), "--lang", "en", "--out", str(out)],
                         capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
    assert "TEL -> plain text" in res.stdout
    rows = harness.load_jsonl(str(out))
    assert len(rows) == 1 and [lab for _, _, lab in rows[0]["spans"]] == ["PERSON", "USERNAME", "CREDENTIAL"]
