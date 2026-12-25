"""Account names derived from a known person's name (anonproxy/derive.py)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from anonproxy.derive import derived_usernames, username_forms
from anonproxy.detectors import Match
from anonproxy.evalkit import harness


class People:
    """Stands in for a contextual backend that finds the given person names."""
    name, floor, calibrated = "people", False, False

    def __init__(self, *names):
        self.names = names

    def available(self):
        return True

    def detect(self, text):
        return [Match(text=n, entity_type="PERSON", source="people") for n in self.names if n in text]

    def status(self):
        return {"available": True}


def _engine(*names, **settings):
    e = harness.build_engine("regex")
    e.detectors.append(People(*names))
    for k, v in settings.items():
        setattr(e.settings, k, v)
    return e


def test_forms_cover_the_usual_conventions():
    forms = username_forms("Zuzana Taylor")
    for f in ("zuzana.taylor", "zuzana_taylor", "zuzana-taylor", "zuzanataylor", "taylor.zuzana", "ztaylor",
              "z.taylor", "taylorz", "taylor_z", "zuzanat", "zuzana.t"):
        assert f in forms, f
    assert "zuzana" not in forms and "taylor" not in forms          # bare names are not derived
    assert username_forms("Madonna") == set() and username_forms("a b") == set()
    assert username_forms("one two three four five") == set()       # not a name shape


def test_diacritics_compound_surnames_and_initials():
    assert {"jnovak", "jan.novak", "novakj", "ján.novák"} <= username_forms("Ján Novák")
    assert {"hmueller", "hmuller", "hans.mueller"} <= username_forms("Hans Müller")
    assert {"jberg", "jvanderberg", "jan.berg"} <= username_forms("Jan van der Berg")
    assert {"mnovakova", "mkovac", "maria.novakova"} <= username_forms("Mária Nováková-Kováč")
    assert {"sobrien", "sean.obrien"} <= username_forms("Sean O'Brien")
    assert {"jlee", "j.lee"} & username_forms("Jo Lee") == {"j.lee"}      # glued short forms are skipped


def test_finds_accounts_as_written_with_digits_tags_and_case():
    text = "ztaylor ZTAYLOR ztaylor2 adm_ztaylor zuzana_taylor_adm /home/zuzana.taylor/x ztaylors xztaylor taylor"
    assert derived_usernames(text, ["Zuzana Taylor"]) == {
        "ztaylor", "ZTAYLOR", "ztaylor2", "adm_ztaylor", "zuzana_taylor_adm", "zuzana.taylor"}
    assert derived_usernames("nothing here", ["Zuzana Taylor"]) == set()


def test_engine_replaces_the_account_wherever_the_name_is_known():
    e = _engine("Zuzana Taylor")
    text = ("zuzana_taylor:x:1001:1001:Zuzana Taylor,,,:/home/zuzana_taylor:/bin/bash\n"
            "last login ztaylor from tty1, mail for ZTAYLOR2\n")
    found = e.detect(text)
    assert found["zuzana_taylor"] == "USERNAME" and found["ztaylor"] == "USERNAME" and "ZTAYLOR2" in found
    anon = e.anonymize(text)
    assert "taylor" not in anon.lower() and "zuzana" not in anon.lower(), anon
    assert anon.count(":x:1001:1001:") == 1 and anon.count(":/bin/bash") == 1     # structure survives
    assert e.deanonymize(anon) == text


def test_name_seen_earlier_in_the_engagement_covers_a_later_document():
    e = _engine("Ján Novák")
    e.anonymize("Report prepared for Ján Novák.")
    later = "smb: \\\\fs01\\home$\\jnovak and C:\\Users\\jan.novak\\Desktop"      # no person name in here
    anon = e.anonymize(later)
    assert "novak" not in anon.lower(), anon
    assert e.deanonymize(anon) == later


def test_account_after_a_literal_escape_and_inside_serialized_json():
    e = _engine("Zuzana Taylor")
    text = '{"out":"owner: Zuzana Taylor\\nztaylor  rwx\\n"}'
    anon = e.anonymize(text)
    assert "taylor" not in anon.lower() and "\\n" in anon, anon
    assert e.deanonymize(anon) == text


def test_scope_file_people_count_before_their_name_appears(tmp_path):
    scope = tmp_path / "scope.txt"
    scope.write_text("Zuzana Taylor=PERSON\n")
    from anonproxy.detectors.scope_detector import ScopeDetector
    e = harness.build_engine("regex")
    e.settings.scope_file = str(scope)
    e.detectors.append(ScopeDetector(e.settings))
    assert e.detect("uid=1001(ztaylor) gid=1001(staff)").get("ztaylor") == "USERNAME"


def test_ordinary_words_and_safe_names_are_left_alone_and_it_can_be_switched_off():
    e = _engine("Sam Ba", "Zuzana Taylor")
    assert "samba" not in e.detect("Sam Ba runs samba 4.17 on the file server")     # on the never-anonymize list
    off = _engine("Zuzana Taylor", derive_usernames=False)
    assert "ztaylor" not in off.detect("Zuzana Taylor logs in as ztaylor")
    assert "ztaylor" in _engine("Zuzana Taylor").detect("Zuzana Taylor logs in as ztaylor")


def test_host_named_after_its_user_is_not_dropped_as_a_wrapper_of_the_account():
    class Hosts(People):
        def detect(self, text):
            return [Match(text=n, entity_type="HOSTNAME", source="people") for n in self.names if n in text]
    e = harness.build_engine("regex")
    e.detectors.append(Hosts("LT-annmar", "lsedlak-pc", "PHPSESSID=9f8a7b6c5d4e3f2a1b0c9d8e"))
    text = ("C:\\Users\\annmar\\Desktop> hostname\nLT-annmar\nuser=lsedlak on lsedlak-pc\n"
            "Cookie: PHPSESSID=9f8a7b6c5d4e3f2a1b0c9d8e")
    found = e.detect(text)
    assert found["LT-annmar"] == "HOSTNAME" and found["lsedlak-pc"] == "HOSTNAME"
    assert found["annmar"] == "USERNAME" and found["lsedlak"] == "USERNAME"
    assert not any(k.startswith("PHPSESSID") for k in found)            # a real label wrapper still goes
    anon = e.anonymize(text)
    assert "LT-" not in anon and "-pc" not in anon and "PHPSESSID=" in anon
    assert e.deanonymize(anon) == text


def test_a_name_with_a_space_is_not_a_label_around_a_floor_value():
    class Org(People):
        def detect(self, text):
            return [Match(text=n, entity_type="ORGANIZATION", source="people") for n in self.names if n in text]
    e = harness.build_engine("regex")
    e.detectors.append(Org("Acme Motors", "Bearer 9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c"))
    found = e.detect("client Acme Motors, logon Motors\\jsmith; Authorization: Bearer 9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c")
    assert found.get("Acme Motors") == "ORGANIZATION" and found.get("Motors") == "HOSTNAME"
    assert not any(k.startswith("Bearer") for k in found)              # the token keeps its "Bearer " label
