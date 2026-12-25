"""Regex-floor quality: field-observed false positives must stay dead and
labeled entities must stay caught (burp-history analysis workload).

Regression guard for the serialized-JSON trap: bodies arrive with \\r\\n as
literal backslash sequences, so value classes that only exclude literal
whitespace swallow headers and whole JSON records into one token.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from anonproxy.detectors.regex_detector import _RULES


def _hits(text):
    out = []
    for rule in _RULES:
        etype, pat = rule[0], rule[1]
        grp = rule[2] if len(rule) > 2 else 0
        m = pat.search(text)
        if m:
            out.append((etype, m.group(grp) if grp else m.group(0)))
    return out


def test_cookie_value_stops_at_serialized_escapes():
    hits = _hits("Set-Cookie: wordpress_sec_ca11d19b=nickkilla%7C1783150759"
                 "%7CzXE0oi5BfKMLCqElPvLFwbz3Xv6pdikk; path=/x; HttpOnly")
    tokens = [v for t, v in hits if t == "TOKEN"]
    assert tokens, "cookie value must still be caught"
    for v in tokens:
        assert "\\r" not in v and "\\n" not in v, (
            f"token swallowed a serialized escape sequence: {v!r}")
        assert "path=" not in v and "HttpOnly" not in v


def test_benign_cookie_attributes_are_not_tokens():
    for text in ("; path=/wp-content/plugins; secure; HttpOnly",
                 "; path=/wp-admin; domain=.example.com"):
        tokens = [v for t, v in _hits(text) if t == "TOKEN"]
        assert not tokens, f"benign cookie attribute became a TOKEN: {tokens}"


def test_no_json_structure_eaten_into_tokens():
    hits = _hits('max-age=86400\\r\\n\\r\\n{"id":1,"username":"nickkilla"}')
    for t, v in hits:
        assert "{" not in v and '"username"' not in v, (
            f"{t} swallowed JSON structure: {v!r}")


def test_serialized_escape_sequences_are_not_usernames():
    for text in ("tail -50\\necho done", "re\\ndata here",
                 'error\\nfailed\\thard'):
        users = [v for t, v in _hits(text) if t == "USERNAME"]
        assert not users, f"\\-escape artifact became a USERNAME: {users}"


def test_labeled_usernames_are_caught():
    cases = [
        ('{"id":1,"username":"nickkilla","name":"me"}', "nickkilla"),
        ("log=nickkilla&wfls-email-verification=", "nickkilla"),
        ("user=jsmith&y=2", "jsmith"),
        ("login=admin&view=1", "admin"),
    ]
    for text, want in cases:
        users = [v for t, v in _hits(text) if t == "USERNAME"]
        assert want in users, f"labeled username {want!r} missed in {text!r}: {users}"


def test_labeled_username_excludes_booleans_and_numbers():
    for text in ("user=true&x=1", "user=1&action=x", "user=null&view=1"):
        users = [v for t, v in _hits(text) if t == "USERNAME"]
        assert not users, f"boolean/number became a USERNAME: {users}"


def test_js_object_literal_labels_are_not_usernames():
    """Field FP: burp exports carry i18n/UI tables (User:"Failed",
    log:"Hit") — unquoted-key colon pairs must never become USERNAMEs."""
    for text in ('User:"Failed"', 'log:"Hit"', 'log="Hit"', "log='Hit'",
                 'Delete:"Delete"', 'Username:"Username"', 'Acknowledge:"Ack"',
                 'Ticket:"Ticket"', 'Alert:"Alert"'):
        users = [v for t, v in _hits(text) if t == "USERNAME"]
        assert not users, f"UI label became a USERNAME: {users}"


def test_real_domain_accounts_still_caught():
    # the domain and the account are separate values (see _domain_account)
    assert _detect("server CORP\\jsmith logged in") == {"CORP": "HOSTNAME", "jsmith": "USERNAME"}


def test_labeled_credentials_still_caught():
    creds = [v for t, v in _hits("pwd=Jackhoffmaster1!&x=1")
             if t == "CREDENTIAL"]
    assert "Jackhoffmaster1!" in creds


# -- found by the eval gate (tests/test_evalkit.py) ---------------------------
def _detect(text):
    from anonproxy.detectors.regex_detector import detect
    return {m.text: m.entity_type for m in detect(text)}


def test_digit_run_inside_a_hash_is_not_a_payment_card():
    # 1383680980462 is Luhn-valid; claimed as a card it blocked the HASH rule
    # and the other 19 hex characters went out in clear.
    ntlm = "f1e1acfb78f63ded1383680980462c1a"
    assert _detect(f"\t * NTLM     : {ntlm}\n") == {ntlm: "HASH"}
    pair = "aad3b435b51404eeaad3b435b51404ee:8a2267267423419d8511a160d2ad4426"
    assert _detect(f"Administrator:500:{pair}:::") == {pair: "HASH"}


def test_real_payment_cards_are_still_caught():
    for text, card in [('{"card":"4111 1111 1111 1111"}', "4111 1111 1111 1111"),
                       ("pan=4111111111111111&cvv=123", "4111111111111111"),
                       ("card 5500-0000-0000-0004.", "5500-0000-0000-0004"),
                       ("cc_4111111111111111", "4111111111111111")]:
        assert _detect(text).get(card) == "PAYMENT_CARD", text


def test_uppercase_fqdns_are_domains():
    found = _detect("-[AdminTo]-> GIT10.NITNET.INTRA\nrealm CORP.LOCAL, kdc dc01.CORP.LOCAL, "
                    "SRV-CITRIX-11.AD.TAVTRADE.IO")
    assert found == {"GIT10.NITNET.INTRA": "DOMAIN", "CORP.LOCAL": "DOMAIN", "dc01.CORP.LOCAL": "DOMAIN",
                     "SRV-CITRIX-11.AD.TAVTRADE.IO": "DOMAIN"}


def test_camelcase_member_access_is_not_a_domain():
    trace = ("at System.IO.File.ReadAllText(String path)\n at System.Net.Http.HttpClient.Send()\n"
             "var x = User.Id; Console.In.ReadLine(); time.Local; Thread.Me")
    assert _detect(trace) == {}


# -- literal backslash escapes (JSON nested in a string, serialized bodies) ----
def _engine():
    from anonproxy.evalkit import harness
    return harness.build_engine("regex")


def test_values_glued_to_a_literal_escape_are_caught_and_round_trip():
    e = _engine()
    ntlm = "8846f7eaee8fb117ad06bdd830b7586c"
    for text, secret in [("Host is up\\n10.10.10.5 open", "10.10.10.5"),
                         ("a\\r\\n" + ntlm + " b", ntlm),
                         ("k\\tjohn@acme.sk", "john@acme.sk"),
                         ('{\\"out\\":\\"up\\\\n10.10.10.5 ok\\"}', "10.10.10.5")]:   # double-escaped
        anon = e.anonymize(text)
        assert secret not in anon, text
        assert e.deanonymize(anon) == text


def test_line_anchored_rules_fire_in_serialized_bodies():
    e = _engine()
    text = "HTTP/1.1 200 OK\\r\\nSet-Cookie: wp_sec_ab12=nickkilla7Czx9; path=/\\r\\nServer: nginx"
    assert "nickkilla7Czx9" not in e.anonymize(text)


def test_escape_letter_is_not_swallowed_into_the_value():
    e = _engine()
    text = "scan\\ndc01.acme.local is up; dc01.acme.local again"
    assert e.detect(text) == {"dc01.acme.local": "DOMAIN"}
    anon = e.anonymize(text)
    surrogate = e.vault.surrogate_for("dc01.acme.local")
    assert anon == f"scan\\n{surrogate} is up; {surrogate} again"


def test_real_hosts_starting_with_an_escape_letter_are_kept_whole():
    e = _engine()
    # appears on its own as well -> it is a real name, not "\\n" + dc01
    assert "ndc01.acme.local" in e.detect("ndc01.acme.local and x\\ndc01.acme.local")
    # UNC path: the double backslash is not an escape
    anon = e.anonymize("copy \\\\nas01.corp.local\\backup\\x.bak")
    assert "as01.corp.local" not in anon and "nas01" not in anon


def test_windows_paths_are_left_alone():
    e = _engine()
    for text in ["C:\\Data\\natalie\\notes.txt", "type C:\\temp\\run.log", "D:\\tools\\nmap\\nmap.exe -sV"]:
        assert e.anonymize(text) == text
    # a profile folder is an account name: replaced, the rest of the path stays
    anon = e.anonymize("C:\\Users\\natalie\\notes.txt")
    assert anon.startswith("C:\\Users\\") and anon.endswith("\\notes.txt") and "natalie" not in anon


# -- floor false positives found by the eval harness ---------------------------
def test_whoami_table_underline_is_not_a_session_token():
    text = "User Name          SID\n================== =============================================\n"
    assert _detect(text) == {}


def test_session_field_needs_a_token_looking_value():
    assert _detect("Session           : RemoteInteractive from 2\nSession : Interactive from 1") == {}
    assert _detect("session=9f8a7b6c5d4e3f2a") == {"9f8a7b6c5d4e3f2a": "TOKEN"}
    assert _detect("sid: s3ss10nvalue") == {"s3ss10nvalue": "TOKEN"}
    long_letters = "AbCdEfGhIjKlMnOpQrStUvWxYz"
    assert _detect(f"session={long_letters}") == {long_letters: "TOKEN"}
    assert _detect("PHPSESSID=abcdefghij") == {"abcdefghij": "TOKEN"}       # unambiguous names stay loose


def test_reference_site_urls_are_not_client_data():
    assert _detect("Starting Nmap 7.94SVN ( https://nmap.org ) at 2026-01-01 10:00") == {}
    assert _detect('xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"') == {}
    assert _detect("see https://nvd.nist.gov/vuln/detail/CVE-2021-44228") == {}
    assert "https://portal.acme.sk/login" in _detect("open https://portal.acme.sk/login")
    assert "https://github.com/acme-corp/internal" in _detect("clone https://github.com/acme-corp/internal")


def test_domain_account_placeholders_and_builtins_survive():
    assert _detect("[*] Dumping Domain Credentials (domain\\uid:rid:lmhash:nthash)") == {}
    assert _detect("running as NT AUTHORITY\\SYSTEM, member of BUILTIN\\Administrators") == {}
    assert _detect("ACME\\jsmith logged on") == {"ACME": "HOSTNAME", "jsmith": "USERNAME"}


def test_wellknown_group_keeps_its_name_but_loses_the_domain():
    assert _detect("Enrollment Rights : ACME\\Domain Users") == {"ACME": "HOSTNAME"}
    assert _detect("DOMAIN ADMINS@ACME.LOCAL -[MemberOf]-> x") == {"ACME.LOCAL": "DOMAIN"}
    assert _detect("JSMITH@ACME.LOCAL") == {"JSMITH@ACME.LOCAL": "EMAIL_ADDRESS"}
    assert _detect("mail my.users@acme.com") == {"my.users@acme.com": "EMAIL_ADDRESS"}


def test_uid_pairs_and_log_dates_are_not_ipv6():
    assert _detect("jnovak:x:1000:1000:Jan Novak,,,:/home/jnovak:/bin/bash") == {}
    assert _detect('[25/Nov/2026:21:30:18 +0100] "GET / HTTP/1.1"') == {}
    for ip in ("2001:0db8:85a3:0000:0000:8a2e:0370:7334", "fe80::1ff:fe23:4567:890a"):
        assert _detect(f"addr {ip} end") == {ip: "IP_ADDRESS"}


def test_nopasswd_is_not_a_password_label():
    assert _detect("    (ALL) NOPASSWD: /usr/bin/rsync") == {}
    for text, secret in [("password: Summer2024!", "Summer2024!"), ("userPassword: Secret123", "Secret123"),
                         ("DB_PASSWORD=abc12345", "abc12345"), ("sshpass=Tr0ub4dor", "Tr0ub4dor")]:
        assert _detect(text) == {secret: "CREDENTIAL"}, text


def test_masked_or_empty_secrets_are_left_alone():
    for value in ("********", "(null)", "<redacted>", "xxxxxxxx", "[hidden]"):
        assert _detect(f"password: {value}") == {}, value


def test_sudo_log_fields_are_not_cookies():
    line = "sudo: jnovak : TTY=pts/0 ; PWD=/home/jnovak ; USER=root ; COMMAND=/usr/bin/vim /etc/shadow"
    found = _detect(line)
    assert "root " not in found and not any("vim" in k for k in found)
    cookies = _detect("Cookie: theme=dark; session_x=Zm9vYmFyMTIz; lang=en-US")
    assert {"dark", "Zm9vYmFyMTIz", "en-US"} <= set(cookies)


def test_password_prompt_does_not_swallow_the_next_line():
    assert _detect("jnovak@web01's password: \nPermission denied, please try again.") == {}
    assert _detect("Password:\nSTATUS_ACCESS_DENIED") == {}
    assert _detect("\t * Password : Leto2025!") == {"Leto2025!": "CREDENTIAL"}


def test_sid_parts_and_filetimes_are_not_payment_cards():
    assert _detect("ACME\\jnovak S-1-5-21-8722334415-8626301068-3648791234-1105") == {
        "ACME": "HOSTNAME", "jnovak": "USERNAME"}
    assert _detect("lastLogon: 134112345678901237") == {}
    for card in ("4111111111111111", "4111 1111 1111 1111", "5500-0000-0000-0004", "3782 822463 10005"):
        assert _detect(f"card {card} ok") == {card: "PAYMENT_CARD"}, card


def test_script_paths_are_not_domains():
    assert _detect("CMD (/opt/Finance/sync.sh web01)") == {}
    assert _detect("fetch get.acme.sh now") == {"get.acme.sh": "DOMAIN"}


def test_scope_operator_is_not_a_credential_separator():
    assert _detect("mimikatz # token::elevate\nuse secret::Key; pass::through") == {}
    assert _detect("token: ghs_onlyAnExample12") == {"ghs_onlyAnExample12": "CREDENTIAL"}
    assert _detect("password:=Leto2025!") == {"Leto2025!": "CREDENTIAL"}


def test_builtin_accounts_are_not_usernames_but_are_still_passwords():
    assert _detect("sudo: USER=root ; user=Administrator login=anonymous") == {}
    assert _detect("user=jnovak") == {"jnovak": "USERNAME"}
    assert _detect("password=administrator") == {"administrator": "CREDENTIAL"}


def test_ad_certificate_authority_names_give_up_domain_and_server():
    out = ("    CA Name      : ORAROS-ORAROS-DC4-CA\n    DNS Name     : dc4.oraros.lan\n"
           "    Certificate Subject : CN=ORAROS-ORAROS-DC4-CA, DC=oraros, DC=lan\n")
    found = _detect(out)
    assert found.get("ORAROS-ORAROS-DC4") == "HOSTNAME"
    assert _detect("certipy req -u x -ca CORP-DC01-CA -template User").get("CORP-DC01") == "HOSTNAME"
    assert _detect("issuer=DC = local, DC = corp, CN = corp-SRV-PKI-04-CA").get("corp-SRV-PKI-04") == "HOSTNAME"
    assert _detect("the CA is ACME-CA01-CA, ask IT").get("ACME-CA01") == "HOSTNAME"      # bare
    assert _detect("CA Name : ACMECA-CA").get("ACMECA") == "HOSTNAME"                       # single part, in context


def test_generic_ca_role_names_and_lowercase_suffixes_are_left_alone():
    for text in ("chain: Issuing-Root-CA -> Enterprise-Sub-CA", "region us-west-ca is down", "CN=Root-CA",
                 "CA Name : Enterprise-Root-CA"):
        assert _detect(text) == {}, text


def test_values_glued_to_a_one_letter_option_are_replaced():
    from anonproxy.detectors import Match
    from anonproxy.evalkit import harness

    class Stub:
        name, floor, calibrated = "stub", False, False

        def available(self):
            return True

        def detect(self, text):
            return [Match(text=v, entity_type=t, source="stub") for v, t in
                    (("Leto2025!", "CREDENTIAL"), ("svc_backup", "USERNAME"), ("db-prod-3", "HOSTNAME")) if v in text]

        def status(self):
            return {"available": True}

    e = harness.build_engine("regex")
    e.detectors.append(Stub())
    text = "mysql -usvc_backup -pLeto2025! -hdb-prod-3 && sshpass -p 'Leto2025!' ssh x"
    anon = e.anonymize(text)
    assert not any(v in anon for v in ("svc_backup", "Leto2025!", "db-prod-3")), anon
    assert anon.startswith("mysql -u") and " -p" in anon and " -h" in anon      # the flags survive
    assert e.deanonymize(anon) == text
    # a value is not carved out of a longer option or word
    e2 = harness.build_engine("regex")
    e2.detectors.append(Stub())
    assert e2.anonymize("run --usvc_backup and x-pLeto2025!x") == "run --usvc_backup and x-pLeto2025!x"


def test_backslash_paths_are_not_domain_accounts():
    for text in (r"copy scripts\run.ps1 C:\Windows\System32\drivers",
                 r"reg save HKLM\SAM sam.hiv; HKCU\Software\Microsoft",
                 r"Program Files\Common Files", r"IIS APPPOOL\DefaultAppPool and NT SERVICE\MSSQLSERVER",
                 r"C:\Users\Public\x C:\Users\Administrator\y C:\Users\Default\z", r"my-dir\sub-dir\file",
                 "GET /users/profile HTTP/1.1", "GET /Users/Login?next=/home/dashboard HTTP/1.1"):
        assert _detect(text) == {}, text
    assert _detect(r"ACME\jsmith logged on, also ACME\first.last") == {
        "ACME": "HOSTNAME", "jsmith": "USERNAME", "first.last": "USERNAME"}


def test_windows_profile_folder_gives_the_account_name():
    assert _detect(r"C:\Users\istvan_dvorak\Desktop\notes.txt") == {"istvan_dvorak": "USERNAME"}
    assert _detect(r"profile at C:\Users\jan.novak.") == {"jan.novak": "USERNAME"}
    assert _detect(r"D:\Shares\Users\jnovak and c:/Users/mkovac/x") == {"jnovak": "USERNAME", "mkovac": "USERNAME"}
    assert _detect(r"C:\Documents and Settings\tnovak\NTUSER.DAT") == {"tnovak": "USERNAME"}
    assert _detect(r'{"path":"C:\\Users\\jnovak\\AppData"}') == {"jnovak": "USERNAME"}


def test_unc_path_gives_the_server_and_keeps_the_share():
    assert _detect(r"dir \\DC-PROD-12\NETLOGON") == {"DC-PROD-12": "HOSTNAME"}
    assert _detect(r"\\nas01\share\backup.zip") == {"nas01": "HOSTNAME"}
    assert _detect(r'{"unc":"\\\\fs01\\share"}') == {"fs01": "HOSTNAME"}
    assert _detect(r"net use \\10.0.0.5\C$") == {"10.0.0.5": "IP_ADDRESS"}
    assert _detect(r"\\fs01.corp.local\dfs") == {"fs01.corp.local": "DOMAIN"}
    assert _detect(r"\\.\pipe\spoolss and \\?\C:\x and \\localhost\c$") == {}


def test_json_escaped_domain_account():
    assert _detect(r'{"who":"ACME\\jsmith","by":"ACME\\tnovak"}') == {
        "ACME": "HOSTNAME", "jsmith": "USERNAME", "tnovak": "USERNAME"}
    assert _detect(r'"group":"ACME\\Domain Admins"') == {"ACME": "HOSTNAME"}
    assert _detect(r'"path":"C:\\Windows\\System32\\cmd.exe","rel":"scripts\\run.ps1"') == {}


def test_unc_and_profile_round_trip():
    from anonproxy.evalkit import harness
    e = harness.build_engine("regex")
    text = r"copy \\nas01\share\x.zip C:\Users\rnovak\Desktop && runas /user:ACME\jsmith cmd"
    anon = e.anonymize(text)
    assert not any(v in anon for v in ("nas01", "rnovak", "jsmith", "ACME")), anon
    assert r"\share\x.zip C:\Users" in anon and r"\Desktop" in anon
    assert e.deanonymize(anon) == text


def test_domain_and_account_get_separate_consistent_surrogates():
    from anonproxy.evalkit import harness
    e = harness.build_engine("regex")
    text = r'ACME\jsmith logged on; session of jsmith on WS-0142; {"who":"ACME\\jsmith"}; ACME\Domain Admins'
    anon = e.anonymize(text)
    user, host = e.vault.surrogate_for("jsmith"), e.vault.surrogate_for("ACME")
    assert anon.count(user) == 3 and anon.count(host) == 3            # one account, one domain, every spelling
    assert f"{host}\\{user} logged on" in anon and f'"{host}\\\\{user}"' in anon   # the DOMAIN\account shape survives
    assert "jsmith" not in anon and "ACME" not in anon and "Domain Admins" in anon
    assert e.deanonymize(anon) == text


def test_pairs_that_stay_whole_or_keep_a_builtin_account():
    # a word of its own is too common to replace everywhere: one value for the pair
    for pair in (r"ACME\backup", r"ACME\scanner", r"ACME\sa", r"AD\jsmith", r"ACME\john"):
        assert _detect(f"logon {pair} ok") == {pair: "USERNAME"}, pair
    assert _detect(r"ACME\root and ACME\SYSTEM") == {"ACME": "HOSTNAME"}        # everyone has these accounts
    assert _detect(r"corp.local\mkovac") == {"corp.local": "DOMAIN", "mkovac": "USERNAME"}
    assert _detect(r"WS-0142\localadm1") == {"WS-0142": "HOSTNAME", "localadm1": "USERNAME"}
    assert _detect(r"DOMAIN\user and domain\username") == {}


def test_path_components_after_an_escape_letter_are_not_accounts():
    from anonproxy.evalkit import harness
    e = harness.build_engine("regex")
    for text, gone in ((r"C:\Users\rnovak\Desktop\notes.txt", "rnovak"), (r"C:\Data\reports\new\tools", None),
                       (r'{"p":"C:\\Users\\rnovak\\Desktop","q":"D:\\tools\\nmap\\nmap.exe"}', "rnovak")):
        found = e.detect(text)
        assert set(found) == ({gone} if gone else set()), (text, found)
    share = r"\\DC03\Clients\Acme Motors\Icarus\notes.txt"       # "\notes" must not turn Motors\Icarus into an account
    assert e.detect(share) == {"DC03": "HOSTNAME"}
    # a doubled pair after a real serialized line break is still an account
    nested = r'{"out":"owner\nACME\\jsmith  rwx"}'
    assert e.detect(nested) == {"ACME": "HOSTNAME", "jsmith": "USERNAME"}
    assert e.deanonymize(e.anonymize(nested)) == nested
