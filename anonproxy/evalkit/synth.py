"""
Synthetic pentest corpus with exact labels.

Every sample is assembled from a template with *fabricated* entities slotted in,
so the character span of each sensitive value is known by construction — no
hand labelling and, crucially, no client data. The same file format is used for
training the contextual NER model and for scoring detector chains
(``python -m anonproxy.evalkit run``).

Two splits keep the measurement honest:

* ``train`` draws names, hostname roles, org stems and password words from one
  part of each vocabulary pool and only uses the shared templates.
* ``eval`` draws from the *other* part of every pool and adds held-out
  templates (tool outputs the model never saw), so a high score means the model
  generalised rather than memorised the generator.

Template mini-language (see ``Doc.f``):

    <<name:LABEL>>   insert kwargs["name"], record it as a sensitive span
    <<name>>         insert kwargs["name"], no label
    [[literal]]      insert the literal, record it as a must-survive span
                     (tool names, versions, CVE ids, timestamps, built-ins)

Paths are labelled per identifying component (the username or org inside the
path), not as one PATH blob: that keeps the structure the upstream model needs
and gives the same surrogate to ``jnovak`` wherever it appears.
"""
from __future__ import annotations

import json
import random
import re
import unicodedata
from dataclasses import dataclass, field

# Labels the regex floor is expected to catch on its own.
FLOOR_LABELS = ("IP_ADDRESS", "CIDR", "DOMAIN", "EMAIL_ADDRESS", "HASH", "TOKEN", "MAC_ADDRESS")
# Labels that need context — what the trained model has to learn.
CONTEXT_LABELS = ("HOSTNAME", "ORGANIZATION", "PERSON", "USERNAME", "CREDENTIAL")
ALL_LABELS = FLOOR_LABELS + CONTEXT_LABELS

_SLOT = re.compile(r"<<(\w+)(?::([A-Z_]+))?>>|\[\[(.+?)\]\]")


@dataclass
class Sample:
    id: str
    template: str
    split: str
    heldout: bool
    text: str
    spans: list[tuple[int, int, str]] = field(default_factory=list)
    keep: list[tuple[int, int]] = field(default_factory=list)

    def to_json(self) -> dict:
        return {
            "id": self.id, "template": self.template, "split": self.split,
            "heldout": self.heldout, "text": self.text,
            "spans": [{"start": s, "end": e, "label": lab} for s, e, lab in self.spans],
            "keep": [{"start": s, "end": e} for s, e in self.keep],
        }


class Doc:
    """Text builder that records the span of everything it is told is sensitive."""

    def __init__(self) -> None:
        self._buf: list[str] = []
        self._pos = 0
        self.spans: list[tuple[int, int, str]] = []
        self.keep: list[tuple[int, int]] = []

    def raw(self, s: str) -> "Doc":
        self._buf.append(s)
        self._pos += len(s)
        return self

    def ent(self, value: str, label: str) -> "Doc":
        start = self._pos
        self.raw(value)
        if value:
            self.spans.append((start, self._pos, label))
        return self

    def ok(self, value: str) -> "Doc":
        start = self._pos
        self.raw(value)
        if value:
            self.keep.append((start, self._pos))
        return self

    def f(self, template: str, **values) -> "Doc":
        last = 0
        for m in _SLOT.finditer(template):
            self.raw(template[last:m.start()])
            if m.group(3) is not None:
                self.ok(m.group(3))
            else:
                value = str(values[m.group(1)])
                if m.group(2) is None:
                    self.raw(value)
                else:
                    self.ent(value, m.group(2))
            last = m.end()
        self.raw(template[last:])
        return self

    @property
    def text(self) -> str:
        return "".join(self._buf)


# ---------------------------------------------------------------------------
# Vocabulary pools. Every 4th item is reserved for the eval split.
# ---------------------------------------------------------------------------
_FIRST = [
    "Jan", "Peter", "Martin", "Lucia", "Zuzana", "Marek", "Tomáš", "Michal", "Katarína", "Eva",
    "Juraj", "Andrej", "Mária", "Jana", "Pavol", "Ján", "Štefan", "Ľubomír", "Radoslav", "Veronika",
    "Petra", "Ondřej", "Jiří", "Tereza", "Lukáš", "Barbora", "Hans", "Klaus", "Anna", "Sabine",
    "Lukas", "Markus", "James", "Sarah", "David", "Emma", "Oliver", "Sophie", "Daniel", "Laura",
    "Robert", "Helen", "Thomas", "Julia", "Viktor", "Nina", "Adam", "Simona", "Filip", "Denisa",
    "Priya", "Wei", "Ahmed", "Elena", "Mateusz", "Agnieszka", "István", "Zsófia", "Dominik", "Kristína",
]
_LAST = [
    "Novák", "Horváth", "Kováč", "Varga", "Tóth", "Nagy", "Baláž", "Szabó", "Molnár", "Lukáč",
    "Kučera", "Procházka", "Dvořák", "Svoboda", "Černý", "Veselý", "Polák", "Hudec", "Urban", "Šimko",
    "Gregor", "Krajčí", "Bartoš", "Müller", "Schmidt", "Weber", "Fischer", "Wagner", "Becker", "Smith",
    "Johnson", "Brown", "Taylor", "Wilson", "Clarke", "Walker", "Hughes", "Edwards", "Kowalski", "Nowak",
    "Wiśniewski", "Kiss", "Farkas", "Patel", "Chen", "Hassan", "Petrov", "Ivanova", "Marková", "Kováčová",
    "Horváthová", "Nováková", "Sedlák", "Mihálik", "Oravec", "Ďurica", "Blaho", "Kollár", "Zeman", "Pokorný",
]
_ORG_A = [
    "Nor", "Kov", "Bran", "Meri", "Tav", "Hel", "Zel", "Dan", "Sla", "Vys", "Pod", "Kar", "Lum", "Ald",
    "Fen", "Gor", "Ist", "Jav", "Mor", "Pra", "Rad", "Sto", "Tre", "Vel", "Ora", "Bel", "Cas", "Dru",
    "Elb", "Fort", "Gal", "Hron", "Ipel", "Kys", "Lip", "Mag", "Nit", "Ond", "Pol", "Rim",
]
_ORG_B = [
    "vik", "ex", "tel", "dia", "ros", "var", "mont", "pol", "trans", "bank", "tech", "soft", "net",
    "gas", "med", "lab", "ton", "ina", "ova", "stav", "energo", "invest", "data", "plast", "chem",
    "log", "farm", "metal", "trade", "port",
]
_ORG_SUFFIX = [
    "", "", " Group", " Bank", " s.r.o.", " a.s.", " GmbH", " Ltd", " Holding", " Systems",
    " Insurance", " Poisťovňa", " Banka", " Energy", " Logistics", " AG", " Inc.", " Telecom",
]
_CODENAMES = [
    "Falcon", "Orion", "Atlas", "Borealis", "Citadel", "Delta", "Everest", "Phoenix", "Granit", "Helios",
    "Iris", "Jupiter", "Kestrel", "Lynx", "Mercury", "Nimbus", "Onyx", "Polaris", "Quartz", "Raven",
    "Sirius", "Tatra", "Umbra", "Vega", "Zenit", "Dunaj", "Kriváň", "Sokol", "Bobor", "Rysy",
]
_ROLES = [
    "DC", "FS", "SQL", "WEB", "APP", "MAIL", "EXCH", "PRINT", "BACKUP", "VPN", "JUMP", "CA", "SCCM",
    "WSUS", "FILE", "DB", "GIT", "CI", "ERP", "SAP", "CRM", "HR", "NAS", "ESX", "VEEAM", "PROXY",
    "MGMT", "DEV", "TEST", "INTRANET", "ADFS", "RDS", "CITRIX", "SIEM", "LOG", "MON", "PKI", "SFTP",
]
_SITES = ["BA", "KE", "PRG", "VIE", "BRN", "LON", "BER", "ZA", "BB", "MUC", "WAW", "BUD"]
_ENVS = ["PRD", "PROD", "DEV", "TST", "UAT", "STG"]
_SVC = [
    "svc_backup", "svc-sql", "sqlsvc", "svc_veeam", "svc-scan", "backup_adm", "svc_sccm", "svc-web",
    "svc_ldap", "svc-monitor", "svc_jenkins", "sa_deploy", "svc-print", "svc_adfs", "svc-sap", "svc_exch",
]
_PW_WORDS = [
    "Summer", "Winter", "Spring", "Autumn", "Leto", "Zima", "Jesen", "Heslo", "Welcome", "Password",
    "Passw0rd", "Qwerty", "Bratislava", "Kosice", "Praha", "Slovan", "Tatry", "Dragon", "Monkey", "Admin",
    "Letmein", "Sommer", "Passwort", "Football", "Hokej", "Vianoce", "Sunshine", "Monday", "Changeme", "Secret",
]
_PW_SYMS = ["!", "!", "!", "@", "#", "$", "*", ".", "?", "!!", "123!", ""]
_AD_TLDS = ["local", "corp", "internal", "lan", "intra"]
_WEB_TLDS = ["sk", "cz", "com", "de", "eu", "io", "net", "at", "pl", "hu"]
_SHARES = ["Finance", "HR", "IT", "Backups", "Projects", "Scans", "Public", "Legal", "Clients", "Install"]
_FILES = [
    "passwords.xlsx", "vpn-config.ovpn", "backup.bak", "payroll_2026.xlsx", "network-diagram.vsdx",
    "unattend.xml", "web.config", "id_rsa", "notes.txt", "kdbx-export.csv", "contracts.zip",
]


def _pool(items: list[str], split: str) -> list[str]:
    if split == "eval":
        return [x for i, x in enumerate(items) if i % 4 == 0]
    return [x for i, x in enumerate(items) if i % 4 != 0]


def _ascii(s: str) -> str:
    out = unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode()
    return out.replace("l'", "l").replace("'", "")


@dataclass
class Person:
    first: str
    last: str
    user: str
    email: str

    @property
    def name(self) -> str:
        return f"{self.first} {self.last}"


@dataclass
class Host:
    name: str
    ip: str
    role: str


class Ctx:
    """One fabricated engagement: an org, its naming conventions, people, hosts."""

    def __init__(self, r: random.Random, split: str):
        self.r = r
        self.split = split
        stem = r.choice(_pool(_ORG_A, split)) + r.choice(_pool(_ORG_B, split))
        self.org = stem + r.choice(_ORG_SUFFIX)
        self.slug = _ascii(stem).lower()
        self.netbios = self.slug[: r.randint(4, 8)].upper()
        self.ad = f"{self.slug}.{r.choice(_AD_TLDS)}" if r.random() < 0.8 else f"ad.{self.slug}.{r.choice(_WEB_TLDS)}"
        self.web = f"{self.slug}.{r.choice(_WEB_TLDS)}"
        self.project = r.choice(_pool(_CODENAMES, split))
        self.net = f"{r.choice([10, 10, 10, 172, 192])}"
        if self.net == "10":
            self.net = f"10.{r.randint(0, 250)}.{r.randint(0, 250)}"
        elif self.net == "172":
            self.net = f"172.{r.randint(16, 31)}.{r.randint(0, 250)}"
        else:
            self.net = f"192.168.{r.randint(0, 250)}"
        self._user_style = r.randrange(6)
        self._host_style = r.randrange(7)
        self.people = [self._person() for _ in range(r.randint(6, 10))]
        self.hosts = [self._host() for _ in range(r.randint(6, 10))]
        self.svc = r.sample(_SVC, 3)

    # -- people ------------------------------------------------------------
    def _person(self) -> Person:
        r = self.r
        first = r.choice(_pool(_FIRST, self.split))
        last = r.choice(_pool(_LAST, self.split))
        f, la = _ascii(first).lower(), _ascii(last).lower()
        user = [
            f"{f[0]}{la}", f"{f}.{la}", f"{la}{f[0]}", f"{f[0]}.{la}", f"{la}", f"{f[:3]}{la[:3]}",
        ][self._user_style]
        if r.random() < 0.15:
            user += str(r.randint(1, 9))
        return Person(first, last, user, f"{f}.{la}@{self.web}")

    # -- hosts -------------------------------------------------------------
    def _host(self) -> Host:
        r = self.r
        role = r.choice(_pool(_ROLES, self.split))
        n = r.randint(1, 12)
        style = self._host_style if r.random() < 0.8 else r.randrange(7)
        name = [
            f"{role}{n:02d}",
            f"{role}-{r.choice(_ENVS)}-{n:02d}",
            f"{r.choice(_SITES)}{role}{n:02d}",
            f"{self.netbios[:3]}-{role}-{n}",
            f"{role.lower()}{n:02d}",
            f"srv-{role.lower()}-{n:02d}",
            f"{role.lower()}-{r.choice(_ENVS).lower()}-{n}",
        ][style]
        return Host(name, f"{self.net}.{r.randint(2, 250)}", role)

    def workstation(self, p: Person | None = None) -> str:
        r = self.r
        p = p or self.person()
        return r.choice([
            f"WS-{p.user.upper().replace('.', '')}", f"NB{r.randint(10000, 99999)}", f"PC-{r.randint(1000, 9999)}",
            f"LT-{p.user.replace('.', '')}", "DESKTOP-" + "".join(r.choices("ABCDEFGHJKLMNPQRSTUVWXYZ0123456789", k=7)),
        ])

    # -- pickers -----------------------------------------------------------
    def person(self) -> Person:
        return self.r.choice(self.people)

    def host(self) -> Host:
        return self.r.choice(self.hosts)

    def fqdn(self, h: Host) -> str:
        return f"{h.name.lower()}.{self.ad}"

    def password(self) -> str:
        r = self.r
        k = r.randrange(8)
        word = r.choice(_pool(_PW_WORDS, self.split))
        year = r.choice(["2023", "2024", "2025", "2026", "24", "25", "26", "123", "1", "01"])
        if k <= 2:
            return f"{word}{year}{r.choice(_PW_SYMS)}"
        if k == 3:
            return f"{self.slug.capitalize()}{year}{r.choice(_PW_SYMS)}"
        if k == 4:
            return f"{word}@{year}"
        if k == 5:
            leet = word.replace("a", "@").replace("o", "0").replace("e", "3").replace("s", "$")
            return f"{leet}{r.randint(1, 99)}"
        if k == 6:
            return "".join(r.choices("abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^*-_", k=r.randint(10, 18)))
        return "-".join(r.choice(_pool(_PW_WORDS, self.split)).lower() for _ in range(3))

    def ntlm(self) -> str:
        return "".join(self.r.choices("0123456789abcdef", k=32))

    def mac(self) -> str:
        return ":".join("".join(self.r.choices("0123456789ABCDEF", k=2)) for _ in range(6))

    def ts(self) -> str:
        r = self.r
        return f"2026-{r.randint(1, 12):02d}-{r.randint(1, 28):02d} {r.randint(0, 23):02d}:{r.randint(0, 59):02d}:{r.randint(0, 59):02d}"


# ---------------------------------------------------------------------------
# Templates
# ---------------------------------------------------------------------------
_TEMPLATES: list[tuple[str, bool, callable]] = []


def template(heldout: bool = False):
    def deco(fn):
        _TEMPLATES.append((fn.__name__.removeprefix("t_"), heldout, fn))
        return fn
    return deco


@template()
def t_nmap(d: Doc, c: Ctx) -> None:
    r = c.r
    d.f("Starting [[Nmap 7.94SVN]] ( https://nmap.org ) at <<ts>>\n", ts=c.ts())
    for h in r.sample(c.hosts, r.randint(1, 3)):
        d.f("Nmap scan report for <<fqdn:DOMAIN>> (<<ip:IP_ADDRESS>>)\nHost is up (0.00<<lat>>s latency).\n",
            fqdn=c.fqdn(h), ip=h.ip, lat=r.randint(10, 99))
        d.raw("PORT     STATE SERVICE       VERSION\n")
        d.f(r.choice([
            "445/tcp  open  [[microsoft-ds]]  [[Microsoft Windows Server 2019]]\n"
            "3389/tcp open  ms-wbt-server [[Microsoft Terminal Services]]\n",
            "22/tcp   open  ssh           [[OpenSSH 8.9p1]] Ubuntu 3ubuntu0.6\n"
            "443/tcp  open  ssl/http      [[nginx 1.24.0]]\n",
            "88/tcp   open  kerberos-sec  [[Microsoft Windows Kerberos]]\n"
            "389/tcp  open  ldap          [[Microsoft Windows Active Directory LDAP]]\n",
            "1433/tcp open  ms-sql-s      [[Microsoft SQL Server 2019]] 15.00.2000\n"
            "80/tcp   open  http          [[Microsoft IIS httpd 10.0]]\n",
        ]))
        if r.random() < 0.7:
            d.f("Service Info: Host: <<name:HOSTNAME>>; OS: Windows; CPE: cpe:/o:microsoft:windows\n",
                name=h.name.upper())
        if r.random() < 0.5:
            d.f("| rdp-ntlm-info:\n|   Target_Name: <<nb:HOSTNAME>>\n|   NetBIOS_Computer_Name: <<name:HOSTNAME>>\n"
                "|   DNS_Domain_Name: <<ad:DOMAIN>>\n|_  Product_Version: [[10.0.17763]]\n",
                nb=c.netbios, name=h.name.upper(), ad=c.ad)
        d.raw("\n")


@template()
def t_netexec(d: Doc, c: Ctx) -> None:
    r = c.r
    h = c.host()
    tool = r.choice(["netexec", "nxc", "crackmapexec"])
    d.f(f"$ [[{tool}]] smb <<ip:IP_ADDRESS>> -u users.txt -p '<<pw:CREDENTIAL>>' --continue-on-success\n",
        ip=h.ip, pw=(spray := c.password()))
    d.f("SMB  <<ip:IP_ADDRESS>>  445  <<name:HOSTNAME>>  [*] [[Windows Server 2019 Standard 17763 x64]] "
        "(name:<<name2:HOSTNAME>>) (domain:<<ad:DOMAIN>>) (signing:True) (SMBv1:False)\n",
        ip=h.ip, name=h.name.upper(), name2=h.name.upper(), ad=c.ad)
    for p in r.sample(c.people, r.randint(2, 4)):
        if r.random() < 0.4:
            d.f("SMB  <<ip:IP_ADDRESS>>  445  <<name:HOSTNAME>>  [+] <<ad:DOMAIN>>\\<<user:USERNAME>>:<<pw:CREDENTIAL>>"
                "<<pwn>>\n", ip=h.ip, name=h.name.upper(), ad=c.ad, user=p.user, pw=spray,
                pwn=r.choice(["", " (Pwn3d!)"]))
        else:
            d.f("SMB  <<ip:IP_ADDRESS>>  445  <<name:HOSTNAME>>  [-] <<ad:DOMAIN>>\\<<user:USERNAME>>:<<pw:CREDENTIAL>> "
                "[[STATUS_LOGON_FAILURE]]\n", ip=h.ip, name=h.name.upper(), ad=c.ad, user=p.user, pw=spray)


@template()
def t_secretsdump(d: Doc, c: Ctx) -> None:
    r = c.r
    h = c.host()
    p0 = c.person()
    d.f("$ [[secretsdump.py]] <<nb:HOSTNAME>>/<<user:USERNAME>>:'<<pw:CREDENTIAL>>'@<<ip:IP_ADDRESS>>\n",
        nb=c.netbios, user=p0.user, pw=c.password(), ip=h.ip)
    d.raw("[*] Dumping Domain Credentials (domain\\uid:rid:lmhash:nthash)\n[*] Using the DRSUAPI method to get NTDS.DIT secrets\n")
    d.f("<<ad:DOMAIN>>\\[[Administrator]]:500:<<h:HASH>>:::\n", ad=c.ad, h=f"aad3b435b51404eeaad3b435b51404ee:{c.ntlm()}")
    d.f("[[krbtgt]]:502:<<h:HASH>>:::\n", h=f"aad3b435b51404eeaad3b435b51404ee:{c.ntlm()}")
    for i, p in enumerate(r.sample(c.people, r.randint(2, 5))):
        d.f("<<ad:DOMAIN>>\\<<user:USERNAME>>:<<rid>>:<<h:HASH>>:::\n", ad=c.ad, user=p.user, rid=1103 + i,
            h=f"aad3b435b51404eeaad3b435b51404ee:{c.ntlm()}")
    d.f("<<name:HOSTNAME>>$:1000:<<h:HASH>>:::\n", name=h.name.upper(), h=f"aad3b435b51404eeaad3b435b51404ee:{c.ntlm()}")


@template()
def t_ldapsearch(d: Doc, c: Ctx) -> None:
    r = c.r
    dn = ",".join(f"DC={x}" for x in c.ad.split("."))
    d.f("# extended LDIF\n# base <<<dn>>> with scope subtree\n#\n\n", dn=dn)
    for p in r.sample(c.people, r.randint(2, 3)):
        d.f("dn: CN=<<name:PERSON>>,OU=Users,OU=<<site>>,<<dn>>\n", name=p.name, site=r.choice(_SITES), dn=dn)
        d.f("cn: <<name:PERSON>>\nsn: <<last:PERSON>>\ngivenName: <<first:PERSON>>\n",
            name=p.name, last=p.last, first=p.first)
        d.f("sAMAccountName: <<user:USERNAME>>\nuserPrincipalName: <<upn:EMAIL_ADDRESS>>\nmail: <<mail:EMAIL_ADDRESS>>\n",
            user=p.user, upn=f"{p.user}@{c.ad}", mail=p.email)
        if r.random() < 0.4:
            d.f("description: <<note>> <<pw:CREDENTIAL>>\n",
                note=r.choice(["temp pw", "initial password", "heslo:", "new starter, pass", "reset to"]), pw=c.password())
        d.f("memberOf: CN=[[Domain Users]],CN=Users,<<dn>>\nlastLogon: <<n>>\n\n", dn=dn, n=r.randint(10**17, 10**18))


@template()
def t_kerbrute(d: Doc, c: Ctx) -> None:
    r = c.r
    h = c.host()
    d.f("$ [[kerbrute]] userenum -d <<ad:DOMAIN>> --dc <<ip:IP_ADDRESS>> users.txt\n\n", ad=c.ad, ip=h.ip)
    d.f("<<ts>> >  Using KDC(s):\n<<ts2>> >   <<ip:IP_ADDRESS>>:88\n\n", ts=c.ts(), ts2=c.ts(), ip=h.ip)
    for p in r.sample(c.people, r.randint(3, 6)):
        d.f("<<ts>> >  [+] VALID USERNAME:\t <<upn:EMAIL_ADDRESS>>\n", ts=c.ts(), upn=f"{p.user}@{c.ad}")
    d.f("<<ts>> >  Done! Tested <<n>> usernames (<<m>> valid) in 2.<<k>> seconds\n",
        ts=c.ts(), n=r.randint(100, 9000), m=r.randint(3, 40), k=r.randint(100, 999))


@template()
def t_responder(d: Doc, c: Ctx) -> None:
    r = c.r
    for _ in range(r.randint(1, 3)):
        p = c.person()
        d.f("[SMB] NTLMv2-SSP Client   : <<ip:IP_ADDRESS>>\n[SMB] NTLMv2-SSP Username : <<nb:HOSTNAME>>\\<<user:USERNAME>>\n",
            ip=f"{c.net}.{r.randint(20, 250)}", nb=c.netbios, user=p.user)
        d.f("[SMB] NTLMv2-SSP Hash     : <<user:USERNAME>>::<<nb:HOSTNAME>>:<<a>>:<<h:HASH>>:0101000000000000<<b>>\n",
            user=p.user, nb=c.netbios, a="".join(r.choices("0123456789abcdef", k=16)), h=c.ntlm().upper(),
            b="".join(r.choices("0123456789ABCDEF", k=60)))
    d.f("[*] [LLMNR]  Poisoned answer sent to <<ip:IP_ADDRESS>> for name <<name:HOSTNAME>>\n",
        ip=f"{c.net}.{r.randint(20, 250)}", name=c.host().name.lower())


@template()
def t_hashcat(d: Doc, c: Ctx) -> None:
    r = c.r
    d.raw("$ ")
    d.f("[[hashcat]] -m 1000 ntds.hashes [[rockyou.txt]] -r [[best64.rule]] --show --username\n")
    for p in r.sample(c.people, r.randint(3, 6)):
        if r.random() < 0.5:
            d.f("<<user:USERNAME>>:<<h:HASH>>:<<pw:CREDENTIAL>>\n", user=p.user, h=c.ntlm(), pw=c.password())
        else:
            d.f("<<h:HASH>>:<<pw:CREDENTIAL>>\n", h=c.ntlm(), pw=c.password())


@template()
def t_net_user(d: Doc, c: Ctx) -> None:
    r = c.r
    p = c.person()
    h = c.host()
    d.f("C:\\Users\\<<user:USERNAME>>> net user <<user2:USERNAME>> /domain\n", user=p.user, user2=p.user)
    d.f("The request will be processed at a domain controller for domain <<ad:DOMAIN>>.\n\n", ad=c.ad)
    d.f("User name                    <<user:USERNAME>>\nFull Name                    <<name:PERSON>>\n",
        user=p.user, name=p.name)
    d.f("Comment                      <<c>>\nAccount active               Yes\nPassword last set            <<ts>>\n",
        c=r.choice(["", "IT department", "Finance", "external contractor", "HelpDesk L2"]), ts=c.ts())
    d.f("Workstations allowed         <<ws:HOSTNAME>>\nLogon script                 \\\\<<dc:HOSTNAME>>\\NETLOGON\\logon.bat\n",
        ws=c.workstation(p), dc=h.name.upper())
    d.f("Local Group Memberships      *[[Remote Desktop Users]]\nGlobal Group memberships     *[[Domain Users]]"
        "         *<<grp>>\nThe command completed successfully.\n", grp=r.choice(["VPN-Users", "IT-Admins", "Finance-RW"]))


@template()
def t_whoami(d: Doc, c: Ctx) -> None:
    r = c.r
    p = c.person()
    ws = c.workstation(p)
    d.f("PS C:\\Users\\<<user:USERNAME>>\\Desktop> whoami /all\n\nUSER INFORMATION\n----------------\n\n", user=p.user)
    d.f("User Name          SID\n================== =============================================\n")
    d.f("<<nb:HOSTNAME>>\\<<user:USERNAME>> S-1-5-21-<<a>>-<<b>>-<<e>>-<<rid>>\n\n", nb=c.netbios.lower(), user=p.user,
        a=r.randint(10**8, 10**10), b=r.randint(10**8, 10**10), e=r.randint(10**8, 10**10), rid=r.randint(1100, 9999))
    d.f("PS C:\\Users\\<<user:USERNAME>>\\Desktop> ipconfig /all\n\n   Host Name . . . . . . . . . . . . : <<ws:HOSTNAME>>\n",
        user=p.user, ws=ws)
    d.f("   Primary Dns Suffix  . . . . . . . : <<ad:DOMAIN>>\n   Physical Address. . . . . . . . . : <<mac:MAC_ADDRESS>>\n",
        ad=c.ad, mac=c.mac().replace(":", "-"))
    d.f("   IPv4 Address. . . . . . . . . . . : <<ip:IP_ADDRESS>>(Preferred)\n   DNS Servers . . . . . . . . . . . : <<dns:IP_ADDRESS>>\n",
        ip=f"{c.net}.{r.randint(20, 250)}", dns=c.host().ip)


@template()
def t_linux_enum(d: Doc, c: Ctx) -> None:
    r = c.r
    h = c.host()
    ppl = r.sample(c.people, 3)
    d.f("<<user:USERNAME>>@<<host:HOSTNAME>>:~$ cat /etc/passwd | grep sh$\n", user=ppl[0].user, host=h.name.lower())
    d.f("[[root]]:x:0:0:root:/root:/bin/bash\n")
    for i, p in enumerate(ppl):
        d.f("<<user:USERNAME>>:x:<<uid>>:<<uid>>:<<name:PERSON>>,,,:/home/<<user2:USERNAME>>:/bin/bash\n",
            user=p.user, uid=1000 + i, name=_ascii(p.name), user2=p.user)
    d.f("<<user:USERNAME>>@<<host:HOSTNAME>>:~$ sudo -l\n", user=ppl[0].user, host=h.name.lower())
    d.f("User <<user:USERNAME>> may run the following commands on <<host:HOSTNAME>>:\n    (ALL) NOPASSWD: [[/usr/bin/rsync]]\n",
        user=ppl[0].user, host=h.name.lower())
    if r.random() < 0.6:
        d.f("<<user:USERNAME>>@<<host:HOSTNAME>>:~$ cat /home/<<u2:USERNAME>>/.bash_history | tail -3\n",
            user=ppl[0].user, host=h.name.lower(), u2=ppl[1].user)
        d.f("mysql -u <<u:USERNAME>> -p<<pw:CREDENTIAL>> -h <<db:HOSTNAME>>\nsshpass -p '<<pw2:CREDENTIAL>>' ssh <<u3:USERNAME>>@<<ip:IP_ADDRESS>>\n",
            u=r.choice(c.svc), pw=c.password(), db=c.host().name.lower(), pw2=c.password(), u3=ppl[2].user, ip=c.host().ip)


@template()
def t_http_json(d: Doc, c: Ctx) -> None:
    r = c.r
    p = c.person()
    sub = r.choice(["portal", "api", "intranet", "app", "sso", "my"])
    d.f("GET /api/v2/users/<<id>> HTTP/1.1\nHost: <<host:DOMAIN>>\nUser-Agent: [[Mozilla/5.0]] (X11; Linux x86_64)\n",
        id=r.randint(100, 99999), host=f"{sub}.{c.web}")
    d.f("Accept: application/json\n\nHTTP/1.1 200 OK\nServer: [[nginx/1.24.0]]\nContent-Type: application/json\n\n")
    d.f('{"id":<<id>>,"fullName":"<<name:PERSON>>","firstName":"<<first:PERSON>>","lastName":"<<last:PERSON>>",',
        id=r.randint(100, 99999), name=p.name, first=p.first, last=p.last)
    d.f('"email":"<<mail:EMAIL_ADDRESS>>","company":"<<org:ORGANIZATION>>","department":"<<dep>>",',
        mail=p.email, org=c.org, dep=r.choice(["Finance", "IT", "Sales", "Legal", "HR"]))
    d.f('"manager":{"displayName":"<<mgr:PERSON>>","sam":"<<sam:USERNAME>>"},"role":"<<role>>","active":true}\n',
        mgr=(m := c.person()).name, sam=m.user, role=r.choice(["user", "admin", "auditor"]))


@template()
def t_config(d: Doc, c: Ctx) -> None:
    r = c.r
    db = c.host()
    if r.random() < 0.5:
        d.f("# <<org:ORGANIZATION>> <<proj:ORGANIZATION>> — production settings\n", org=c.org, proj=c.project)
        d.f("database:\n  host: <<fqdn:DOMAIN>>\n  port: 5432\n  user: <<u:USERNAME>>\n  password: <<pw:CREDENTIAL>>\n",
            fqdn=c.fqdn(db), u=r.choice(c.svc), pw=c.password())
        d.f("ldap:\n  url: ldaps://<<dc:DOMAIN>>:636\n  bind_dn: CN=<<svc:USERNAME>>,OU=Service,DC=<<a>>,DC=<<b>>\n",
            dc=c.fqdn(c.host()), svc=r.choice(c.svc), a=c.ad.split(".")[0], b=c.ad.split(".")[-1])
        d.f("  bind_pw: \"<<pw:CREDENTIAL>>\"\nsmtp:\n  relay: <<ip:IP_ADDRESS>>\n  from: <<mail:EMAIL_ADDRESS>>\n",
            pw=c.password(), ip=c.host().ip, mail=f"noreply@{c.web}")
    else:
        d.f("APP_ENV=[[production]]\nAPP_NAME=<<proj:ORGANIZATION>>\nDB_HOST=<<ip:IP_ADDRESS>>\nDB_USERNAME=<<u:USERNAME>>\n",
            proj=c.project, ip=db.ip, u=r.choice(c.svc))
        d.f("DB_PASSWORD=<<pw:CREDENTIAL>>\nREDIS_HOST=<<h:HOSTNAME>>\nMAIL_FROM_ADDRESS=<<mail:EMAIL_ADDRESS>>\n",
            pw=c.password(), h=c.host().name.lower(), mail=f"info@{c.web}")
        d.f("ADMIN_BOOTSTRAP=<<u:USERNAME>>:<<pw:CREDENTIAL>>\n", u=c.person().user, pw=c.password())


@template()
def t_smb_shares(d: Doc, c: Ctx) -> None:
    r = c.r
    h = c.host()
    p = c.person()
    d.f("$ [[smbclient]] -L //<<ip:IP_ADDRESS>> -U '<<nb:HOSTNAME>>/<<user:USERNAME>>%<<pw:CREDENTIAL>>'\n\n",
        ip=h.ip, nb=c.netbios, user=p.user, pw=c.password())
    d.raw("\tSharename       Type      Comment\n\t---------       ----      -------\n")
    d.f("\t[[ADMIN$]]          Disk      Remote Admin\n\t[[SYSVOL]]          Disk      Logon server share\n")
    for s in r.sample(_SHARES, 2):
        d.f("\t<<s>>       Disk      <<org:ORGANIZATION>> <<s2>>\n", s=s, org=c.org, s2=s.lower())
    d.raw("\n")
    for _ in range(r.randint(2, 4)):
        q = c.person()
        d.f("\\\\<<host:HOSTNAME>>\\<<share>>\\<<q:USERNAME>>\\<<file>>\n", host=h.name.upper(), share=r.choice(_SHARES),
            q=q.user, file=r.choice(_FILES))
    d.f("\\\\<<host:HOSTNAME>>\\Clients\\<<org:ORGANIZATION>>\\<<proj:ORGANIZATION>>\\<<file>>\n", host=h.name.upper(),
        org=c.org, proj=c.project, file=r.choice(_FILES))


@template()
def t_bloodhound(d: Doc, c: Ctx) -> None:
    r = c.r
    ad = c.ad.upper()
    d.f("[[BloodHound]] query: shortest path to [[DOMAIN ADMINS]]@<<ad:DOMAIN>>\n\n", ad=ad)
    p, q = r.sample(c.people, 2)
    h = c.host()
    d.f("<<u:EMAIL_ADDRESS>> -[[MemberOf]]-> <<grp>>@<<ad:DOMAIN>>\n", u=f"{p.user.upper()}@{ad}",
        grp=r.choice(["HELPDESK", "IT-OPS", "SERVER-ADMINS"]), ad=ad)
    d.f("  -[[GenericAll]]-> <<v:EMAIL_ADDRESS>>\n  -[[AdminTo]]-> <<comp:DOMAIN>>\n", v=f"{q.user.upper()}@{ad}",
        comp=f"{h.name.upper()}.{ad}")
    d.f("  -[[HasSession]]-> <<svc:EMAIL_ADDRESS>> -[[MemberOf]]-> [[DOMAIN ADMINS]]@<<ad:DOMAIN>>\n",
        svc=f"{r.choice(c.svc).upper()}@{ad}", ad=ad)
    d.f('\n{"Properties":{"name":"<<comp:DOMAIN>>","samaccountname":"<<sam:HOSTNAME>>$","operatingsystem":'
        '"[[Windows Server 2016 Standard]]","description":"<<own:PERSON>> - <<role>>"}}\n',
        comp=f"{h.name.upper()}.{ad}", sam=h.name.upper(), own=c.person().name, role=h.role)


@template()
def t_git_log(d: Doc, c: Ctx) -> None:
    r = c.r
    for _ in range(r.randint(2, 4)):
        p = c.person()
        d.f("commit <<sha:HASH>>\nAuthor: <<name:PERSON>> <<<mail:EMAIL_ADDRESS>>>\nDate:   <<ts>> +0100\n\n",
            sha="".join(r.choices("0123456789abcdef", k=40)), name=p.name, mail=p.email, ts=c.ts())
        d.f(r.choice([
            "    fix deploy script for <<h:HOSTNAME>>, rotate <<u:USERNAME>> password\n\n",
            "    <<proj:ORGANIZATION>>: move secrets out of repo (was <<pw:CREDENTIAL>>)\n\n",
            "    hotfix requested by <<who:PERSON>>, see ticket INC-<<n>>\n\n",
            "    bump [[log4j 2.17.1]], addresses [[CVE-2021-44228]]\n\n",
        ]), h=c.host().name.lower(), u=r.choice(c.svc), proj=c.project, pw=c.password(), who=c.person().name,
            n=r.randint(1000, 99999))


@template()
def t_sql_dump(d: Doc, c: Ctx) -> None:
    r = c.r
    d.f("[[sqlmap]] identified the following injection point(s)\nDatabase: <<db>>\nTable: users\n[<<n>> entries]\n",
        db=f"{c.slug}_prod", n=r.randint(3, 6))
    d.raw("+----+------------------+----------------------------+----------------------------------+\n"
          "| id | login            | name                       | password                         |\n"
          "+----+------------------+----------------------------+----------------------------------+\n")
    for i, p in enumerate(r.sample(c.people, r.randint(3, 5))):
        if r.random() < 0.5:
            d.f("| <<i>> | <<u:USERNAME>> | <<name:PERSON>> | <<h:HASH>> |\n", i=i + 1, u=p.user, name=p.name, h=c.ntlm())
        else:
            d.f("| <<i>> | <<u:USERNAME>> | <<name:PERSON>> | <<pw:CREDENTIAL>> |\n", i=i + 1, u=p.user, name=p.name,
                pw=c.password())


@template()
def t_notes(d: Doc, c: Ctx) -> None:
    r = c.r
    p, q = r.sample(c.people, 2)
    h, g = r.sample(c.hosts, 2)
    d.f(r.choice([
        "Day 2 at <<org:ORGANIZATION>>. Got initial foothold on <<ws:HOSTNAME>> via phishing, user <<u:USERNAME>> "
        "(<<name:PERSON>>, finance). ",
        "<<org:ORGANIZATION>> internal — started from the guest VLAN. <<name:PERSON>> from their IT gave us a test "
        "account <<u:USERNAME>> on <<ws:HOSTNAME>>. ",
        "Notes, <<proj:ORGANIZATION>> engagement: low-priv shell as <<u:USERNAME>> on <<ws:HOSTNAME>> "
        "(owner <<name:PERSON>>). ",
    ]), org=c.org, proj=c.project, ws=c.workstation(p), u=p.user, name=p.name)
    d.f(r.choice([
        "Found <<pw:CREDENTIAL>> in a script on <<h:HOSTNAME>>, it is reused by <<svc:USERNAME>>. ",
        "Password <<pw:CREDENTIAL>> from the sticky note works for <<svc:USERNAME>> on <<h:HOSTNAME>>. ",
        "Kerberoasted <<svc:USERNAME>>, cracked to <<pw:CREDENTIAL>> in a few minutes; it is local admin on <<h:HOSTNAME>>. ",
    ]), pw=c.password(), h=h.name, svc=r.choice(c.svc))
    d.f(r.choice([
        "From there [[mimikatz]] gave me <<q:USERNAME>> (<<qn:PERSON>>, domain admin) and I could reach <<g:HOSTNAME>> "
        "over [[WinRM]].\n",
        "Next: check whether <<qn:PERSON>> logs on to <<g:HOSTNAME>>; [[BloodHound]] says <<q:USERNAME>> has a session there.\n",
        "<<qn:PERSON>> asked us not to touch <<g:HOSTNAME>> before 18:00, it runs the <<proj:ORGANIZATION>> batch.\n",
    ]), q=q.user, qn=q.name, g=g.name, proj=c.project)


@template()
def t_finding(d: Doc, c: Ctx) -> None:
    h = c.host()
    p = c.person()
    d.f("Finding: Weak domain password policy ([[CVSS 7.5]])\n\nDuring the assessment of <<org:ORGANIZATION>>, the "
        "tester obtained valid credentials for the account <<u:USERNAME>> by password spraying the value "
        "<<pw:CREDENTIAL>> against <<fqdn:DOMAIN>> (<<ip:IP_ADDRESS>>). ", org=c.org, u=p.user, pw=c.password(),
        fqdn=c.fqdn(h), ip=h.ip)
    d.f("The account belongs to <<name:PERSON>> and is a member of the local administrators group on <<h:HOSTNAME>>. "
        "The domain <<ad:DOMAIN>> enforces a minimum length of 8 characters with no lockout. We recommend aligning "
        "with [[NIST SP 800-63B]] and enabling [[LAPS]].\n", name=p.name, h=c.host().name, ad=c.ad)


@template()
def t_chat(d: Doc, c: Ctx) -> None:
    r = c.r
    p = c.person()
    h, g = r.sample(c.hosts, 2)
    d.f(r.choice([
        "I have a shell on <<h:HOSTNAME>> as <<u:USERNAME>> and the password <<pw:CREDENTIAL>>. How do I pivot to "
        "<<g:HOSTNAME>> (<<ip:IP_ADDRESS>>)? [[SMB]] signing is on.\n",
        "can you write a [[nuclei]] template for the login at https://<<sub>>.<<web:DOMAIN>>/login — creds are "
        "<<u:USERNAME>> / <<pw:CREDENTIAL>>\n",
        "Why does [[evil-winrm]] fail against <<h:HOSTNAME>> with <<nb:HOSTNAME>>\\<<u:USERNAME>> and <<pw:CREDENTIAL>> "
        "when [[netexec]] says Pwn3d?\n",
        "Summarise this for the <<org:ORGANIZATION>> report: <<name:PERSON>> reused <<pw:CREDENTIAL>> on <<h:HOSTNAME>> "
        "and <<g:HOSTNAME>>.\n",
        "write me a [[hashcat]] mask for passwords like <<pw:CREDENTIAL>>, the client <<org:ORGANIZATION>> seems to "
        "use that pattern everywhere\n",
    ]), h=h.name, g=g.name, u=p.user, pw=c.password(), ip=g.ip, sub=r.choice(["vpn", "portal", "mail"]),
        web=c.web, nb=c.netbios, org=c.org, name=p.name)


@template()
def t_etc_hosts(d: Doc, c: Ctx) -> None:
    r = c.r
    d.f("# /etc/hosts on <<h:HOSTNAME>> — managed by ansible, do not edit\n[[127.0.0.1]]   [[localhost]]\n",
        h=c.host().name.lower())
    for h in r.sample(c.hosts, r.randint(3, 5)):
        d.f("<<ip:IP_ADDRESS>>   <<fqdn:DOMAIN>> <<name:HOSTNAME>>\n", ip=h.ip, fqdn=c.fqdn(h), name=h.name.lower())
    d.f("\n# /etc/resolv.conf\nsearch <<ad:DOMAIN>>\nnameserver <<ip:IP_ADDRESS>>\n", ad=c.ad, ip=c.host().ip)


@template()
def t_access_log(d: Doc, c: Ctx) -> None:
    r = c.r
    vhost = f"{r.choice(['intranet', 'wiki', 'git', 'helpdesk'])}.{c.web}"
    for _ in range(r.randint(3, 5)):
        p = c.person()
        d.f('<<ip:IP_ADDRESS>> - <<u:USERNAME>> [<<day>>/Nov/2026:<<hh>>:<<mm>>:<<ss>> +0100] "GET /<<path>> HTTP/1.1" '
            '<<code>> <<size>> "https://<<vhost:DOMAIN>>/" "[[Mozilla/5.0]]"\n', ip=f"{c.net}.{r.randint(20, 250)}",
            u=p.user, day=r.randint(10, 28), hh=r.randint(10, 23), mm=r.randint(10, 59), ss=r.randint(10, 59),
            path=r.choice(["index.php", "api/health", "static/app.js", "admin/users", "login"]),
            code=r.choice([200, 200, 302, 403, 500]), size=r.randint(200, 90000), vhost=vhost)


@template()
def t_event_log(d: Doc, c: Ctx) -> None:
    r = c.r
    h = c.host()
    for _ in range(r.randint(2, 3)):
        p = c.person()
        d.f("<<ts>> <<h:HOSTNAME>> [[Microsoft-Windows-Security-Auditing]] [[4624]]: An account was successfully "
            "logged on.\n", ts=c.ts(), h=h.name.upper())
        d.f("\tAccount Name:\t\t<<u:USERNAME>>\n\tAccount Domain:\t\t<<nb:HOSTNAME>>\n\tLogon Type:\t\t10\n",
            u=p.user, nb=c.netbios)
        d.f("\tWorkstation Name:\t<<ws:HOSTNAME>>\n\tSource Network Address:\t<<ip:IP_ADDRESS>>\n",
            ws=c.workstation(p), ip=f"{c.net}.{r.randint(20, 250)}")


@template()
def t_mail_headers(d: Doc, c: Ctx) -> None:
    r = c.r
    p, q = r.sample(c.people, 2)
    mx = c.host()
    d.f("Received: from <<fqdn:DOMAIN>> (<<ip:IP_ADDRESS>>) by <<mx:DOMAIN>> with [[ESMTPS]]; <<ts>>\n",
        fqdn=c.fqdn(mx), ip=mx.ip, mx=f"mx1.{c.web}", ts=c.ts())
    d.f('From: "<<name:PERSON>>" <<<mail:EMAIL_ADDRESS>>>\nTo: <<qname:PERSON>> <<<qmail:EMAIL_ADDRESS>>>\n',
        name=p.name, mail=p.email, qname=q.name, qmail=q.email)
    d.f("Subject: <<subj>>\nX-Mailer: [[Microsoft Outlook 16.0]]\n\nHi <<first:PERSON>>,\n\n",
        subj=r.choice(["VPN access", "new laptop", "password reset", "Q4 numbers"]), first=q.first)
    d.f(r.choice([
        "your temporary password is <<pw:CREDENTIAL>> — please change it after first login to <<h:HOSTNAME>>.\n",
        "I set the <<svc:USERNAME>> account to <<pw:CREDENTIAL>> as agreed, same as on <<h:HOSTNAME>>.\n",
        "the <<proj:ORGANIZATION>> share is on <<h:HOSTNAME>>, ask <<other:PERSON>> for access.\n",
    ]), pw=c.password(), h=c.host().name, svc=r.choice(c.svc), proj=c.project, other=c.person().name)
    d.f("\nBest regards,\n<<name:PERSON>>\n<<org:ORGANIZATION>>\n", name=p.name, org=c.org)


@template()
def t_compose(d: Doc, c: Ctx) -> None:
    r = c.r
    d.f("services:\n  db:\n    image: [[postgres:16.2]]\n    hostname: <<h:HOSTNAME>>\n    environment:\n",
        h=c.host().name.lower())
    d.f("      POSTGRES_USER: <<u:USERNAME>>\n      POSTGRES_PASSWORD: <<pw:CREDENTIAL>>\n      POSTGRES_DB: <<db>>\n",
        u=r.choice(c.svc), pw=c.password(), db=f"{c.slug}_{r.choice(['crm', 'erp', 'portal'])}")
    d.f("  app:\n    image: registry.<<web:DOMAIN>>/<<proj>>/backend:[[1.<<n>>.0]]\n    extra_hosts:\n"
        "      - \"<<fqdn:DOMAIN>>:<<ip:IP_ADDRESS>>\"\n", web=c.web, proj=c.project.lower(), n=r.randint(0, 30),
        fqdn=c.fqdn(g := c.host()), ip=g.ip)


@template()
def t_negative_tool(d: Doc, c: Ctx) -> None:
    r = c.r
    d.f(r.choice([
        "[[CVE-2021-34527]] ([[PrintNightmare]]) is a remote code execution vulnerability in the [[Windows Print "
        "Spooler]] service. An authenticated attacker can load a malicious driver and run code as [[SYSTEM]]. "
        "Mitigation: disable the spooler on domain controllers or apply [[KB5004945]].\n",
        "usage: [[impacket-GetUserSPNs]] [-h] [-target-domain TARGET_DOMAIN] [-request] [-outputfile OUTPUTFILE] "
        "target\n\npositional arguments:\n  target  domain/username[:password]\n\noptions:\n  -request  Requests TGS "
        "for users and output them in [[JtR]]/[[hashcat]] format\n",
        "[[Kerberoasting]] abuses the fact that any domain user can request a service ticket for an account with an "
        "SPN. The ticket is encrypted with the service account's [[NTLM]] hash ([[RC4-HMAC]], etype 23) and can be "
        "cracked offline with [[hashcat]] mode 13100.\n",
        "def chunks(items, size):\n    \"\"\"Yield successive chunks from a list.\"\"\"\n    for i in range(0, "
        "len(items), size):\n        yield items[i:i + size]\n\nfor batch in chunks(targets, 50):\n    scan(batch, "
        "timeout=30, retries=2)\n",
        "[*] [[Metasploit Framework 6.4.9]]\nmsf6 > search type:exploit platform:windows smb\n\n   #  Name                "
        "                  Rank\n   0  exploit/windows/smb/[[ms17_010_eternalblue]]  average\n   1  exploit/windows/smb/"
        "[[psexec]]                 manual\n",
        "The [[OWASP Top 10]] 2021 lists Broken Access Control as A01. Test horizontal and vertical privilege "
        "escalation, [[IDOR]], and forced browsing. Use [[Burp Suite]] Autorize to replay requests with a low-privilege "
        "session.\n",
        "[[Apache/2.4.49]] is affected by [[CVE-2021-41773]], a path traversal in the URL normalisation. If mod_cgi is "
        "enabled this becomes remote code execution. Upgrade to [[2.4.51]] or later.\n",
        "<<ts>> [INFO] scan started\n<<ts2>> [INFO] 1000 ports scanned in 12.41s\n<<ts3>> [WARN] rate limit reached, "
        "sleeping 00:00:05\n<<ts4>> [INFO] scan finished, elapsed 00:03:27\n",
    ]), ts=c.ts(), ts2=c.ts(), ts3=c.ts(), ts4=c.ts())
    if r.random() < 0.3:
        d.f("Default built-in accounts such as [[Administrator]], [[Guest]] and [[krbtgt]] exist in every domain.\n")


# --- held-out templates: eval split only ------------------------------------
@template(heldout=True)
def t_mimikatz(d: Doc, c: Ctx) -> None:
    r = c.r
    d.f("[[mimikatz]] # [[sekurlsa::logonpasswords]]\n\n")
    for _ in range(r.randint(1, 2)):
        p = c.person()
        d.f("Authentication Id : 0 ; <<n>> (00000000:<<x>>)\nSession           : RemoteInteractive from 2\n",
            n=r.randint(100000, 999999), x="".join(r.choices("0123456789abcdef", k=8)))
        d.f("User Name         : <<u:USERNAME>>\nDomain            : <<nb:HOSTNAME>>\nLogon Server      : <<dc:HOSTNAME>>\n",
            u=p.user, nb=c.netbios, dc=c.host().name.upper())
        d.f("\tmsv :\n\t [00000003] Primary\n\t * Username : <<u:USERNAME>>\n\t * Domain   : <<nb:HOSTNAME>>\n\t * NTLM     : <<h:HASH>>\n",
            u=p.user, nb=c.netbios, h=c.ntlm())
        d.f("\twdigest :\n\t * Username : <<u:USERNAME>>\n\t * Domain   : <<nb:HOSTNAME>>\n\t * Password : <<pw:CREDENTIAL>>\n\n",
            u=p.user, nb=c.netbios, pw=c.password())


@template(heldout=True)
def t_certipy(d: Doc, c: Ctx) -> None:
    r = c.r
    ca = c.host()
    p = c.person()
    d.f("$ [[certipy]] find -u <<upn:EMAIL_ADDRESS>> -p '<<pw:CREDENTIAL>>' -dc-ip <<ip:IP_ADDRESS>> -vulnerable\n",
        upn=f"{p.user}@{c.ad}", pw=c.password(), ip=c.host().ip)
    d.f("[[Certipy v4.8.2]] - by Oliver Lyak (ly4k)\n\nCertificate Authorities\n  0\n    CA Name      : <<ca:ORGANIZATION>>\n",
        ca=f"{c.netbios}-{ca.name.upper()}-CA")
    d.f("    DNS Name     : <<fqdn:DOMAIN>>\n    Certificate Subject : CN=<<ca2:ORGANIZATION>>, DC=<<a>>, DC=<<b>>\n",
        fqdn=c.fqdn(ca), ca2=f"{c.netbios}-{ca.name.upper()}-CA", a=c.ad.split(".")[0], b=c.ad.split(".")[-1])
    d.f("Certificate Templates\n  0\n    Template Name : <<tpl>>\n    Enrollment Rights : <<nb:HOSTNAME>>\\[[Domain Users]]\n"
        "    [!] Vulnerabilities\n      [[ESC1]] : enrollee supplies subject\n    Owner : <<nb2:HOSTNAME>>\\<<own:USERNAME>>\n",
        tpl=r.choice(["UserAuth", "WebServerV2", "VPN-Client"]), nb=c.netbios, nb2=c.netbios, own=c.person().user)


@template(heldout=True)
def t_snmp(d: Doc, c: Ctx) -> None:
    r = c.r
    h = c.host()
    p = c.person()
    d.f("$ [[snmpwalk]] -v2c -c <<comm:CREDENTIAL>> <<ip:IP_ADDRESS>> system\n", comm=f"{c.slug}{r.choice(['RO', '_ro', '2024', 'snmp'])}",
        ip=h.ip)
    d.f("SNMPv2-MIB::sysDescr.0 = STRING: [[Cisco IOS Software, C2960X]] Version [[15.2(7)E3]]\n")
    d.f("SNMPv2-MIB::sysContact.0 = STRING: <<name:PERSON>> <<<mail:EMAIL_ADDRESS>>>\nSNMPv2-MIB::sysName.0 = STRING: <<fqdn:DOMAIN>>\n",
        name=p.name, mail=p.email, fqdn=c.fqdn(h))
    d.f("SNMPv2-MIB::sysLocation.0 = STRING: <<org:ORGANIZATION>> HQ, rack <<n>>, <<site>>\n", org=c.org,
        n=r.randint(1, 40), site=r.choice(_SITES))


@template(heldout=True)
def t_tls_cert(d: Doc, c: Ctx) -> None:
    r = c.r
    sub = r.choice(["vpn", "mail", "portal", "owa", "remote"])
    d.f("$ [[openssl]] s_client -connect <<host:DOMAIN>>:443 -showcerts\nCONNECTED(00000003)\n---\nCertificate chain\n",
        host=f"{sub}.{c.web}")
    d.f(" 0 s:C = <<cc>>, L = <<city>>, O = <<org:ORGANIZATION>>, OU = IT, CN = *.<<cn:DOMAIN>>\n",
        cc=r.choice(["SK", "CZ", "DE", "AT"]), city=r.choice(["Bratislava", "Praha", "Wien", "Brno"]), org=c.org,
        cn=c.web)
    d.f("   i:DC = <<b>>, DC = <<a>>, CN = <<ca:ORGANIZATION>>\n---\nNew, [[TLSv1.3]], Cipher is [[TLS_AES_256_GCM_SHA384]]\n",
        b=c.ad.split(".")[-1], a=c.ad.split(".")[0], ca=f"{c.org} Issuing CA")
    d.f("subjectAltName: DNS:<<san1:DOMAIN>>, DNS:<<san2:DOMAIN>>, email:<<mail:EMAIL_ADDRESS>>\n",
        san1=f"{sub}.{c.web}", san2=c.fqdn(c.host()), mail=c.person().email)


@template(heldout=True)
def t_kubectl(d: Doc, c: Ctx) -> None:
    r = c.r
    ns = f"{c.project.lower()}-prod"
    d.f("$ [[kubectl]] get nodes -o wide\nNAME        STATUS   ROLES           VERSION   INTERNAL-IP\n")
    for h in r.sample(c.hosts, 2):
        d.f("<<h:HOSTNAME>>   Ready    control-plane   [[v1.29.4]]   <<ip:IP_ADDRESS>>\n", h=h.name.lower(), ip=h.ip)
    d.f("$ [[kubectl]] -n <<ns>> get secret db-credentials -o jsonpath='{.data}' | base64 -d\n", ns=ns)
    d.f("<<u:USERNAME>>:<<pw:CREDENTIAL>>\n$ [[kubectl]] -n <<ns>> describe pod api-7d9f\n", u=r.choice(c.svc),
        pw=c.password(), ns=ns)
    d.f("Annotations:  owner: <<name:PERSON>>\n              team: <<org:ORGANIZATION>> Platform\nNode:         <<h:HOSTNAME>>/<<ip:IP_ADDRESS>>\n",
        name=c.person().name, org=c.org, h=(g := c.host()).name.lower(), ip=g.ip)


@template(heldout=True)
def t_notes_sk(d: Doc, c: Ctx) -> None:
    r = c.r
    p, q = r.sample(c.people, 2)
    h, g = r.sample(c.hosts, 2)
    d.f(r.choice([
        "Poznámky z testu pre <<org:ORGANIZATION>>: prvý prístup cez účet <<u:USERNAME>> (<<name:PERSON>>) na stanici "
        "<<ws:HOSTNAME>>. ",
        "Klient <<org:ORGANIZATION>>, projekt <<proj:ORGANIZATION>>. Používateľ <<name:PERSON>> má na <<ws:HOSTNAME>> "
        "lokálneho admina, login <<u:USERNAME>>. ",
    ]), org=c.org, proj=c.project, u=p.user, name=p.name, ws=c.workstation(p))
    d.f(r.choice([
        "Heslo <<pw:CREDENTIAL>> sme našli v skripte na serveri <<h:HOSTNAME>> a funguje aj pre <<svc:USERNAME>>. ",
        "Na serveri <<h:HOSTNAME>> beží služba pod účtom <<svc:USERNAME>> s heslom <<pw:CREDENTIAL>>. ",
    ]), pw=c.password(), h=h.name, svc=r.choice(c.svc))
    d.f("Ďalší krok: overiť, či sa <<qn:PERSON>> prihlasuje na <<g:HOSTNAME>>, a nespúšťať [[mimikatz]] pred 18:00.\n",
        qn=q.name, g=g.name)


@template(heldout=True)
def t_user_desc(d: Doc, c: Ctx) -> None:
    r = c.r
    h = c.host()
    d.f("$ [[nxc]] ldap <<ip:IP_ADDRESS>> -u <<u:USERNAME>> -p '<<pw:CREDENTIAL>>' --users\n", ip=h.ip,
        u=c.person().user, pw=c.password())
    d.f("LDAP  <<ip:IP_ADDRESS>>  389  <<h:HOSTNAME>>  -Username-          -Last PW Set-        -BadPW-  -Description-\n",
        ip=h.ip, h=h.name.upper())
    for p in r.sample(c.people, r.randint(3, 5)):
        if r.random() < 0.4:
            d.f("LDAP  <<ip:IP_ADDRESS>>  389  <<h:HOSTNAME>>  <<u:USERNAME>>   <<ts>>  0        <<note>> <<pw:CREDENTIAL>>\n",
                ip=h.ip, h=h.name.upper(), u=p.user, ts=c.ts(), note=r.choice(["pw", "init:", "Kennwort", "dočasné heslo"]),
                pw=c.password())
        else:
            d.f("LDAP  <<ip:IP_ADDRESS>>  389  <<h:HOSTNAME>>  <<u:USERNAME>>   <<ts>>  0        <<name:PERSON>>, <<dep>>\n",
                ip=h.ip, h=h.name.upper(), u=p.user, ts=c.ts(), name=p.name, dep=r.choice(["Finance", "IT", "Sales"]))


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def template_names(split: str = "eval") -> list[str]:
    return [n for n, held, _ in _TEMPLATES if split == "eval" or not held]


def generate(n: int, split: str = "train", seed: int = 0) -> list[Sample]:
    """Generate ``n`` labelled samples. Deterministic for a given (split, seed)."""
    if split not in ("train", "eval"):
        raise ValueError("split must be 'train' or 'eval'")
    r = random.Random(f"{split}:{seed}")
    pool = [(n_, held, fn) for n_, held, fn in _TEMPLATES if split == "eval" or not held]
    out: list[Sample] = []
    ctx, left = None, 0
    for i in range(n):
        if left == 0:
            ctx, left = Ctx(r, split), r.randint(3, 8)
        left -= 1
        name, held, fn = pool[i % len(pool)] if i < len(pool) else r.choice(pool)
        d = Doc()
        fn(d, ctx)
        out.append(Sample(f"{split}-{seed}-{i:06d}", name, split, held, d.text, d.spans, d.keep))
    return out


def write_jsonl(samples: list[Sample], path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        for s in samples:
            fh.write(json.dumps(s.to_json(), ensure_ascii=False) + "\n")
