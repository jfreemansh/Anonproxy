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

Fixed tool-output templates alone are trivially memorised (training loss hits
zero in a fraction of an epoch), so two things add variety: compositional
templates (``t_records``, ``t_cli``, ``t_prose``) that put the same entities
into randomly assembled layouts, and ``augment``, which glues outputs together
and perturbs the plain text around the labels.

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
    """Text builder that records everything it is told is sensitive.

    The document is kept as ``[text, tag]`` segments (tag ``None`` = plain,
    ``"KEEP"`` = must survive, otherwise an entity label) and offsets are only
    computed when read, so augmentations can insert, drop and rewrite plain
    text without ever invalidating a label.
    """

    def __init__(self) -> None:
        self.segs: list[list] = []

    def raw(self, s: str) -> "Doc":
        if s:
            if self.segs and self.segs[-1][1] is None:
                self.segs[-1][0] += s
            else:
                self.segs.append([s, None])
        return self

    def ent(self, value: str, label: str) -> "Doc":
        if value:
            self.segs.append([value, label])
        return self

    def ok(self, value: str) -> "Doc":
        if value:
            self.segs.append([value, "KEEP"])
        return self

    def f(self, template: str, **values) -> "Doc":
        last = 0
        for m in _SLOT.finditer(template):
            self.raw(template[last:m.start()])
            last = m.end()
            if m.group(3) is not None:
                self.ok(m.group(3))
                continue
            value = values[m.group(1)]
            if callable(value):          # a helper that emits its own segments
                value(self)
            elif m.group(2) is None:
                self.raw(str(value))
            else:
                self.ent(str(value), m.group(2))
        self.raw(template[last:])
        return self

    @property
    def text(self) -> str:
        return "".join(t for t, _ in self.segs)

    def _offsets(self):
        pos = 0
        for text, tag in self.segs:
            yield pos, pos + len(text), tag
            pos += len(text)

    @property
    def spans(self) -> list[tuple[int, int, str]]:
        return [(a, b, tag) for a, b, tag in self._offsets() if tag not in (None, "KEEP")]

    @property
    def keep(self) -> list[tuple[int, int]]:
        return [(a, b) for a, b, tag in self._offsets() if tag == "KEEP"]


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
    "Falcon", "Kestrel", "Raven", "Lynx", "Osprey", "Heron", "Condor", "Harrier", "Merlin", "Kite",
    "Albatross", "Puffin", "Wolverine", "Badger", "Otter", "Marten", "Bison", "Ibex", "Chamois", "Jaguar",
    "Puma", "Viper", "Hornet", "Scarab", "Orca", "Narwhal", "Marlin", "Barracuda", "Stingray", "Panther",
    "Cheetah", "Gazelle", "Stallion", "Mustang", "Griffin", "Phoenix", "Kraken", "Sphinx", "Chimera", "Pegasus",
    "Minotaur", "Basilisk", "Wyvern", "Orion", "Sirius", "Vega", "Polaris", "Altair", "Rigel", "Antares",
    "Deneb", "Arcturus", "Capella", "Castor", "Pollux", "Spica", "Regulus", "Aldebaran", "Andromeda", "Cassiopeia",
    "Perseus", "Lyra", "Cygnus", "Draco", "Aquila", "Corvus", "Pavo", "Quasar", "Nebula", "Comet",
    "Meteor", "Zenith", "Apogee", "Equinox", "Solstice", "Borealis", "Atlas", "Helios", "Artemis", "Hermes",
    "Hera", "Ares", "Poseidon", "Titan", "Icarus", "Daedalus", "Achilles", "Hector", "Ajax", "Odyssey",
    "Triton", "Nereus", "Janus", "Juno", "Jupiter", "Mercury", "Neptune", "Saturn", "Vulcan", "Minerva",
    "Aegis", "Olympus", "Elysium", "Tatra", "Dunaj", "Kriváň", "Rysy", "Sokol", "Bobor", "Granit",
    "Zenit", "Everest", "Denali", "Matterhorn", "Eiger", "Vesuv", "Etna", "Fuji", "Kilimanjaro", "Aconcagua",
    "Sahara", "Gobi", "Danube", "Volga", "Vltava", "Morava", "Hron", "Orava", "Poľana", "Ďumbier",
    "Gerlach", "Lomnica", "Chopok", "Devín", "Bradlo", "Kremnica", "Pieniny", "Sitno", "Tribeč", "Onyx",
    "Quartz", "Obsidian", "Basalt", "Amber", "Topaz", "Opal", "Garnet", "Jasper", "Agate", "Beryl",
    "Zircon", "Citadel", "Bastion", "Rampart", "Bulwark", "Vanguard", "Lantern", "Compass", "Anchor", "Cornerstone",
    "Summit", "Meridian", "Delta", "Sigma", "Omega", "Vertex", "Enigma", "Mosaic", "Prism", "Spectrum",
    "Momentum", "Pinnacle", "Umbra", "Nimbus", "Cirrus", "Stratus", "Tempest", "Monsoon", "Zephyr", "Mistral",
    "Sirocco", "Bora", "Iris", "Cedar", "Sequoia", "Willow", "Maple", "Birch", "Everglade", "Tundra",
    "Glacier", "Fjord", "Lagoon", "Canyon", "Mesa", "Prairie", "Savanna", "Taiga", "Oasis", "Delfin",
    "Jastrab", "Orol", "Medved", "Rys", "Kamzik", "Svist", "Vydra", "Bocian", "Labut",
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
    "January", "Februar", "Marec", "April", "Maj", "Jun", "Jul", "August", "September", "Oktober",
    "November", "December", "Modra", "Cervena", "Zelena", "Black", "White", "Silver", "Golden", "Tiger",
    "Eagle", "Wolf", "Medved", "Vlk", "Orol", "Hockey", "Futbal", "Liverpool", "Arsenal", "Barcelona",
    "Juventus", "Coffee", "Pizza", "Guitar", "Shadow", "Master", "Hunter", "Ranger", "Soldier", "Thunder",
    "Flower", "Princess", "Trustno", "Iloveyou", "Superman", "Batman", "Starwars", "Internet", "Computer", "Server",
    "Backup", "Office", "Company", "Firma", "Praca", "Laska", "Rodina", "Slovensko", "Cesko", "Wien",
    "Berlin", "London", "Nitra", "Zilina", "Trnava", "Presov", "Brno", "Ostrava", "Sparta", "Slavia",
    "Start", "Test", "Temp", "Guest", "User", "Login", "Access", "Secure", "Service", "System",
    "Default", "Change", "Friday", "Weekend", "Holiday", "Mercedes", "Skoda",
]
_PW_SYMS = ["!", "!", "!", "@", "#", "$", "*", ".", "?", "!!", "123!", ""]
_ORG_WORDS = [
    "Solutions", "Consulting", "Capital", "Pharma", "Motors", "Foods", "Airlines", "Retail", "Mobile",
    "Digital", "Security", "Partners", "Industries", "Electric", "Steel", "Media",
]
_ORG_PREFIX = ["Mesto ", "Nemocnica ", "Univerzita ", "Stadtwerke ", "Bank of ", "University of ", "Banka ", "Klinika "]
_PW_WALKS = [
    "1qaz2wsx", "qwer1234", "qwertz123", "asdfgh12", "zaq12wsx", "1q2w3e4r", "p@ssw0rd1", "aa123456",
    "qazwsxedc", "1q2w3e4r5t", "q1w2e3r4", "qwertyuiop", "asdfghjkl", "zxcvbnm123", "qweasdzxc", "1qazxsw2",
    "2wsx3edc", "qwerty123", "azerty123", "asdf1234", "zxcv1234", "poiuytrewq", "mnbvcxz1", "0okm9ijn",
    "qazxswedc", "wsxedcrfv", "1234qwer", "asdfqwer", "zaqxsw123", "q1q1q1q1", "a1s2d3f4", "z1x2c3v4",
    "qweqweqwe", "asdasd123", "123qweasd", "qwe123asd", "1qay2wsx", "yaq12wsx", "qayxswedc", "abc123abc",
    "3edc4rfv", "xsw23edc",
]
# Appended to the client slug to make a secret ("acme_ro", "acmesnmp"). Partitioned like every
# other pool, so the held-out SNMP template uses suffixes training never saw.
_SLUG_SUFFIX = ["_ro", "_rw", "snmp", "RO", "2024", "123", "admin", "!", "pub", "_admin", "@123", "#1",
                "_snmp", "rw", "secret", "_2025"]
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
        self.stem = stem
        k = r.random()
        if k < 0.65:
            self.org = stem + r.choice(_ORG_SUFFIX)
        elif k < 0.85:
            self.org = f"{stem} {r.choice(_pool(_ORG_WORDS, split))}"
        else:
            self.org = r.choice(_pool(_ORG_PREFIX, split)) + stem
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
        self._user_style = r.randrange(12)
        self._host_style = r.randrange(13)
        self.people = [self._person() for _ in range(r.randint(6, 10))]
        self.hosts = [self._host() for _ in range(r.randint(6, 10))]
        role = r.choice(_pool(_ROLES, split)).lower()
        self.svc = r.sample(_SVC, 2) + [r.choice([f"svc_{role}", f"{role}_svc", f"sa-{role}", f"s-{role}{r.randint(1, 9)}",
                                                  f"{role}adm", f"svc.{role}"])]

    # -- people ------------------------------------------------------------
    def _person(self) -> Person:
        r = self.r
        first = r.choice(_pool(_FIRST, self.split))
        last = r.choice(_pool(_LAST, self.split))
        f, la = _ascii(first).lower(), _ascii(last).lower()
        user = [
            f"{f[0]}{la}", f"{f}.{la}", f"{la}{f[0]}", f"{f[0]}.{la}", f"{la}", f"{f[:3]}{la[:3]}",
            f"{la}.{f}", f"{f}{la}", f"{f}_{la}", f"{f[0]}{la}{r.randint(10, 99)}",
            f"{r.choice('abcdeksxz')}{r.randint(100000, 999999)}", f"{r.choice(['ext', 'adm', 'x'])}.{la}",
        ][self._user_style]
        if r.random() < 0.15:
            user += str(r.randint(1, 9))
        return Person(first, last, user, f"{f}.{la}@{self.web}")

    # -- hosts -------------------------------------------------------------
    def _host(self) -> Host:
        r = self.r
        role = r.choice(_pool(_ROLES, self.split))
        n = r.randint(1, 12)
        style = self._host_style if r.random() < 0.8 else r.randrange(13)
        name = [
            f"{role}{n:02d}",
            f"{role}-{r.choice(_ENVS)}-{n:02d}",
            f"{r.choice(_SITES)}{role}{n:02d}",
            f"{self.netbios[:3]}-{role}-{n}",
            f"{role.lower()}{n:02d}",
            f"srv-{role.lower()}-{n:02d}",
            f"{role.lower()}-{r.choice(_ENVS).lower()}-{n}",
            f"{role.lower()}{n}",
            f"{r.choice(_SITES).lower()}-{role.lower()}{n:02d}",
            f"{role}{r.randint(100, 999)}",
            f"vm-{role.lower()}-{''.join(r.choices('abcdefghjkmnpqrstuvwxyz', k=3))}",
            f"{self.slug}-{role.lower()}{n}",
            f"{role}{n}",
        ][style]
        return Host(name, f"{self.net}.{r.randint(2, 250)}", role)

    def workstation(self, p: Person | None = None) -> str:
        r = self.r
        p = p or self.person()
        return r.choice([
            f"WS-{p.user.upper().replace('.', '')}", f"NB{r.randint(10000, 99999)}", f"PC-{r.randint(1000, 9999)}",
            f"LT-{p.user.replace('.', '')}", "DESKTOP-" + "".join(r.choices("ABCDEFGHJKLMNPQRSTUVWXYZ0123456789", k=7)),
            f"{_ascii(p.first)}s-MacBook-Pro", f"{p.user.replace('.', '')}-pc", f"W10-{r.randint(1000, 9999)}",
            f"{r.choice(_SITES)}-L-{r.randint(10000, 99999)}",
        ])

    # -- pickers -----------------------------------------------------------
    def person(self) -> Person:
        return self.r.choice(self.people)

    def host(self) -> Host:
        return self.r.choice(self.hosts)

    def hostname(self, h: Host) -> str:
        k = self.r.random()
        return h.name.upper() if k < 0.1 else h.name.lower() if k < 0.2 else h.name

    def display(self, p: Person) -> str:
        """How a person is written: mostly "First Last", sometimes another order or a part."""
        k = self.r.random()
        if k < 0.6:
            return p.name
        return self.r.choice([f"{p.last} {p.first}", f"{p.last.upper()} {p.first}", f"{p.first[0]}. {p.last}",
                              f"{p.last}, {p.first}", _ascii(p.name)])

    def orgname(self) -> str:
        k = self.r.random()
        return self.org if k < 0.62 else self.stem if k < 0.78 else self.stem.upper() if k < 0.86 else self.slug

    def dn(self, d: "Doc") -> None:
        """Emit the AD distinguished-name suffix; the org's own component is sensitive."""
        for i, part in enumerate(self.ad.split(".")):
            d.raw(("," if i else "") + "DC=")
            if part == self.slug:
                d.ent(part, "ORGANIZATION")
            else:
                d.raw(part)

    def values(self) -> dict:
        """A fresh bag of slot values for the compositional templates."""
        r = self.r
        p, p2 = r.sample(self.people, 2)
        h, h2, h3 = r.sample(self.hosts, 3)
        return dict(
            h=self.hostname(h), h2=self.hostname(h2), h3=self.hostname(h3), ws=self.workstation(p), u=p.user,
            u2=p2.user, svc=r.choice(self.svc), pw=self.password(), pw2=self.password(), pw3=self.password(),
            p=self.display(p), p2=self.display(p2), first=p.first, last=p.last, org=self.orgname(),
            proj=self.project, ip=h.ip, ip2=h2.ip, fqdn=self.fqdn(h), ad=self.ad, web=self.web, nb=self.netbios,
            mail=p.email, upn=f"{p.user}@{self.ad}", realm=f"{p.user}@{self.ad.upper()}", cidr=f"{self.net}.0/24",
            tenant=f"{self.slug}.onmicrosoft.com", hash=self.ntlm(), share=r.choice(_SHARES), db=r.choice(["crm", "erp", "portal", "hr"]), mac=self.mac(),
            slug=self.slug, projl=_ascii(self.project).lower(), dn=self.dn, b64="".join(r.choices("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", k=43)),
        )

    def fqdn(self, h: Host) -> str:
        return f"{h.name.lower()}.{self.ad}"

    def password(self) -> str:
        r = self.r
        k = r.randrange(12)
        word = r.choice(_pool(_PW_WORDS, self.split))
        if k == 8:                                   # keyboard walk, sometimes dressed up
            walk = r.choice(_pool(_PW_WALKS, self.split))
            j = r.random()
            return walk.capitalize() + r.choice(_PW_SYMS) if j < 0.3 else walk + r.choice(["!", "123", "#1"]) \
                if j < 0.45 else walk
        if k == 11:                                  # built from the client's name
            base = r.choice([self.slug, self.slug, self.slug.capitalize(), self.slug.upper()])
            return base + r.choice(_pool(_SLUG_SUFFIX, self.split))
        if k == 9:
            return f"{_ascii(self.person().first)}{r.randint(1960, 2026)}{r.choice(_PW_SYMS)}"
        if k == 10:
            return f"{word}{r.choice(_pool(_PW_WORDS, self.split))}{r.randint(1, 999)}"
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
        parts = [r.choice(_pool(_PW_WORDS, self.split)) for _ in range(r.randint(2, 4))]   # passphrase
        if r.random() < 0.6:
            parts = [x.lower() for x in parts]
        return r.choice(["-", "-", "_", "."]).join(parts) + (str(r.randint(1, 99)) if r.random() < 0.3 else "")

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
    dn = c.dn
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
    d.f('"email":"<<mail:EMAIL_ADDRESS>>","company":"<<org:ORGANIZATION>>","department":"<<dep:KEEP>>",',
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
        d.f("ldap:\n  url: ldaps://<<dc:DOMAIN>>:636\n  bind_dn: CN=<<svc:USERNAME>>,OU=Service,<<dn>>\n",
            dc=c.fqdn(c.host()), svc=r.choice(c.svc), dn=c.dn)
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
    d.f("[[sqlmap]] identified the following injection point(s)\nDatabase: <<db:ORGANIZATION>>\nTable: users\n[<<n>> entries]\n",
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
    d.f("      POSTGRES_USER: <<u:USERNAME>>\n      POSTGRES_PASSWORD: <<pw:CREDENTIAL>>\n      POSTGRES_DB: <<db:ORGANIZATION>>\n",
        u=r.choice(c.svc), pw=c.password(), db=f"{c.slug}_{r.choice(['crm', 'erp', 'portal'])}")
    d.f("  app:\n    image: registry.<<web:DOMAIN>>/<<proj:ORGANIZATION>>/backend:[[1.<<n>>.0]]\n    extra_hosts:\n"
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


# ---------------------------------------------------------------------------
# Compositional templates: the same entities in randomly assembled layouts, so
# the model has to learn from the value and its local cue, not from a layout.
# Key names and vocabulary are partitioned between the splits; serializers,
# command frames and sentence frames are a subset in train and the full set in
# eval, so eval also contains structures training never produced.
# ---------------------------------------------------------------------------
_KEYS = {
    "HOSTNAME": ["host", "hostname", "server", "computer", "machine", "target", "node", "dc", "workstation",
                 "device", "computer_name", "ComputerName", "srv", "endpoint", "source_host", "dst_host",
                 "logon_server", "netbios_name", "MachineName", "asset", "sensor", "agent", "box", "peer_name"],
    "USERNAME": ["user", "username", "login", "account", "sam", "samaccountname", "uid", "run_as", "principal",
                 "logon", "operator", "created_by", "assignee", "userid", "acct", "member", "svc_account",
                 "RunAsUser", "LastLoggedOnUser", "modified_by", "actor", "subject", "who", "handle"],
    "PERSON": ["name", "full_name", "displayName", "owner", "contact", "manager", "author", "employee",
               "requested_by", "cn", "approver", "technician", "admin_contact", "responsible", "reporter",
               "meno", "kontakt", "Ansprechpartner", "signed_by", "holder"],
    "ORGANIZATION": ["company", "org", "organization", "client", "customer", "tenant", "vendor", "employer",
                     "o", "account_name", "legal_entity", "firma", "spolocnost", "Kunde", "project", "codename",
                     "business_unit", "subsidiary", "partner", "brand"],
    "CREDENTIAL": ["password", "pw", "pwd", "heslo", "kennwort", "passphrase", "psk", "pass", "secret", "cred",
                   "initial_pw", "default_pw", "temp", "community", "wpa_key", "enable_secret", "bind_pw",
                   "old_password", "recovery", "pin_code", "sa_password", "admin_pass", "vault_pw", "unlock"],
    "IP_ADDRESS": ["ip", "address", "ipv4", "addr", "src", "dst", "mgmt_ip", "peer", "gateway", "nameserver",
                   "remote_addr", "client_ip"],
    "DOMAIN": ["fqdn", "dns_name", "dNSHostName", "domain", "realm", "vhost", "site", "server_name", "sni",
               "zone", "ad_domain", "cname"],
    "EMAIL_ADDRESS": ["email", "mail", "upn", "userPrincipalName", "contact_email", "notify", "reply_to",
                      "rcpt", "sender", "e-mail", "owner_mail", "alert_to"],
    "MAC_ADDRESS": ["mac", "hwaddr", "ether", "physical_address", "bssid", "lladdr", "mac_address", "nic"],
    "HASH": ["nthash", "hash", "ntlm", "sha1", "checksum", "md5", "digest", "fingerprint", "sha256", "pwdhash",
             "lmhash", "thumbprint"],
}
_BENIGN_FIELDS = [
    ("os", ["Windows Server 2019", "Windows 10 Enterprise", "Ubuntu 22.04", "Debian 12", "RHEL 8.9"]),
    ("status", ["active", "disabled", "ok", "failed", "pending", "locked"]),
    ("role", ["admin", "user", "auditor", "operator", "readonly"]),
    ("service", ["ssh", "smb", "ldap", "winrm", "rdp", "mssql", "http"]),
    ("protocol", ["tcp", "udp", "NTLMv2", "Kerberos", "TLSv1.2"]),
    ("type", ["server", "workstation", "printer", "switch", "domain controller"]),
    ("enabled", ["true", "false", "yes", "no"]),
    ("severity", ["low", "medium", "high", "critical", "info"]),
    ("tool", ["nmap", "nuclei", "netexec", "bloodhound", "burp"]),
    ("cve", ["CVE-2020-1472", "CVE-2021-42278", "CVE-2019-0708", "CVE-2022-26923"]),
    ("host", ["localhost", "N/A", "unknown", "any"]),
    ("user", ["root", "Administrator", "SYSTEM", "guest", "anonymous", "nobody", "www-data"]),
    ("password", ["(null)", "********", "<redacted>", "None", "N/A", "<empty>"]),
    ("group", ["Domain Admins", "Domain Users", "Remote Desktop Users", "Backup Operators", "sudo", "wheel"]),
    ("shell", ["/bin/bash", "/usr/sbin/nologin", "cmd.exe", "powershell.exe"]),
    ("department", ["Sales", "Finance", "IT", "HR", "Legal", "Marketing", "Operations", "Support"]),
    ("etype", ["rc4_hmac", "aes256-cts-hmac-sha1-96", "aes128", "des-cbc-md5"]),
    ("encoding", ["base64", "utf-8", "hex", "gzip"]),
    ("module", ["lsadump::sam", "token::elevate", "auxiliary/scanner/smb/smb_login", "exploit/multi/handler"]),
]
_CONTEXT_HEAVY = list(CONTEXT_LABELS) * 3 + ["IP_ADDRESS", "DOMAIN", "EMAIL_ADDRESS", "HASH", "MAC_ADDRESS"]


def _value(c: Ctx, label: str) -> str:
    r = c.r
    if label == "HOSTNAME":
        return r.choice([c.hostname(c.host()), c.hostname(c.host()), c.workstation(), c.netbios])
    if label == "USERNAME":
        return r.choice([c.person().user, c.person().user, r.choice(c.svc)])
    if label == "PERSON":
        return c.display(c.person())
    if label == "ORGANIZATION":
        return r.choice([c.orgname(), c.orgname(), c.project])
    if label == "CREDENTIAL":
        return c.password()
    if label == "IP_ADDRESS":
        return c.host().ip
    if label == "DOMAIN":
        return r.choice([c.fqdn(c.host()), c.ad, c.web, f"www.{c.web}"])
    if label == "EMAIL_ADDRESS":
        return c.person().email
    if label == "MAC_ADDRESS":
        return c.mac()
    return r.choice([c.ntlm(), "".join(r.choices("0123456789abcdef", k=40)), "".join(r.choices("0123456789abcdef", k=64))])


def _table(c: Ctx, n: int):
    """A random schema and ``n`` rows of (value, tag) cells; tag is a label, "KEEP" or None."""
    r = c.r
    labels = list(dict.fromkeys(r.sample(_CONTEXT_HEAVY, len(_CONTEXT_HEAVY))))[: r.randint(2, 5)]
    schema: list[tuple[str, object]] = []
    used: set[str] = set()
    style = r.choice([str, str, str, str.upper, str.capitalize, lambda k: k.replace("_", "-")])
    for label in labels:
        key = style(r.choice(_pool(_KEYS[label], c.split)))
        if key not in used:
            used.add(key)
            schema.append((key, label))
    for key, choices in r.sample(_BENIGN_FIELDS, r.randint(1, 3)):
        key = style(key)
        if key not in used:
            used.add(key)
            schema.append((key, choices))
    if r.random() < 0.5:
        schema.append((style(r.choice(["id", "port", "pid", "rid", "count"])), "NUM"))
    r.shuffle(schema)
    rows = []
    for _ in range(n):
        row = []
        for _key, kind in schema:
            if isinstance(kind, list):
                row.append((r.choice(kind), "KEEP"))
            elif kind == "NUM":
                row.append((str(r.randint(1, 65535)), None))
            else:
                row.append((_value(c, kind), kind))
        rows.append(row)
    return [k for k, _ in schema], rows


def _put(d: Doc, cell) -> None:
    value, tag = cell
    if tag is None:
        d.raw(value)
    elif tag == "KEEP":
        d.ok(value)
    else:
        d.ent(value, tag)


def _ser_kv(d, keys, rows, r):
    sep, q = r.choice(["=", ": ", " = ", ":", "\t", " => "]), r.choice(["", "", '"', "'"])
    for row in rows:
        for k, cell in zip(keys, row, strict=False):
            d.raw(f"{k}{sep}{q}")
            _put(d, cell)
            d.raw(f"{q}\n")
        d.raw("\n")


def _ser_aligned(d, keys, rows, r):
    width = max(len(k) for k in keys) + r.randint(1, 6)
    for row in rows:
        for k, cell in zip(keys, row, strict=False):
            d.raw(f"{k:<{width}}: ")
            _put(d, cell)
            d.raw("\n")
        d.raw("\n")


def _ser_json(d, keys, rows, r):
    pretty, many = r.random() < 0.5, len(rows) > 1
    if many:
        d.raw("[\n" if pretty else "[")
    for i, row in enumerate(rows):
        d.raw("  {\n" if pretty else "{")
        for j, (k, cell) in enumerate(zip(keys, row, strict=False)):
            d.raw(f'    "{k}": "' if pretty else f'"{k}":"')
            _put(d, cell)
            d.raw('"' + ("" if j == len(keys) - 1 else ",\n" if pretty else ","))
        d.raw("\n  }" if pretty else "}")
        if i < len(rows) - 1:
            d.raw(",\n" if pretty else ",")
    d.raw(("\n]" if pretty else "]") if many else "")
    d.raw("\n")


def _ser_csv(d, keys, rows, r):
    delim, q = r.choice([",", ";", "|", "\t"]), r.choice(["", "", '"'])
    d.raw(delim.join(keys) + "\n")
    for row in rows:
        for j, cell in enumerate(row):
            d.raw((delim if j else "") + q)
            _put(d, cell)
            d.raw(q)
        d.raw("\n")


def _ser_md(d, keys, rows, r):
    d.raw("| " + " | ".join(keys) + " |\n|" + "---|" * len(keys) + "\n")
    for row in rows:
        for cell in row:
            d.raw("| ")
            _put(d, cell)
            d.raw(" ")
        d.raw("|\n")


def _ser_xml(d, keys, rows, r):
    tag, attrs = r.choice(["host", "asset", "entry", "record", "item", "account"]), r.random() < 0.5
    d.raw(f"<{tag}s>\n")
    for row in rows:
        d.raw(f"  <{tag}" + ("" if attrs else ">\n"))
        for k, cell in zip(keys, row, strict=False):
            d.raw(f' {k}="' if attrs else f"    <{k}>")
            _put(d, cell)
            d.raw('"' if attrs else f"</{k}>\n")
        d.raw("/>\n" if attrs else f"  </{tag}>\n")
    d.raw(f"</{tag}s>\n")


def _ser_logfmt(d, keys, rows, r):
    for row in rows:
        d.raw(f"{r.randint(0, 23):02d}:{r.randint(0, 59):02d}:{r.randint(0, 59):02d} "
              f"{r.choice(['INFO', 'WARN', 'DEBUG', 'ERROR'])} {r.choice(['auth', 'sync', 'inventory', 'audit'])}")
        for k, cell in zip(keys, row, strict=False):
            q = '"' if " " in cell[0] else ""
            d.raw(f" {k}={q}")
            _put(d, cell)
            d.raw(q)
        d.raw("\n")


def _ser_sql(d, keys, rows, r):
    table = r.choice(["assets", "users", "accounts", "inventory", "audit_log", "endpoints"])
    for row in rows:
        d.raw(f"INSERT INTO {table} ({', '.join(keys)}) VALUES (")
        for j, cell in enumerate(row):
            d.raw((", " if j else "") + "'")
            _put(d, cell)
            d.raw("'")
        d.raw(");\n")


def _ser_yaml(d, keys, rows, r):
    d.raw(r.choice(["items:\n", "hosts:\n", "accounts:\n", "- name: inventory\n  entries:\n"]))
    for row in rows:
        for j, (k, cell) in enumerate(zip(keys, row, strict=False)):
            d.raw(("  - " if j == 0 else "    ") + f"{k}: ")
            _put(d, cell)
            d.raw("\n")


def _ser_ini(d, keys, rows, r):
    name = r.choice(["target", "profile", "connection", "node", "share"])
    for i, row in enumerate(rows):
        d.raw(f"[{name}{i + 1}]\n")
        for k, cell in zip(keys, row, strict=False):
            d.raw(f"{k} = ")
            _put(d, cell)
            d.raw("\n")
        d.raw("\n")


def _ser_cols(d, keys, rows, r):
    widths = [max(len(k), *(len(row[j][0]) for row in rows)) + 2 for j, k in enumerate(keys)]
    d.raw("".join(k.ljust(w) for k, w in zip(keys, widths, strict=False)).rstrip() + "\n")
    d.raw("".join(("-" * len(k)).ljust(w) for k, w in zip(keys, widths, strict=False)).rstrip() + "\n")
    for row in rows:
        for j, cell in enumerate(row):
            _put(d, cell)
            d.raw(" " * (widths[j] - len(cell[0])) if j < len(row) - 1 else "")
        d.raw("\n")


_SERIALIZERS = [_ser_kv, _ser_aligned, _ser_json, _ser_csv, _ser_md, _ser_xml, _ser_logfmt, _ser_sql,
                _ser_yaml, _ser_ini, _ser_cols]


def _structures(items: list, split: str) -> list:
    """Layouts: training gets three quarters, eval gets all of them."""
    return items if split == "eval" else _pool(items, "train")


@template()
def t_records(d: Doc, c: Ctx) -> None:
    r = c.r
    ser = r.choice(_structures(_SERIALIZERS, c.split))
    n = r.randint(2, 6) if ser in (_ser_csv, _ser_md, _ser_cols, _ser_sql, _ser_logfmt) else r.randint(1, 3)
    keys, rows = _table(c, n)
    ser(d, keys, rows, r)


_PROMPTS = [
    "$ ", "# ", "PS C:\\> ", "C:\\> ", "┌──([[kali]]㉿[[kali]])-[~]\n└─$ ", "<<u:USERNAME>>@<<h:HOSTNAME>>:~$ ",
    "[[root]]@[[kali]]:~# ", "PS C:\\Users\\<<u:USERNAME>>> ", "[<<u:USERNAME>>@<<h:HOSTNAME>> ~]$ ",
    "<<h:HOSTNAME>>:/tmp # ", "msf6 > ", "(venv) $ ", "<<nb:HOSTNAME>>\\<<u:USERNAME>>@<<ws:HOSTNAME>> C:\\> ", "> ",
]
_COMMANDS = [
    "[[xfreerdp]] /v:<<h:HOSTNAME>> /u:<<u:USERNAME>> /p:'<<pw:CREDENTIAL>>' /d:<<nb:HOSTNAME>> +clipboard",
    "[[impacket-psexec]] <<nb:HOSTNAME>>/<<u:USERNAME>>:'<<pw:CREDENTIAL>>'@<<ip:IP_ADDRESS>>",
    "[[evil-winrm]] -i <<ip:IP_ADDRESS>> -u <<u:USERNAME>> -p '<<pw:CREDENTIAL>>'",
    "[[ssh]] <<u:USERNAME>>@<<h:HOSTNAME>> -p 2222",
    "[[hydra]] -l <<u:USERNAME>> -P [[rockyou.txt]] <<fqdn:DOMAIN>> ssh",
    "[[mysql]] -h <<h:HOSTNAME>> -u <<svc:USERNAME>> -p<<pw:CREDENTIAL>>",
    "[[smbmap]] -H <<ip:IP_ADDRESS>> -d <<nb:HOSTNAME>> -u <<u:USERNAME>> -p <<pw:CREDENTIAL>>",
    "[[rpcclient]] -U '<<u:USERNAME>>%<<pw:CREDENTIAL>>' <<ip:IP_ADDRESS>>",
    "[[ldapsearch]] -x -H ldap://<<fqdn:DOMAIN>> -D '<<upn:EMAIL_ADDRESS>>' -w '<<pw:CREDENTIAL>>' -b '<<dn>>'",
    "[[sqlcmd]] -S <<h:HOSTNAME>> -U <<svc:USERNAME>> -P <<pw:CREDENTIAL>> -Q 'select @@version'",
    "[[curl]] -sk -u <<u:USERNAME>>:<<pw:CREDENTIAL>> https://<<fqdn:DOMAIN>>/api/v1/status",
    "[[net use]] \\\\<<h:HOSTNAME>>\\C$ /user:<<nb:HOSTNAME>>\\<<u:USERNAME>> <<pw:CREDENTIAL>>",
    "[[runas]] /user:<<nb:HOSTNAME>>\\<<u:USERNAME>> cmd.exe",
    "[[wmic]] /node:<<h:HOSTNAME>> /user:<<u:USERNAME>> /password:<<pw:CREDENTIAL>> process call create calc.exe",
    "[[Enter-PSSession]] -ComputerName <<h:HOSTNAME>> -Credential <<nb:HOSTNAME>>\\<<u:USERNAME>>",
    "[[sshpass]] -p '<<pw:CREDENTIAL>>' scp backup.tgz <<u:USERNAME>>@<<h:HOSTNAME>>:/tmp/",
    "[[psql]] postgresql://<<svc:USERNAME>>:<<pw:CREDENTIAL>>@<<fqdn:DOMAIN>>:5432/<<db>>",
    "[[mount]] -t cifs //<<h:HOSTNAME>>/<<share>> /mnt -o username=<<u:USERNAME>>,password=<<pw:CREDENTIAL>>",
    "[[GetNPUsers.py]] <<ad:DOMAIN>>/<<u:USERNAME>> -no-pass -dc-ip <<ip:IP_ADDRESS>>",
    "[[bloodhound-python]] -d <<ad:DOMAIN>> -u <<u:USERNAME>> -p '<<pw:CREDENTIAL>>' -ns <<ip:IP_ADDRESS>> -c All",
    "[[nmap]] -sV -p- <<h:HOSTNAME>> <<h2:HOSTNAME>> <<ip:IP_ADDRESS>>",
    "[[ping]] -c 1 <<h:HOSTNAME>>",
    "[[nslookup]] <<h:HOSTNAME>> <<ip:IP_ADDRESS>>",
    "[[kinit]] <<realm:EMAIL_ADDRESS>>",
    "[[su]] - <<u:USERNAME>>",
    "[[sudo]] -u <<svc:USERNAME>> [[/bin/bash]]",
    "[[crackmapexec]] winrm <<h:HOSTNAME>> -u <<u:USERNAME>> -H <<hash:HASH>>",
    "[[telnet]] <<h:HOSTNAME>> 25",
    "[[rsync]] -av /srv/<<share>>/ <<u:USERNAME>>@<<h:HOSTNAME>>:/backup/",
    "[[Invoke-Command]] -ComputerName <<h:HOSTNAME>>,<<h2:HOSTNAME>> -ScriptBlock { hostname }",
    "[[net]] rpc password <<u2:USERNAME>> '<<pw2:CREDENTIAL>>' -U <<nb:HOSTNAME>>/<<u:USERNAME>>%'<<pw:CREDENTIAL>>' -S <<h:HOSTNAME>>",
    "[[certipy]] req -u <<upn:EMAIL_ADDRESS>> -p '<<pw:CREDENTIAL>>' -target <<fqdn:DOMAIN>> -template User",
    "[[ftp]] <<h:HOSTNAME>>\nName (<<h2:HOSTNAME>>:[[root]]): <<u:USERNAME>>\nPassword: <<pw:CREDENTIAL>>",
    "[[winexe]] -U '<<nb:HOSTNAME>>/<<u:USERNAME>>%<<pw:CREDENTIAL>>' //<<h:HOSTNAME>> cmd",
    "[[gpp-decrypt]] <<b64>>\n<<pw:CREDENTIAL>>",
    "echo '<<u:USERNAME>>:<<pw:CREDENTIAL>>' | [[chpasswd]]",
    "[[aws]] s3 ls s3://<<slug:ORGANIZATION>>-backups/ --profile <<slug:ORGANIZATION>>",
    "[[kubectl]] config use-context <<slug:ORGANIZATION>>-prod",
    "[[git]] clone git@gitlab.<<web:DOMAIN>>:<<slug:ORGANIZATION>>/infra.git",
    "[[az]] login --tenant <<tenant:DOMAIN>> -u <<mail:EMAIL_ADDRESS>> -p '<<pw:CREDENTIAL>>'",
    "[[terraform]] workspace select <<slug:ORGANIZATION>>",
    "[[docker]] login registry.<<web:DOMAIN>> -u <<svc:USERNAME>> -p <<pw:CREDENTIAL>>",
    "[[ansible]] -i inventories/<<slug:ORGANIZATION>> <<h:HOSTNAME>> -m ping -u <<u:USERNAME>>",
    "[[mimikatz]] # [[lsadump::sam]] /system:sys.hiv /sam:sam.hiv",
    "[[mimikatz]] # [[kerberos::ptt]] <<u:USERNAME>>.kirbi",
    "[[Rubeus]] [[asktgt]] /user:<<u:USERNAME>> /password:<<pw:CREDENTIAL>> /domain:<<ad:DOMAIN>> /enctype:[[aes256]]",
    "[[msfconsole]] -x 'use [[auxiliary/scanner/smb/smb_login]]; set RHOSTS <<ip:IP_ADDRESS>>; set SMBUser <<u:USERNAME>>; run'",
    "echo <<b64>> | [[base64]] -d",
    "[[setspn]] -S [[HTTP]]/<<h:HOSTNAME>> <<nb:HOSTNAME>>\\<<svc:USERNAME>>",
    "[[helm]] upgrade <<projl:ORGANIZATION>>-api ./chart -n <<projl:ORGANIZATION>>-staging",
    "cd /opt/<<projl:ORGANIZATION>>/releases && ls -la",
    "[[docker]] pull registry.<<web:DOMAIN>>/<<projl:ORGANIZATION>>/worker:latest",
    "[[git]] checkout feature/<<projl:ORGANIZATION>>-sso",
    "[[snmpget]] -v2c -c <<pw:CREDENTIAL>> <<h:HOSTNAME>> sysUpTime.0",
    "[[onesixtyone]] -c community.txt <<ip:IP_ADDRESS>>   # hit: <<pw:CREDENTIAL>>",
]
_OUTPUTS = [
    "[+] <<nb:HOSTNAME>>\\<<u:USERNAME>> (Pwn3d!)",
    "Permission denied (publickey,password).",
    "Connection to <<h:HOSTNAME>> closed.",
    "[-] Login failed for user '<<u:USERNAME>>'.",
    "ERROR 1045 (28000): Access denied for user '<<svc:USERNAME>>'@'<<ip:IP_ADDRESS>>' (using password: YES)",
    "Warning: Permanently added '<<h:HOSTNAME>>' ([[ED25519]]) to the list of known hosts.",
    "Last login: Mon Nov 16 09:12:44 2026 from <<ip:IP_ADDRESS>>",
    "[*] Authenticated as <<u:USERNAME>> on <<h:HOSTNAME>>",
    "The command completed successfully.",
    "[[STATUS_ACCESS_DENIED]]",
    "Connecting to <<h:HOSTNAME>> (<<ip:IP_ADDRESS>>:445)... done",
    "<<u:USERNAME>>@<<h:HOSTNAME>>'s password: ",
    "Welcome to [[Ubuntu 22.04.4 LTS]] ([[GNU/Linux 5.15.0-112-generic x86_64]])",
    "[!] Clock skew is too great with <<fqdn:DOMAIN>>",
    "[[debug1]]: Remote protocol version 2.0, remote software version [[OpenSSH_8.9p1]]",
    "[[debug1]]: kex: algorithm [[curve25519-sha256]], host key [[ssh-ed25519]], protocol [[ssh2]]",
    "[*] Encoding [[base64]], etype [[rc4_hmac]], cipher [[aes256-cts-hmac-sha1-96]]",
    "[+] Module [[post/windows/gather/hashdump]] completed",
    "Hash-Mode [[13100]] ([[Kerberos 5, etype 23, TGS-REP]])",
]


@template()
def t_cli(d: Doc, c: Ctx) -> None:
    r = c.r
    prompts, commands = _structures(_PROMPTS, c.split), _structures(_COMMANDS, c.split)
    outputs = _structures(_OUTPUTS, c.split)
    prompt = r.choice(prompts)
    pv = c.values()
    for _ in range(r.randint(1, 4)):
        d.f(prompt, **pv)
        d.f(r.choice(commands), **(v := c.values()))
        d.raw("\n")
        for _ in range(r.choice([0, 0, 1, 1, 2])):
            d.f(r.choice(outputs), **(v if r.random() < 0.6 else c.values()))
            d.raw("\n")


_SENTENCES = [
    "The server <<h:HOSTNAME>> is still running [[Windows Server 2012 R2]].",
    "<<p:PERSON>> confirmed that <<h:HOSTNAME>> will be decommissioned in Q2.",
    "We logged in as <<u:USERNAME>> using <<pw:CREDENTIAL>>.",
    "According to <<p:PERSON>> (<<org:ORGANIZATION>>), the scope excludes <<h:HOSTNAME>>.",
    "Default credentials (<<u:USERNAME>> / <<pw:CREDENTIAL>>) were accepted by the management interface of <<h:HOSTNAME>>.",
    "<<org:ORGANIZATION>> uses <<proj:ORGANIZATION>> as its internal ticketing system.",
    "The backup job on <<h:HOSTNAME>> runs as <<svc:USERNAME>>.",
    "Contact: <<p:PERSON>>, <<mail:EMAIL_ADDRESS>>.",
    "Scope: <<cidr:CIDR>> and the web application at <<fqdn:DOMAIN>>.",
    "pivoted <<h:HOSTNAME>> -> <<h2:HOSTNAME>> -> <<h3:HOSTNAME>>",
    "creds: <<u:USERNAME>>:<<pw:CREDENTIAL>>",
    "tried <<pw:CREDENTIAL>>, <<pw2:CREDENTIAL>> and <<pw3:CREDENTIAL>> against <<u:USERNAME>> - no luck",
    "todo: ask <<p:PERSON>> about the <<h:HOSTNAME>> firewall rule",
    "Mr. <<last:PERSON>> from <<org:ORGANIZATION>> will send the VPN profile tomorrow.",
    "<<u:USERNAME>> is a member of [[Domain Admins]] and logs on to <<ws:HOSTNAME>> daily.",
    "The password <<pw:CREDENTIAL>> is shared between <<u:USERNAME>> and <<u2:USERNAME>>.",
    "[[SMB]] signing is not enforced on <<h:HOSTNAME>> or <<h2:HOSTNAME>>.",
    "Ing. <<p:PERSON>> is the system owner; his deputy is <<p2:PERSON>>.",
    "<<org:ORGANIZATION>> asked us to stop testing <<fqdn:DOMAIN>> at 17:00.",
    "local admin on <<ws:HOSTNAME>> = <<u:USERNAME>> (<<pw:CREDENTIAL>>)",
    "The [[krbtgt]] account has not been rotated since 2019.",
    "No [[EDR]] was observed on the workstation.",
    "Patch level is roughly two years behind.",
    "The [[TLS 1.0]] protocol is still enabled on the load balancer.",
    "The account [[guest]] is disabled, but [[Administrator]] is not renamed.",
    "user [[root]] can log in over [[SSH]] with a password on <<h:HOSTNAME>>",
    "<<first:PERSON>> said the old <<proj:ORGANIZATION>> database still lives on <<h:HOSTNAME>>.",
    "Found a KeePass file on <<ws:HOSTNAME>>; master password was <<pw:CREDENTIAL>>.",
    "Server <<h:HOSTNAME>> je dostupný z internetu.",
    "Účet <<u:USERNAME>> patrí používateľovi <<p:PERSON>>.",
    "Prihlásili sme sa heslom <<pw:CREDENTIAL>>.",
    "Podľa pána <<last:PERSON>> zo spoločnosti <<org:ORGANIZATION>> je <<h:HOSTNAME>> mimo rozsahu testu.",
    "Na serveru <<h:HOSTNAME>> běží zastaralý [[Apache 2.4.29]].",
    "Uživatel <<u:USERNAME>> má heslo <<pw:CREDENTIAL>> a je lokálním správcem na <<ws:HOSTNAME>>.",
    "Zákazník <<org:ORGANIZATION>> požaduje retest do konce měsíce.",
    "Der Server <<h:HOSTNAME>> ist aus dem Gastnetz erreichbar.",
    "Das Konto <<u:USERNAME>> gehört <<p:PERSON>>.",
    "Das Passwort <<pw:CREDENTIAL>> funktioniert auch auf <<h:HOSTNAME>>.",
    "Herr <<last:PERSON>> (<<org:ORGANIZATION>>) hat den Zugang zu <<h:HOSTNAME>> freigegeben.",
    "Heslo k účtu <<svc:USERNAME>> je <<pw:CREDENTIAL>>, platí aj na <<h2:HOSTNAME>>.",
    "<<p:PERSON>> <<<mail:EMAIL_ADDRESS>>> is the point of contact for <<proj:ORGANIZATION>>.",
    "RDP to <<h:HOSTNAME>> (<<ip:IP_ADDRESS>>) works with <<nb:HOSTNAME>>\\<<u:USERNAME>>.",
    "The client (<<org:ORGANIZATION>>) reuses <<pw:CREDENTIAL>> for every service account.",
    "It looks like <<h:HOSTNAME>> and <<h2:HOSTNAME>> share the same local administrator hash <<hash:HASH>>.",
    "Nothing interesting on <<h:HOSTNAME>>; moving on.",
    "The [[Zerologon]] check against the domain controller came back negative.",
    "<<u:USERNAME>> / <<pw:CREDENTIAL>> -> works on <<h:HOSTNAME>>, fails on <<h2:HOSTNAME>>",
    "Signed off by <<p:PERSON>>, <<org:ORGANIZATION>>.",
    "the <<slug:ORGANIZATION>> tenant has no conditional access policy",
    "bucket <<slug:ORGANIZATION>>-backups is world-readable",
    "everything under /srv/<<slug:ORGANIZATION>>/ is owned by <<svc:USERNAME>>",
    "Na stanici <<ws:HOSTNAME>> je prihlásený <<u:USERNAME>>.",
    "Zo servera <<h:HOSTNAME>> sa dá dostať na stanicu <<ws:HOSTNAME>>.",
    "Počítač <<ws:HOSTNAME>> patrí pani <<last:PERSON>>.",
    "Na stroji <<h:HOSTNAME>> beží služba pod účtom <<svc:USERNAME>>.",
    "Správca <<p:PERSON>> spravuje doménový radič <<h:HOSTNAME>> aj tlačový server <<h2:HOSTNAME>>.",
    "Ze stanice <<ws:HOSTNAME>> se uživatel <<u:USERNAME>> hlásí na server <<h:HOSTNAME>>.",
    "Na počítači <<ws:HOSTNAME>> jsme našli heslo <<pw:CREDENTIAL>> v souboru na ploše.",
    "Auf dem Rechner <<ws:HOSTNAME>> ist <<u:USERNAME>> lokaler Administrator.",
    "Vom Server <<h:HOSTNAME>> erreicht man die Arbeitsstation <<ws:HOSTNAME>>.",
    "Projekt <<proj:ORGANIZATION>> beží na serveri <<h:HOSTNAME>>.",
    "codename for the migration is <<proj:ORGANIZATION>>, owner <<p:PERSON>>",
    "<<proj:ORGANIZATION>> goes live next month; the staging box is <<h:HOSTNAME>>",
    "The module [[kerberos::golden]] needs the [[krbtgt]] hash, which we do not have.",
    "Output was [[base64]]-encoded and sent over [[ssh2]].",
    "SPN [[MSSQLSvc]]/<<h:HOSTNAME>>:1433 is registered to <<svc:USERNAME>>.",
    "The certificate CN=<<h:HOSTNAME>>-SSL was issued by CN=<<nb:HOSTNAME>>-RootCA.",
    "machine account <<h:HOSTNAME>>$ has unconstrained delegation",
    "backup job <<h:HOSTNAME>>-daily failed; the replica <<h2:HOSTNAME>>-replica is three days behind",
    "GPO <<nb:HOSTNAME>>-<<h:HOSTNAME>>-Baseline is linked at the domain root",
    "DFS target <<nb:HOSTNAME>>-<<h:HOSTNAME>>-DFS still points at the old share",
    "tunnel interface tun-<<h:HOSTNAME>>-01 comes up on boot",
    "the <<projl:ORGANIZATION>> namespace has no network policy",
    "logs are under /var/log/<<projl:ORGANIZATION>>/ and world-readable",
    "pipeline <<projl:ORGANIZATION>>-deploy runs as <<svc:USERNAME>> on <<h:HOSTNAME>>",
    "the read-only community string is <<pw:CREDENTIAL>>, read-write is <<pw2:CREDENTIAL>>",
    "switches at <<org:ORGANIZATION>> all share the enable secret <<pw:CREDENTIAL>>",
]
_JOINERS = [" ", "\n", "\n- ", "\n\n", " ", "\n* ", "\n", "; "]


@template()
def t_prose(d: Doc, c: Ctx) -> None:
    r = c.r
    frames = _structures(_SENTENCES, c.split)
    joiner = r.choice(_JOINERS)
    if joiner.strip():
        d.raw(joiner.lstrip("\n"))
    for i, frame in enumerate(r.sample(frames, r.randint(2, 5))):
        if i:
            d.raw(joiner)
        d.f(frame, **c.values())
    d.raw("\n")


_TOOL_LINES = [
    "[[mimikatz 2.2.0]] (x64) #19041 by [[Benjamin DELPY]] `[[gentilkiwi]]`",
    "[[mimikatz]] # [[privilege::debug]]\nPrivilege '20' OK",
    "[[mimikatz]] # [[token::elevate]]",
    "[[mimikatz]] # [[vault::cred]] /patch",
    "[[mimikatz]] # [[dpapi::masterkey]] /in:key /rpc",
    "[[Impacket v0.12.0]] - Copyright Fortra, LLC and its affiliated companies",
    "[[Rubeus]] v2.3.2 by [[harmj0y]]",
    "[[CrackMapExec]] by [[byt3bl33d3r]] and [[mpgn]]",
    "[[BloodHound.py]] by [[dirkjanm]]",
    "[[Kerbrute]] v1.0.3 by [[Ronnie Flathers]] [[@ropnop]]",
    "[[sqlmap]]/1.8 by [[Bernardo Damele]] and [[Miroslav Stampar]]",
    "[[Responder 3.1.4]] by [[Laurent Gaffie]]",
    "[[hashcat]] ([[v6.2.6]]) starting in [[autodetect]] mode",
    "use [[exploit/multi/handler]]\nset PAYLOAD [[windows/x64/meterpreter/reverse_tcp]]",
    "[[Get-NetUser]] | select samaccountname, description",
    "[[Invoke-Kerberoast]] -OutputFormat [[Hashcat]] | fl",
    "[[Get-DomainComputer]] -Unconstrained -Properties dnshostname",
    "[[nuclei]] -t [[cves/2021/CVE-2021-44228.yaml]] -severity critical",
    "[*] Using [[rc4_hmac]] ([[etype 23]]); output is [[base64]]",
    "[[SharpHound]] by [[SpecterOps]], collection method [[DCOnly]]",
    "[[gobuster]] v3.6 by [[OJ Reeves]] ([[@TheColonial]]) & [[Christian Mehlmauer]] ([[@firefart]])",
    "[[ffuf]] v2.1.0 :: Method : GET :: Wordlist : [[common.txt]]",
    "[[evil-winrm]] shell v3.5 :: Info: Establishing connection to remote endpoint",
    "[[certipy]] [[shadow]] auto -account <<u:USERNAME>> -dc-ip <<ip:IP_ADDRESS>>",
    "[[lsassy]] -d <<ad:DOMAIN>> -u <<u:USERNAME>> -p '<<pw:CREDENTIAL>>' <<ip:IP_ADDRESS>>",
    "[+] <<h:HOSTNAME>> ([[Windows Server 2019]]) vulnerable to [[CVE-2020-1472]]",
    "target <<h:HOSTNAME>> session opened as <<nb:HOSTNAME>>\\<<u:USERNAME>>",    "[!] [[ESC8]] : Web Enrollment is enabled and Request Disposition is set to Issue",
    "[!] Vulnerabilities: [[ESC4]], [[ESC6]], [[ESC11]]",
    "checks: [[PetitPotam]], [[noPac]], [[PrintNightmare]], [[MS17-010]] against <<h:HOSTNAME>>",
    "<<u:USERNAME>> [[pts/2]]        <<ip:IP_ADDRESS>>    09:41    1.00s  0.04s  0.00s [[w]]",
    "<<u:USERNAME>>   [[tty1]]         2026-11-03 08:12",
    "[[openssl]] [[x509]] -in server.crt -noout -subject -issuer",
    "[[openssl]] [[s_server]] -accept 4433 -cert server.crt -key server.key",
    "[[kubectl]] get pods -o [[wide]] --all-namespaces",
    "wordlists: [[rockyou.txt]], [[SecLists]]/Passwords/[[xato-net-10-million-passwords.txt]]",    "[[coredns-5d78c9869d-hx7kp]]   1/1   Running   0   12d",
    "deployment [[ingress-nginx-controller]] scaled to 3 replicas",
    "certificate template [[SubCA]] allows [[Client Authentication]]",
]


@template()
def t_tool_noise(d: Doc, c: Ctx) -> None:
    """Tool banners, module names and internals. Author names and handles here are
    public parts of the tool, not client data, and must survive."""
    r = c.r
    for line in r.sample(_structures(_TOOL_LINES, c.split), r.randint(3, 7)):
        d.f(line, **c.values())
        d.raw("\n")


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
    d.f("[[Certipy v4.8.2]] - by [[Oliver Lyak]] ([[ly4k]])\n\nCertificate Authorities\n  0\n    CA Name      : <<nb:HOSTNAME>>-<<cah:HOSTNAME>>-CA\n",
        nb=c.netbios, cah=ca.name.upper())
    d.f("    DNS Name     : <<fqdn:DOMAIN>>\n    Certificate Subject : CN=<<nb:HOSTNAME>>-<<cah:HOSTNAME>>-CA, DC=<<a:ORGANIZATION>>, DC=<<b>>\n",
        fqdn=c.fqdn(ca), nb=c.netbios, cah=ca.name.upper(), a=c.slug, b=c.ad.split(".")[-1])
    d.f("Certificate Templates\n  0\n    Template Name : <<tpl>>\n    Enrollment Rights : <<nb:HOSTNAME>>\\[[Domain Users]]\n"
        "    [!] Vulnerabilities\n      [[ESC1]] : enrollee supplies subject\n    Owner : <<nb2:HOSTNAME>>\\<<own:USERNAME>>\n",
        tpl=r.choice(["UserAuth", "WebServerV2", "VPN-Client"]), nb=c.netbios, nb2=c.netbios, own=c.person().user)


@template(heldout=True)
def t_snmp(d: Doc, c: Ctx) -> None:
    r = c.r
    h = c.host()
    p = c.person()
    d.f("$ [[snmpwalk]] -v2c -c <<comm:CREDENTIAL>> <<ip:IP_ADDRESS>> system\n", comm=c.slug + r.choice(_pool(_SLUG_SUFFIX, c.split)),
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
    d.f("   i:DC = <<b>>, DC = <<a:ORGANIZATION>>, CN = <<ca:ORGANIZATION>> Issuing CA\n---\nNew, [[TLSv1.3]], Cipher is [[TLS_AES_256_GCM_SHA384]]\n",
        b=c.ad.split(".")[-1], a=c.slug, ca=c.org)
    d.f("subjectAltName: DNS:<<san1:DOMAIN>>, DNS:<<san2:DOMAIN>>, email:<<mail:EMAIL_ADDRESS>>\n",
        san1=f"{sub}.{c.web}", san2=c.fqdn(c.host()), mail=c.person().email)


@template(heldout=True)
def t_kubectl(d: Doc, c: Ctx) -> None:
    r = c.r
    proj = c.project.lower()
    d.f("$ [[kubectl]] get nodes -o wide\nNAME        STATUS   ROLES           VERSION   INTERNAL-IP\n")
    for h in r.sample(c.hosts, 2):
        d.f("<<h:HOSTNAME>>   Ready    control-plane   [[v1.29.4]]   <<ip:IP_ADDRESS>>\n", h=h.name.lower(), ip=h.ip)
    d.f("$ [[kubectl]] -n <<proj:ORGANIZATION>>-prod get secret db-credentials -o jsonpath='{.data}' | base64 -d\n", proj=proj)
    d.f("<<u:USERNAME>>:<<pw:CREDENTIAL>>\n$ [[kubectl]] -n <<proj:ORGANIZATION>>-prod describe pod api-7d9f\n", u=r.choice(c.svc),
        pw=c.password(), proj=proj)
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
            d.f("LDAP  <<ip:IP_ADDRESS>>  389  <<h:HOSTNAME>>  <<u:USERNAME>>   <<ts>>  0        <<name:PERSON>>, <<dep:KEEP>>\n",
                ip=h.ip, h=h.name.upper(), u=p.user, ts=c.ts(), name=p.name, dep=r.choice(["Finance", "IT", "Sales"]))


@template(heldout=True)
def t_powerview(d: Doc, c: Ctx) -> None:
    r = c.r
    p = c.person()
    d.f("PS C:\\Tools> [[Get-DomainUser]] -Identity <<u:USERNAME>> -Properties samaccountname,description,memberof\n\n",
        u=p.user)
    for q in [p, *r.sample(c.people, 2)]:
        d.f("samaccountname   : <<u:USERNAME>>\ndisplayname      : <<name:PERSON>>\n", u=q.user, name=c.display(q))
        if r.random() < 0.4:
            d.f("description      : <<note>> <<pw:CREDENTIAL>>\n", note=r.choice(["pw", "default", "heslo", "tmp"]),
                pw=c.password())
        else:
            d.f("description      : <<dep:KEEP>> / <<org:ORGANIZATION>>\n", dep=r.choice(["Finance", "IT", "Sales"]),
                org=c.orgname())
        d.f("memberof         : CN=[[Remote Desktop Users]],CN=Builtin,<<dn>>\nlogonworkstation : <<ws:HOSTNAME>>\n"
            "lastlogon        : <<ts>>\n\n", dn=c.dn, ws=c.workstation(q), ts=c.ts())


@template(heldout=True)
def t_auth_log(d: Doc, c: Ctx) -> None:
    r = c.r
    h = c.host()
    for _ in range(r.randint(3, 5)):
        v = c.values()
        d.f("<<ts>> <<h:HOSTNAME>> ", ts=c.ts(), h=h.name.lower())
        d.f(r.choice([
            "[[sshd]][<<pid>>]: Accepted password for <<u:USERNAME>> from <<ip:IP_ADDRESS>> port <<port>> ssh2\n",
            "[[sshd]][<<pid>>]: Failed password for invalid user <<u:USERNAME>> from <<ip:IP_ADDRESS>> port <<port>> ssh2\n",
            "[[sudo]]: <<u:USERNAME>> : TTY=pts/0 ; PWD=/home/<<u:USERNAME>> ; USER=[[root]] ; COMMAND=[[/usr/bin/vim]] /etc/shadow\n",
            "[[openvpn]][<<pid>>]: <<ip:IP_ADDRESS>>:<<port>> [<<u:USERNAME>>] Peer Connection Initiated with [AF_INET]<<ip2:IP_ADDRESS>>:<<port>>\n",
            "[[su]]: (to <<svc:USERNAME>>) <<u:USERNAME>> on pts/1\n",
            "[[CRON]][<<pid>>]: (<<svc:USERNAME>>) CMD (/opt/<<share>>/sync.sh <<h2:HOSTNAME>>)\n",
        ]), pid=r.randint(300, 65000), port=r.randint(1024, 65000), **v)


# ---------------------------------------------------------------------------
# Augmentation: what real traffic does to tool output before it reaches the
# detector — pasted into a prompt, indented, numbered, cropped by the chunker,
# glued to other output. Applied to plain text only; labels cannot move.
# ---------------------------------------------------------------------------
_LINE_PREFIX = ["    ", "\t", "> ", "| ", "  | ", "# ", "[stdout] ", "[*] ", "+ ", "│ ", "out: ", ">> "]
_PREAMBLE = [
    "Here is the output:\n", "Output from the jump box:\n", "this is what I got\n", "```\n", "```text\n",
    "Can you look at this?\n\n", "From the client's environment:\n", "<tool_result>\n", "stdout:\n",
    "Tu je výstup:\n", "Pozri sa na toto:\n", "Ausgabe:\n",
]
_QUESTION = [
    "\nWhat should I try next?\n", "\nIs this exploitable?\n", "\nSummarise the findings above.\n",
    "\nCan you parse this into a table?\n", "\n```\n", "\nWhich of these are worth reporting?\n",
    "\nČo s tým ďalej?\n", "\n</tool_result>\n", "\nWrite the finding for the report.\n",
    "\nAny quick wins here?\n", "\nWas ist der nächste Schritt?\n", "\nexplain line by line\n",
]


def _to_lines(segs: list[list]) -> list[list[list]]:
    lines, cur = [], []
    for text, tag in segs:
        if tag is not None:
            cur.append([text, tag])
            continue
        parts = text.split("\n")
        for i, part in enumerate(parts):
            last = i == len(parts) - 1
            piece = part if last else part + "\n"
            if piece:
                cur.append([piece, None])
            if not last:
                lines.append(cur)
                cur = []
    if cur:
        lines.append(cur)
    return lines


def _from_lines(lines: list[list[list]]) -> list[list]:
    d = Doc()
    for line in lines:
        for text, tag in line:
            if tag is None:
                d.raw(text)
            else:
                d.segs.append([text, tag])
    return d.segs


def augment(d: Doc, r: random.Random, split: str) -> None:
    """Randomly perturb ``d`` in place. Entities and keep-spans are never edited
    (except for a consistent case change of hostnames / domains)."""
    lines = _to_lines(d.segs)
    if len(lines) >= 4 and r.random() < 0.15:                      # dropped lines
        lines = [ln for ln in lines if r.random() > 0.12] or lines
    if len(lines) >= 4 and r.random() < 0.20:                      # chunk-boundary crop
        a, b = r.randint(0, len(lines) // 3), len(lines) - r.randint(0, len(lines) // 3)
        lines = lines[a:b]
        head = lines[0][0]
        if head[1] is None and len(head[0]) > 8 and r.random() < 0.4:
            head[0] = head[0][r.randint(1, len(head[0]) - 2):]     # cut mid-line, never mid-entity
    if r.random() < 0.15:                                          # indentation / quoting / numbering
        mode = r.randrange(3)
        fixed = r.choice(_pool(_LINE_PREFIX, split))
        hh, mm = r.randint(0, 23), r.randint(0, 59)
        for i, line in enumerate(lines):
            prefix = fixed if mode == 0 else f"{i + 1:>3}: " if mode == 1 else f"[{hh:02d}:{mm:02d}:{i % 60:02d}] "
            line.insert(0, [prefix, None])
    segs = _from_lines(lines)

    if r.random() < 0.15:                                          # whitespace conventions
        mode = r.randrange(3)
        for seg in segs:
            if seg[1] is None:
                seg[0] = (re.sub(r" {2,}", " ", seg[0]) if mode == 0 else re.sub(r" {2,}", "\t", seg[0])
                          if mode == 1 else seg[0].replace("\n", "\r\n"))
    if r.random() < 0.12:                                          # case conventions
        mode = r.randrange(3)
        for seg in segs:
            if seg[1] == "HOSTNAME" and mode < 2:
                seg[0] = seg[0].upper() if mode == 0 else seg[0].lower()
            elif seg[1] == "DOMAIN" and mode == 2:
                seg[0] = seg[0].upper()
    d.segs = segs
    if r.random() < 0.20:                                          # pasted into a conversation
        body, d.segs = d.segs, []
        if r.random() < 0.7:
            d.raw(r.choice(_pool(_PREAMBLE, split)))
        for text, tag in body:
            if tag is None:
                d.raw(text)
            else:
                d.segs.append([text, tag])
        if r.random() < 0.7:
            d.raw(r.choice(_pool(_QUESTION, split)))
    if r.random() < 0.06:                                          # JSON-serialized: literal \\n, no real line breaks
        eol = r.choice(["\\n", "\\n", "\\r\\n"])
        for seg in d.segs:
            if seg[1] is None:
                seg[0] = seg[0].replace("\r\n", "\n").replace("\n", eol)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def template_names(split: str = "eval") -> list[str]:
    return [n for n, held, _ in _TEMPLATES if split == "eval" or not held]


def generate(n: int, split: str = "train", seed: int = 0, augment_samples: bool = True) -> list[Sample]:
    """Generate ``n`` labelled samples. Deterministic for a given (split, seed).

    With ``augment_samples`` (the default) about a third of the samples glue two
    or three tool outputs together and most get some perturbation (see
    ``augment``). Held-out templates are only ever mixed with each other, so
    the held-out recall figure stays clean.
    """
    if split not in ("train", "eval"):
        raise ValueError("split must be 'train' or 'eval'")
    r = random.Random(f"{split}:{seed}")
    pool = [t for t in _TEMPLATES if split == "eval" or not t[1]]
    by_kind = {held: [t for t in pool if t[1] == held] for held in (False, True)}
    out: list[Sample] = []
    ctx, left = None, 0
    for i in range(n):
        if left == 0:
            ctx, left = Ctx(r, split), r.randint(3, 8)
        left -= 1
        name, held, fn = pool[i % len(pool)]
        d = Doc()
        fn(d, ctx)
        names = [name]
        if augment_samples:
            k = r.random()
            for _ in range(2 if k < 0.08 else 1 if k < 0.35 else 0):
                if len(d.text) > 1200:
                    break
                other, _, fn2 = r.choice(by_kind[held])
                d.raw(r.choice(["\n", "\n\n", "\n---\n", "\n\n\n"]))
                fn2(d, ctx)
                names.append(other)
            augment(d, r, split)
        out.append(Sample(f"{split}-{seed}-{i:06d}", "+".join(names), split, held, d.text, d.spans, d.keep))
    return out


def write_jsonl(samples: list[Sample], path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        for s in samples:
            fh.write(json.dumps(s.to_json(), ensure_ascii=False) + "\n")
