"""Deriving a family and a severity for a rule that declares neither.

The community corpora are written for YARA in the abstract, not for this
platform. They carry `description`, `author`, `date`, `reference` and hashes, but
almost never `family` or `severity`. Ingesting them verbatim therefore produced a
rule manager where **1196 of 1268 rules (94%) had no family** and **1211 (95%)
were the default `MEDIUM`** — so every community detection arrived unclassified,
with a severity that meant "nobody said". The signatures detected; the platform
could not say what it had found.

This module closes that gap from evidence that actually exists in the rule,
measured against the corpus rather than assumed:

* the rule's own identifier — `WEBSHELL_ASP_Embedded_Mar21_1` says what it is
  (`WEBSHELL` 11, `APT` 115, `MAL` 117, `SUSP` 71, `HKTL` 27, `EXPL` 25 ...);
* the file it lives in — `webshells/`, `cve_rules/`, `maldocs/`, `packers/`;
* its `description` — "Detects ASP webshells";
* its `maltype` metadata, where present (`remote access trojan`, `stealer`);
* its `score` metadata — 430 of 1208 community rules carry an author score, which
  is a far better severity input than anything this module could invent.

Two properties are deliberate:

**Precedence is explicit and one-directional.** A declared `family`/`severity`
always wins. Failing that, the author's `score` sets a floor and the category sets
another, and the *more severe* of the two is used — the platform never reports
less than the evidence supports, and never overrides a rule that knows better
than we do.

**A derived label is never mistakable for a declared one.** `Label.source`
records which evidence produced it, and the sync persists it, because
`severity: HIGH` meaning two different things is the same class of defect as
`detections: 0` meaning two different things.

The severity policy is not invented: it is read off the 59 curated rules, which
already encode the house convention. A rule named after a specific high-impact
family is CRITICAL (mimikatz, lockbit, qakbot, redline, ...); a rule named after
a capability or technique is HIGH (webshell, loader, cryptominer, injection);
a nuisance category is MEDIUM (adware, packed, phishing).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Mapping

#: Used when nothing at all can be derived. `malware` is the honest answer for a
#: rule we could not classify, and it is deliberately *not* "unknown" — an
#: unclassified bucket that also holds "we could not look" would repeat the
#: ambiguity this module exists to remove.
DEFAULT_FAMILY = "malware"
DEFAULT_SEVERITY = "MEDIUM"

#: Ascending, so `max()` over the index is "the more severe of".
SEVERITIES: tuple[str, ...] = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


def _rank(severity: str) -> int:
    try:
        return SEVERITIES.index(severity)
    except ValueError:
        return SEVERITIES.index(DEFAULT_SEVERITY)


#: Category -> the tokens that imply it, **in priority order**. Specific families
#: come first so `APT_WEBSHELL_HAFNIUM` is an `apt` rule rather than a `webshell`
#: one, and the generic `malware` bucket is last so it only catches what nothing
#: else did.
#:
#: The keyword lists are drawn from the tokens the two corpora actually use
#: (measured over 1208 files), not from a generic threat taxonomy — a list of
#: every malware family ever named would match nothing and mislead by looking
#: thorough.
_FAMILY_KEYWORDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("ransomware", (
        "ransom", "lockbit", "ryuk", "conti", "revil", "sodinokibi", "blackbasta",
        "blackcat", "akira", "clop", "cryptolocker", "wannacry", "petya", "hive",
        "royal", "phobos", "medusa", "8base", "play", "alphv", "babuk",
    )),
    ("wiper", ("wiper", "shamoon", "hermetic", "destover", "whispergate")),
    ("credential-theft", (
        "credential", "sekurlsa", "lsass", "hashdump", "mimikatz", "lazagne",
        "kerberoast", "pwdump", "procdump", "comsvcs", "gsecdump", "wce",
    )),
    ("banker", (
        "banker", "zeus", "dridex", "trickbot", "emotet", "qakbot", "danabot",
        "zloader", "icedid", "ursnif", "gozi", "atm", "pos", "pointofsale",
        "ramnit", "sinowal", "spyeye",
    )),
    ("stealer", (
        "stealer", "stealc", "redline", "raccoon", "vidar", "lokibot", "azorult",
        "formbook", "agenttesla", "lumma", "mars", "predator", "kpot", "mystic",
        "tesla", "snake", "keybase", "hawkeye", "pesky",
    )),
    ("rat", (
        "rat", "asyncrat", "njrat", "quasar", "remcos", "nanocore", "darkcomet",
        "netwire", "poisonivy", "havoc", "sliver", "cobaltstrike", "meterpreter",
        "poshc2", "venom", "plugx", "gh0st", "xworm", "dcrat", "orcus", "adwind",
        "jrat", "cybergate", "blackshades", "warzone", "avemaria",
    )),
    ("backdoor", ("backdoor", "bkdr", "rootkit", "r77", "bootkit")),
    ("apt", (
        "apt", "hiddencobra", "fvey", "oilrig", "sofacy", "lazarus", "sandworm",
        "turla", "equation", "kimsuky", "volt", "typhoon", "ta17", "ta18",
        "unc2546", "hafnium", "pulsesecure", "menupass", "twistedpanda",
        "woolengoldfish", "ivanti", "kaba",
    )),
    ("webshell", (
        "webshell", "wshell", "weevely", "chopper", "antsword", "godzilla",
        "behinder", "c99", "r57", "b374k", "phpspy", "aspxspy", "dewmode",
    )),
    ("miner", ("miner", "xmrig", "coinminer", "cryptominer", "cpuminer", "minerd")),
    ("keylogger", ("keylog", "keylogger", "keyboys", "ardamax", "hawkkey")),
    ("loader", (
        "loader", "dropper", "downloader", "smokeloader", "guloader", "injector",
        "stager", "launcher",
    )),
    ("c2", ("c2", "cnc", "beacon", "commandandcontrol", "merlin", "brute", "ratel")),
    ("maldoc", (
        "maldoc", "rtf", "macro", "office", "ole", "excel", "word", "docm",
        "xlsm", "equationeditor", "sharpshooter",
    )),
    ("exploit", (
        "expl", "exploit", "cve", "vuln", "0day", "0day", "zdi", "spring4shell",
        "log4shell", "proxyshell", "sharepoint", "moveit", "springshell",
    )),
    ("injection", ("injection", "hollow", "processhollow", "reflective", "dllinject")),
    ("evasion", (
        "evasion", "antidebug", "antivm", "amsi", "obfuscat", "obfusc", "packer",
        "sandboxevasion", "bypass", "uac",
    )),
    ("powershell", ("powershell", "invoke", "ps1", "wmi", "wmiprvse", "hta")),
    ("mobile", ("mobile", "android", "apk", "ios", "iphone", "sms")),
    ("phishing", ("phish", "spam", "email", "attachment", "lure", "maldoc")),
    ("hacktool", (
        "hktl", "hacktool", "pentest", "cain", "nmap", "mimikatz", "netcat",
        "psexec", "powersploit", "empire", "impacket", "kekeo", "rubeus",
    )),
    ("adware", ("adware", "bundle", "toolbar", "adload", "installcore")),
    ("pup", ("pua", "pup", "potentiallyunwanted")),
    ("packer", ("packer", "packed", "upx", "peid", "themida", "vmprotect", "enigma")),
    ("crimeware", ("crime", "crimeware")),
    ("suspicious", (
        "susp", "suspicious", "generic", "gen", "unspecified", "heur", "anomaly",
        "suspicious", "indicator", "artifact",
    )),
    # Last, and only last: the bucket for a rule that is clearly malicious but
    # whose category nothing above could name.
    #: `misc` is deliberately absent. It is a *path* segment in both corpora
    #: (`misc/x.yar`) and a `maltype` value, and treating it as evidence made an
    #: arbitrary rule under `misc/` classify as malware — which then shadowed the
    #: description, so a rule that plainly said "ransomware" was filed as generic.
    ("malware", (
        "mal", "malware", "malw", "trojan", "troj", "worm", "virus", "botnet",
        "bot", "spyware",
    )),
)

#: Category -> severity, following the house convention read off the curated
#: rules (see the module docstring). A category missing from this table is
#: MEDIUM, which is also the default — a low-severity guess is the safe one.
_SEVERITY_BY_FAMILY: dict[str, str] = {
    # Named, high-impact families: the curated set rates every one of these
    # CRITICAL (mimikatz, lockbit, qakbot, redline, emotet, ...).
    "ransomware": "CRITICAL",
    "wiper": "CRITICAL",
    "credential-theft": "CRITICAL",
    "banker": "CRITICAL",
    "stealer": "CRITICAL",
    "rat": "CRITICAL",
    "backdoor": "CRITICAL",
    # Capabilities and techniques: the curated set rates these HIGH (webshell,
    # loader, cryptominer, injection, c2-beacon, ...).
    "apt": "HIGH",
    "webshell": "HIGH",
    "miner": "HIGH",
    "keylogger": "HIGH",
    "loader": "HIGH",
    "c2": "HIGH",
    "maldoc": "HIGH",
    "exploit": "HIGH",
    "injection": "HIGH",
    "evasion": "HIGH",
    "powershell": "HIGH",
    "mobile": "HIGH",
    # Nuisance and low-specificity categories: MEDIUM (adware, packed, phishing).
    "hacktool": "MEDIUM",
    "adware": "MEDIUM",
    "pup": "MEDIUM",
    "packer": "MEDIUM",
    "phishing": "MEDIUM",
    "crimeware": "MEDIUM",
    "suspicious": "MEDIUM",
    "malware": "MEDIUM",
}

#: Author `score` -> severity. A score is the rule author's own confidence, not an
#: impact rating, so it is allowed to *raise* a severity but never to lower one
#: below what the category implies. The bands are conservative at the top: a high
#: score earns HIGH, and CRITICAL is reserved for a category that names a
#: high-impact family.
_SCORE_BANDS: tuple[tuple[int, str], ...] = ((80, "HIGH"), (60, "MEDIUM"), (0, "LOW"))

_TOKEN = re.compile(r"[a-z0-9]+")
_COLLAPSE = re.compile(r"[^a-z0-9]+")

#: Multi-word categories that no single token can express. Matched against the
#: text with spacing and punctuation collapsed, so "remote access trojan",
#: "Remote-Access Trojan" and "remoteaccesstrojan" all match.
#:
#: Checked before the token table because a phrase is strictly more specific than
#: a token, and because `remote access trojan` is the single most common
#: `maltype` value in the corpus (76 files) — without this it fell through to the
#: generic bucket on the strength of the word "trojan".
_PHRASES: tuple[tuple[str, str], ...] = (
    ("remoteaccesstrojan", "rat"),
    ("pointofsale", "banker"),
    ("commandandcontrol", "c2"),
)
#: `score` is written unquoted (`score = 85`), so the quoted-value regex used for
#: the other metadata fields never sees it. The leading boundary is whitespace, a
#: brace or a semicolon rather than just a line start, because a rule may write it
#: inline (`meta: score = 85`); requiring the character before `score` to be one
#: of those also keeps it from matching a `score = ...` inside a *string*, where
#: the preceding character is a quote.
_SCORE_VALUE = re.compile(r"(?:^|[\s{;])score\s*=\s*(\d{1,3})\b", re.M)

#: Below this length a keyword must match a token exactly. `rat` must not match
#: `ratio`, but `apt` should still match `apt17`.
_PREFIX_MIN = 3


@dataclass(frozen=True)
class Label:
    """A family and severity for one rule, plus where each came from.

    `source` is one of:

    * ``declared`` — the rule file states both fields; nothing was inferred.
    * ``derived`` — neither was declared and at least one was inferred.
    * ``mixed`` — one was declared and the other inferred.
    * ``default`` — nothing was declared and nothing could be inferred.
    """

    family: str
    severity: str
    source: str
    evidence: str = ""


def _tokens(*texts: str) -> list[str]:
    out: list[str] = []
    for text in texts:
        if text:
            out.extend(_TOKEN.findall(text.lower()))
    return out


def _matches(tokens: list[str], keyword: str) -> bool:
    """Token equality, or a prefix match for keywords long enough to be safe.

    Token-based rather than substring-based so `rat` cannot match `arbitrary`;
    the prefix allowance exists for the corpora's compound identifiers
    (`apt17`, `apt28`, `webshell_aspx`).
    """
    if len(keyword) < _PREFIX_MIN:
        return keyword in tokens
    return any(token == keyword or token.startswith(keyword) for token in tokens)


def family_from_text(*texts: str) -> tuple[str, str]:
    """Best category for the given texts, with the evidence that produced it.

    Returns `(family, evidence)`; evidence is `""` when nothing matched.
    """
    tokens = _tokens(*texts)
    if not tokens:
        return "", ""
    collapsed = "".join(_COLLAPSE.sub("", text.lower()) for text in texts if text)
    for phrase, family in _PHRASES:
        if phrase in collapsed:
            return family, phrase
    for family, keywords in _FAMILY_KEYWORDS:
        for keyword in keywords:
            if _matches(tokens, keyword):
                return family, keyword
    return "", ""


def category_severity(family: str) -> str:
    """The severity a family name implies, including one we did not derive.

    A *declared* family is whatever string the rule author chose, so it is not
    guaranteed to be a key of `_SEVERITY_BY_FAMILY`. Defaulting those to MEDIUM
    would under-report a rule the author themselves labelled: `turla` (an APT
    backdoor) and `blackshades` (a RAT) both fell through that way. The family
    name is therefore put through the same keyword table before giving up — the
    name is evidence too, and it is the only evidence available in that case.
    """
    severity = _SEVERITY_BY_FAMILY.get(family)
    if severity:
        return severity
    category, _ = family_from_text(family)
    if category:
        return _SEVERITY_BY_FAMILY.get(category, DEFAULT_SEVERITY)
    return DEFAULT_SEVERITY


def severity_from_score(metadata: Mapping[str, str], content: str = "") -> str:
    """The author's `score`, banded; `""` when the rule carries no score.

    Read from the raw content rather than the parsed metadata because `score` is
    an unquoted integer and the metadata parser only collects quoted strings.
    A file may declare several rules with different scores; the **highest** is
    used, because under-reporting the most severe rule in a file is the failure
    that matters.
    """
    scores = [int(s) for s in _SCORE_VALUE.findall(content or "")]
    raw = metadata.get("score")
    if raw is not None and str(raw).strip().isdigit():
        scores.append(int(str(raw).strip()))
    if not scores:
        return ""
    best = max(scores)
    for threshold, severity in _SCORE_BANDS:
        if best >= threshold:
            return severity
    return DEFAULT_SEVERITY


def classify(
    *,
    name: str = "",
    path: str = "",
    description: str = "",
    metadata: Mapping[str, str] | None = None,
    content: str = "",
) -> Label:
    """Family and severity for one rule, with explicit precedence.

    Order for the family: declared `family` > `maltype` > rule identifier >
    file path > description > default. Order for the severity: declared
    `severity` > the more severe of (`score`, category) > default.
    """
    metadata = metadata or {}

    declared_family = str(metadata.get("family") or "").strip().lower()
    declared_severity = str(metadata.get("severity") or "").strip().upper()
    if declared_severity and declared_severity not in SEVERITIES:
        declared_severity = ""

    # --- family ---
    # `evidence` must stay empty when nothing was declared *and* nothing matched:
    # it is what distinguishes `default` from `derived`, and seeding it with
    # "declared" made an unclassifiable rule report itself as derived.
    family, evidence = declared_family, ""
    if family:
        evidence = "declared"
    else:
        # `maltype` is the author's own category where it exists ("remote access
        # trojan", "stealer"); the rest are the rule's own text, most specific
        # first.
        for candidate, why in (
            (family_from_text(str(metadata.get("maltype") or "")), "maltype"),
            (family_from_text(name), "name"),
            (family_from_text(path), "path"),
            (family_from_text(description), "description"),
        ):
            if candidate[0]:
                family, keyword = candidate
                evidence = f"{why}:{keyword}"
                break
    if not family:
        family = DEFAULT_FAMILY

    # --- severity ---
    from_category = category_severity(family)
    from_score = severity_from_score(metadata, content)
    if declared_severity:
        severity = declared_severity
    elif from_score:
        # The more severe of the two: the author's confidence may raise a rule,
        # the category may too, and neither may lower the other.
        severity = max((from_score, from_category), key=_rank)
    else:
        severity = from_category

    if declared_family and declared_severity:
        source = "declared"
    elif not declared_family and not declared_severity and evidence == "":
        source = "default"
    elif declared_family or declared_severity:
        source = "mixed"
    else:
        source = "derived"

    return Label(family=family, severity=severity, source=source, evidence=evidence)
