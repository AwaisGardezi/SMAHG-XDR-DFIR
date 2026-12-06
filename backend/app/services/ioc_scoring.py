"""IOC noise filtering and confidence scoring.

A blocklist is only useful if an analyst can trust it. Extracted indicators are
raw: Windows telemetry domains, OCSP/CRL responders, Microsoft Update hosts and
scheme-only URLs all show up as "IOCs" in naive extractors. This module:

  * drops a curated denylist of known-benign domains (vendor telemetry, OCSP,
    certificate revocation, update infrastructure, CDNs);
  * scores every surviving indicator on **provenance** (behaviour observed in
    the sandbox beats a string found in the binary), **prevalence** (does it
    appear once or many times) and **corroboration** (seen in both static and
    behavioural evidence);
  * records *why* the score is what it is, so a false positive is auditable.

Public surface::

    score_iocs(iocs, behavior_events=None) -> list[dict]
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

# Domains that are almost always benign infrastructure. Matched by suffix.
_BENIGN_SUFFIXES = (
    # Microsoft / Windows
    "microsoft.com", "windows.com", "windowsupdate.com", "update.microsoft.com",
    "microsoftonline.com", "msftconnecttest.com", "msftncsi.com", "live.com",
    "digicert.com", "verisign.com", "symantec.com", "globalsign.com",
    "sectigo.com", "letsencrypt.org", "ocsp.", "crl.", "pki.goog",
    # Common CDNs / platform infra
    "gstatic.com", "googleapis.com", "google.com", "cloudflare.com",
    "akamai.net", "akamaiedge.net", "fastly.net", "amazonaws.com",
    "azureedge.net", "azure.com", "office.net", "office365.com",
    "bing.com", "msn.com", "skype.com", "adobe.com", "apple.com",
    "mozilla.org", "mozilla.net", "w3.org", "verisign.net",
    # Security vendors (their own telemetry)
    "avast.com", "avg.com", "kaspersky.com", "sophos.com", "avira.com",
    "bitdefender.com", "mcafee.com", "symanteccloud.com", "trendmicro.com",
)

_BENIGN_EXACT = {
    "localhost", "example.com", "example.org", "test.com", "wpad",
    "schemas.microsoft.com", "schemas.openxmlformats.org", "purl.org",
    "ns.adobe.com", "www.w3.org", "cacerts.digicert.com",
}

_BAD_IPS = {"0.0.0.0", "255.255.255.255", "127.0.0.1", "::1", "224.0.0.1"}

# Schemes / placeholders that indicate an incomplete indicator.
_PLACEHOLDER = re.compile(
    r"(localhost|127\.0\.0\.1|example\.(com|org|net)|%s|%%|schemas?\.|w3\.org)",
    re.IGNORECASE,
)

# Provenance weighting: behavioural evidence of what the sample *did* is far
# stronger than a string that merely exists in its bytes.
_SOURCE_WEIGHT = {
    "behavior": 1.0,
    "static": 0.7,
    "strings": 0.55,
}

#: Final labels that name a file rather than a country or a generic TLD.
#:
#: The extractor used to reject these with its own denylist, which is why
#: `payload.exe` and `file.dll` were dropped but `probe.cmd`, `calc.pdb` and
#: `readme.txtpk` were not: a denylist of file extensions can never be complete,
#: so it silently falls behind. The list still has to exist, because `.sh` and
#: `.py` are *both* delegated ccTLDs and *both* far more common here as script
#: extensions — for these the file reading wins.
_FILE_TLDS = frozenset(
    """
    exe dll sys bin scr pif cpl drv ocx mui tlb olb lib obj pdb res rc
    msi msp mst cab iso img vhd vmdk wim msu mof inf man manifest
    bat cmd ps1 psm1 vbs vbe js jse wsf wsh hta lnk reg url
    txt doc docx rtf odt xls xlsx ods ppt pptx odp pdf csv tsv md rst
    zip rar 7z tar tgz gz bz bz2 xz lz lzma zst arj lzh
    jpg jpeg png gif bmp ico tif tiff svg webp heic raw psd
    mp3 mp4 avi mkv mov wav flac m4a wmv webm ogg
    db sqlite sql dat dbf mdb accdb bak old tmp temp cache lock pid
    log cfg ini conf cnf properties env yaml yml toml xml json jsonl
    html htm xhtml css scss less map
    py pyc pyo pyd rb pl pm php asp aspx jsp jspx cgi lua tcl
    sh bash zsh csh ksh fish ahk
    c h cc cpp cxx hpp hxx cs java kt go rs swift m mm scala clj
    jar war ear class dex apk ipa aab so dylib o lo
    pem cer crt der pfx p12 key csr pub gpg asc
    patch diff nfo cue sfv deskthemepack themepack
    rsp props targets filters sln vcxproj csproj user suo
    """.split()
)

#: Generic TLDs (3+ letters) worth recognising. Two-letter labels are handled
#: structurally instead, so every ccTLD is covered without listing ~250 of them.
#:
#: A curated list is incomplete by construction, which is exactly the trap the
#: old denylist fell into — so the *fallback matters more than the list*: an
#: unrecognised 2-letter label is accepted as a ccTLD, and only an unrecognised
#: 3+ letter label is rejected. That puts the coverage risk where it is smallest.
#:
#: This list and `_FILE_TLDS` must stay disjoint — `.com` was briefly in the
#: file list (as a DOS executable), which silently rejected the single most
#: common TLD in existence. `test_the_tld_lists_do_not_overlap` pins that.
_GENERIC_TLDS = frozenset(
    """
    com org net edu gov mil int arpa
    info biz name pro aero coop museum jobs mobi travel tel asia post xxx
    app dev cloud online site shop store tech xyz top club live news blog
    run work space website host press zone link click download stream page
    email support solutions systems network agency digital media group team
    life world today center company management services software security
    academy school finance financial capital fund money market marketing
    tools data labs works
    onion i2p bit local localdomain internal intranet lan home corp test
    example invalid localhost
    """.split()
)

#: A DNS label: alphanumerics and inner hyphens, 1-63 chars.
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def is_plausible_domain(value: str) -> bool:
    """Whether a string is a domain name rather than a filename or code token.

    The domain regex accepts anything shaped like ``\\w+\\.\\w{2,}``, so a
    string dump yields `update.exe`, `stage1.sh`, `calc.pdb`, `socket.socket`,
    `s.connect` and `readme.txtpk` alongside real domains. Those were stored as
    `domain` IOCs and then exported as `malicious-activity` indicators — an
    indicator that matches nothing, addressed at a name that does not exist.

    This is the question "is this the kind of thing the type claims to be",
    which is *not* the same as :func:`is_benign_domain` ("is it hostile") — a
    filename is neither benign infrastructure nor a domain, and only the second
    answer belongs in a `domain-name` observable.
    """
    d = (value or "").strip().lower().strip(".")
    if not d or len(d) > 253 or "." not in d:
        return False
    labels = d.split(".")
    if len(labels) < 2:
        return False
    tld = labels[-1]
    if not tld.isalpha() or not 2 <= len(tld) <= 24:
        return False
    if tld in _FILE_TLDS:
        # `.sh`, `.py`, `.pl`, `.rs`, `.md`, `.in`, `.as`, `.so`, `.cc`, `.ms`
        # and friends are real ccTLDs; in this corpus they are script and source
        # extensions far more often, so the file reading wins.
        return False
    if len(tld) > 2 and tld not in _GENERIC_TLDS:
        return False
    return all(_LABEL_RE.match(label) for label in labels)


def is_benign_domain(domain: str) -> bool:
    d = (domain or "").strip().lower().strip(".")
    if not d or "." not in d:
        return True
    if d in _BENIGN_EXACT:
        return True
    return any(d == s or d.endswith("." + s) or s in d for s in _BENIGN_SUFFIXES)


def host_of(value: str) -> str:
    """The host part of a URL, a ``host:port`` pair or a bare host.

    Shared by :func:`is_benign_host`, the scoring loop and the exporters so that
    a `url` and a `network_endpoint` naming the same host are judged — and
    described — identically. They used to differ, and only the `url` branch
    consulted the benign list.

    Public rather than private because ``cef_export`` needs the same answer to
    decide whether a value is an IPv4/IPv6 literal or a hostname, and a second
    copy of this parsing is exactly the kind of thing that drifts.
    """
    value = (value or "").strip().lower()
    if not value:
        return ""
    if "://" in value:
        value = value.split("://", 1)[1]
    value = value.split("/", 1)[0]
    if value.startswith("[") and "]" in value:
        return value[1 : value.index("]")]
    if value.count(":") == 1:
        return value.split(":", 1)[0]
    return value


def is_benign_host(host: str) -> bool:
    """True when a host is known vendor/update/CRL infrastructure.

    Accepts a bare domain, ``host:port`` or a bracketed IPv6 literal, so the
    rule engine can ask the same question the IOC scorer already answers
    instead of keeping a second, drifting copy of the benign list.

    **An address literal is never benign by domain match.**
    :func:`is_benign_domain` answers True for any value without a dot — it cannot
    tell ``wpad`` from a truncated value, and for the ``domain`` type that is
    deliberate. But an address literal has no dot either, so routing one through
    it made ``is_benign_host("2606:4700::1")`` return True. Two consequences, both
    silent:

    * every IPv6 ``network_endpoint`` was filtered as "known-benign
      infrastructure", and the reason string told the analyst to go looking for a
      vendor that does not exist;
    * ``behavior_rules._is_benign_beacon_target`` returned True for
      ``[2606:4700::1]:8443``, so a **C2 beacon to an IPv6 address was suppressed
      as vendor traffic** — a missed detection, which is worse than a wrong label.

    IPv4 literals escaped only because they contain a dot. Routability is the
    right question for an address and :func:`_is_public_ip` already answers it,
    so an address is refused here and judged there.
    """
    parsed = host_of(host)
    if not parsed:
        return False
    try:
        ipaddress.ip_address(parsed)
    except ValueError:
        return is_benign_domain(parsed)
    return False


def _is_public_ip(value: str) -> bool:
    """Whether an address is globally routable and worth reporting.

    ``is_global`` is the whole test: it is False for RFC1918, loopback,
    link-local, multicast, unspecified and the documentation ranges
    (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32), and it works
    for both address families.

    The previous implementation hard-coded ``ip.version == 4``, which silently
    discarded *every* IPv6 indicator the extractor ever found — and did so
    invisibly, because a filtered indicator is still stored and still displayed,
    just never scored as real. Meanwhile `stix_export` builds `ipv6-addr`
    patterns for exactly those values, so the two modules disagreed about
    whether IPv6 indicators exist at all.
    """
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def domain_of(url: str) -> str:
    """The host of a URL, lowercased — ``""`` when the URL does not parse.

    Public for the same reason as :func:`host_of`: the exporters describe a URL
    with both a `request` (the whole URL) and a `dhost` (its host), and that
    host must be the one the scorer used when it decided the URL was worth
    keeping.
    """
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def _base_confidence(ioc: dict) -> float:
    return float(ioc.get("confidence", 0.5) or 0.5)


def score_iocs(
    iocs: list[dict],
    behavior_events: list[dict] | None = None,
) -> list[dict]:
    """Filter benign noise and assign a transparent confidence score.

    Returns a new list of IOC dicts each augmented with ``score`` (0..1),
    ``reasons`` (list[str]) and ``filtered`` (bool). Benign indicators are
    retained but marked ``filtered=True`` so an analyst can still inspect what
    was excluded; callers that want the deployable set filter them out.
    """
    behavior_events = behavior_events or []
    behavior_values = {
        (e.get("target") or "").strip().lower()
        for e in behavior_events
        if e.get("target")
    }
    counts: dict[tuple[str, str], int] = {}
    for ioc in iocs:
        key = (ioc.get("type", ""), (ioc.get("value") or "").lower())
        counts[key] = counts.get(key, 0) + 1

    out: list[dict] = []
    for ioc in iocs:
        typ = ioc.get("type", "")
        value = (ioc.get("value") or "").strip()
        reasons: list[str] = []
        filtered = False
        #: Set when the value is not of the type it claims, as opposed to being
        #: of that type but hostile or benign. Both filter, but only the second
        #: is a *noise* verdict — see `refuses()`.
        not_its_type = False

        if not value or _PLACEHOLDER.search(value):
            filtered = True
            reasons.append("placeholder or incomplete indicator")

        if typ == "ip" and value in _BAD_IPS:
            filtered = True
            reasons.append("reserved/loopback address")
        if typ == "ip" and not _is_public_ip(value):
            filtered = True
            reasons.append("non-public address")

        if typ == "domain":
            if is_benign_domain(value):
                filtered = True
                # `is_benign_domain` answers True for two different things: a value
                # in the benign list, and a value that is not a domain at all (it
                # short-circuits on a missing dot). Both are correctly filtered, but
                # only one of them is "vendor infrastructure", and this reason string
                # is what an analyst reads to audit a false positive — reporting
                # `not a domain at all!!` as vendor telemetry sends them looking for
                # a vendor that does not exist. The verdict is deliberately left
                # exactly as it was; only the explanation is corrected.
                if is_plausible_domain(value):
                    reasons.append("known-benign domain (vendor/update/CRL infrastructure)")
                else:
                    not_its_type = True
                    reasons.append("value is not a domain name (extractor false positive)")
            elif not is_plausible_domain(value):
                # Neither benign nor a domain at all. The benign test alone cannot
                # see these: it only asks "is this known-good infrastructure", and
                # `C9B'\x102?nY\x1em4.\x1d\x06bJ` is not in any denylist — so a real
                # capture produced 354 such `domain` indicators at confidence 0.85,
                # higher than a genuine DNS query at 0.75, and they flowed into the
                # report and every STIX/MISP/ECS export. A value whose *shape* is
                # wrong is a false positive whatever it is not on a list of.
                filtered = True
                not_its_type = True
                reasons.append("value is not a domain name (extractor false positive)")
        if typ == "url":
            host = domain_of(value)
            # `is_benign_host`, not `is_benign_domain`: for `http://[2606:4700::1]/`
            # the host is an address literal, and judging it by domain match
            # called it benign for having no dot. The two branches are meant to
            # agree about a host — this is what makes them.
            if host and is_benign_host(host):
                filtered = True
                reasons.append(f"URL host {host} is known-benign infrastructure")
        if typ == "network_endpoint":
            # An endpoint is a host plus a port, so it needs both halves of the
            # test: the benign list for a named host, and routability for a
            # literal address. Without this a sandbox's own NAT gateway
            # (`10.0.2.2:11398`) shipped as a network-traffic indicator.
            host = host_of(value)
            if host and is_benign_host(host):
                filtered = True
                reasons.append(f"endpoint host {host} is known-benign infrastructure")
            elif host:
                try:
                    if not ipaddress.ip_address(host).is_global:
                        filtered = True
                        reasons.append(f"endpoint host {host} is not a public address")
                except ValueError:
                    pass  # a hostname; the benign test above already covered it

        # Provenance score.
        weight = _SOURCE_WEIGHT.get(ioc.get("source", ""), 0.5)
        score = _base_confidence(ioc) * (0.5 + 0.5 * weight)

        # Prevalence: repeated indicators are stronger than one-off strings.
        seen = counts.get((typ, value.lower()), 1)
        if seen >= 3:
            score += 0.1
            reasons.append(f"observed {seen}×")
        elif seen == 1 and ioc.get("source") in ("strings", "static"):
            score -= 0.05
            reasons.append("single occurrence in static strings")

        # Corroboration: static indicator also seen in behaviour.
        if value.lower() in behavior_values:
            score += 0.15
            reasons.append("corroborated by sandbox behaviour")

        if typ in ("registry_path", "api_usage", "command"):
            score += 0.05

        score = max(0.0, min(1.0, round(score, 2)))
        augmented = dict(ioc)
        augmented["score"] = score
        augmented["reasons"] = reasons
        augmented["filtered"] = filtered
        augmented["not_its_type"] = not_its_type
        out.append(augmented)

    # Actionable indicators first, then by score. Without the `filtered` term a
    # benign Microsoft/update host ties on score with a live C2 and can sort
    # above it (both are `domain`), which would lead the report with noise.
    # Filtered entries are retained so an analyst can audit what was excluded.
    out.sort(key=lambda i: (bool(i.get("filtered")), -i["score"], i.get("type", "")))
    return out


def refuses(ioc_type: str, value: str) -> bool:
    """Whether the scorer's own rules call this value noise — by running them.

    Not a second opinion and not a re-implementation. ``score_iocs`` already
    decides that ``bad.example.com`` is a placeholder, that ``6.0.0.0`` is not a
    public address, and that ``slscr.update.microsoft.com`` is vendor
    infrastructure. The problem it solves here is that its verdict is only
    *stored* once an analysis has been scored, and a corpus can still hold rows
    from before that column existed — so those rows would ship as intel while the
    scorer that would have refused them sits one module away.

    Calling the scorer rather than copying its rules means the two cannot drift:
    a rule added here takes effect in every exporter on its next run, with no
    second list to remember to update. Exports that need to tell "we judged this
    benign" apart from "we never judged it, and the rules catch it anyway" call
    this and count the two cases separately.

    **It answers only the noise question.** A value that is not of the type it
    claims — `payload.exe` stored as a `domain` — is *filtered* by the scorer but
    is **not** reported here, because each exporter already classifies that case
    as `invalid_values` ("this value is not of this type"), and the two buckets
    call for different fixes: `skipped_types` means "add a mapping", while
    `invalid_values` means "stop the extractor producing this". Letting the shape
    rule leak into this predicate silently relabelled every wrong-shaped value as
    a format limitation — which is exactly what `tests/test_cef_export.py` and
    `tests/test_stix_export.py` caught when the rule was added.
    """
    scored = score_iocs(
        [{"type": ioc_type, "value": value, "source": "", "confidence": 0.5}]
    )
    if not scored or not scored[0].get("filtered"):
        return False
    return not scored[0].get("not_its_type")


def deployable(iocs: list[dict]) -> list[dict]:
    """Only the indicators worth pushing to a blocklist."""
    return [i for i in iocs if not i.get("filtered") and i.get("score", 0) >= 0.5]
