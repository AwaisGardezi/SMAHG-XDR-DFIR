"""TLS SNI extraction must produce domains, or nothing at all.

`_extract_sni` used to search the packet payload for the first ``\\x00\\x00`` and
take everything up to the next NUL as a hostname. Both of those bytes are
everywhere in a ClientHello — every length prefix, the cipher-suite list, the
32-byte random field — so the offset was arbitrary and the slice was whatever
followed it. `errors="ignore"` removed nothing, because control characters are
valid ASCII.

This was not a cosmetic bug. A real capture of a detonated sample produced 354
`domain` indicators made of raw bytes, at confidence 0.85 — higher than the
genuine DNS extraction at 0.75 — and those reached the investigation report
(1 962 NUL bytes in the HTML, which makes a parser treat the file as binary) and
every STIX/MISP/ECS export.

Two independent repairs are pinned here:

* the extension is walked structurally, and a name that is not a plausible
  domain is refused;
* `ioc_scoring` filters a `domain` whose *shape* is wrong even when it is not on
  the benign denylist — the gap that let the garbage through in the first place.
"""
from __future__ import annotations

import pytest

from app.services import ioc_scoring, pcap_analysis
from app.services.pcap_analysis import _extract_sni


def _client_hello(sni: str | None, *, name_type: int = 0x00) -> bytes:
    """A minimally valid TLS 1.2 ClientHello, optionally carrying an SNI."""
    exts = b""
    if sni is not None:
        name = sni.encode()
        entry = bytes([name_type]) + len(name).to_bytes(2, "big") + name
        name_list = len(entry).to_bytes(2, "big") + entry
        exts = (0x0000).to_bytes(2, "big") + len(name_list).to_bytes(2, "big") + name_list

    body = (
        b"\x03\x03"                                     # client_version
        + bytes(range(32))                              # random
        + b"\x00"                                       # session_id length
        + (2).to_bytes(2, "big") + b"\x13\x01"          # one cipher suite
        + b"\x01\x00"                                   # compression: null
        + len(exts).to_bytes(2, "big") + exts
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake


def _packet(payload: bytes):
    """A TCP packet whose payload is `payload`, as `_extract_sni` receives it."""
    scapy_all = pytest.importorskip("scapy.all")
    return (
        scapy_all.Ether()
        / scapy_all.IP()
        / scapy_all.TCP(dport=443)
        / scapy_all.Raw(load=payload)
    )


# --------------------------------------------------------------------------- #
# the parser
# --------------------------------------------------------------------------- #
def test_a_real_client_hello_yields_its_sni():
    assert _extract_sni(_packet(_client_hello("evil.example.com"))) == "evil.example.com"


def test_a_client_hello_without_sni_yields_nothing():
    assert _extract_sni(_packet(_client_hello(None))) is None


def test_random_bytes_are_not_a_hostname():
    """The regression: this is what produced 354 garbage indicators.

    The old code found the first `\\x00\\x00`, sliced up to the next NUL, and
    accepted the result because it contained a dot.
    """
    blob = b"\x16\x03\x01\x00\x40" + b"\x00\x00" + b"C9B'\x102?nY\x1em4.\x1d\x06bJ.+Hr\x00" + b"\xff" * 20

    assert _extract_sni(_packet(blob)) is None


def test_a_non_domain_sni_is_refused():
    """A structurally valid extension is not enough — the value must be a domain."""
    assert _extract_sni(_packet(_client_hello("update.exe"))) is None
    assert _extract_sni(_packet(_client_hello("no-dot-here"))) is None
    assert _extract_sni(_packet(_client_hello("has space.example.com"))) is None


def test_control_bytes_in_the_name_are_refused():
    """Control characters are valid ASCII, so `errors="ignore"` never removed them."""
    assert _extract_sni(_packet(_client_hello("evil\x00\x01.example.com"))) is None


def test_a_truncated_hello_does_not_raise():
    """A malformed packet must return nothing, not raise into the capture loop."""
    hello = _client_hello("evil.example.com")
    for cut in (1, 5, 10, 40, len(hello) - 3):
        assert _extract_sni(_packet(hello[:cut])) is None


def test_a_non_host_name_sni_type_is_refused():
    """Only `host_name` (0) is a domain; other name types are not."""
    assert _extract_sni(_packet(_client_hello("evil.example.com", name_type=0x01))) is None


# --------------------------------------------------------------------------- #
# the scorer's half of the guard
# --------------------------------------------------------------------------- #
def _scored(value: str, **kw) -> dict:
    row = {
        "type": "domain",
        "value": value,
        "source": "pcap_tls_sni",
        "confidence": 0.85,
        **kw,
    }
    return ioc_scoring.score_iocs([row])[0]


def test_a_domain_shaped_like_garbage_is_filtered():
    """The gap: the plausibility test sat inside the *benign* branch.

    `C9B'...m4.` is not in any denylist, so `is_benign_domain` said no, the
    branch was skipped, and the value shipped as an indicator.
    """
    row = _scored("C9B'\x102?nY\x1em4.\x1d\x06bJ")

    assert row["filtered"] is True
    assert any("not a domain name" in r for r in row["reasons"])


def test_a_plausible_hostile_domain_is_kept():
    """The fix must not filter real indicators."""
    row = _scored("c2.badhost.net")

    assert row["filtered"] is False


def test_a_benign_domain_is_still_explained_as_benign():
    """The two-way explanation on the benign branch must survive."""
    row = _scored("settings-win.data.microsoft.com")

    assert row["filtered"] is True
    assert any("known-benign domain" in r for r in row["reasons"])


def test_a_valueless_domain_is_filtered_as_a_false_positive():
    row = _scored("not a domain at all!!")

    assert row["filtered"] is True
