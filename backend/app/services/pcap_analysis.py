"""PCAP analysis — extract network IOCs and behaviour from a capture file.

Parses a pcap produced by VirtualBox NIC tracing (or any other source) and
extracts DNS queries, TLS SNI, HTTP hosts, and TCP/UDP flows. These become
network IOCs that feed the same scoring pipeline as behavioural indicators.
"""
from __future__ import annotations

import logging
from pathlib import Path

logger = logging.getLogger("smahg.pcap")

# Scapy is optional — the module degrades gracefully when absent.
try:
    from scapy.all import PcapReader
    from scapy.layers.dns import DNS, DNSQR
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.tls.record import TLS

    _SCAPY = True
except Exception:
    _SCAPY = False


def _iter_packets(path) -> "Iterator[object]":
    """Yield one packet at a time, closing the reader even on early exit.

    `rdpcap()` materialises every packet object for the whole capture before the
    caller sees the first one. A 54 MB capture balloons to several hundred MB
    once parsed — memory the guest VM needs, held for the entire parse. VirtualBox
    NIC tracing produces captures of exactly that size, so the peak was real.
    `PcapReader` streams, and the `finally` guarantees the file handle is released
    (on Windows an unclosed handle keeps the capture file locked).
    """
    reader = PcapReader(str(path))
    try:
        for pkt in reader:
            yield pkt
    finally:
        reader.close()


def analyze(pcap_path: str | Path) -> dict:
    """Parse a pcap and extract network indicators.

    Returns a dict with ``available``, ``flows``, ``dns``, ``tls_sni``,
    ``http_hosts``, and ``iocs`` (ready for ``ioc_scoring.score_iocs``).
    """
    pcap_path = Path(pcap_path)
    if not pcap_path.exists():
        return {"available": False, "reason": "pcap not found"}
    if not _SCAPY:
        return {"available": False, "reason": "scapy not installed"}

    # Open the reader through a generator so the body below never changes shape:
    # `next()` forces the file open now, so a corrupt capture is still reported
    # as unavailable rather than raising halfway through the packet loop.
    packets = _iter_packets(pcap_path)
    from itertools import chain

    try:
        first = next(packets)
    except StopIteration:
        first = None
    except Exception as exc:
        logger.warning("cannot read pcap %s: %s", pcap_path, exc)
        return {"available": False, "reason": str(exc)}
    packet_count = 0

    dns_queries: list[dict] = []
    tls_sni: set[str] = set()
    http_hosts: set[str] = set()
    flows: list[dict] = []
    seen_flows: set[tuple[str, int, str, int, str]] = set()

    for pkt in chain([first] if first is not None else [], packets):
        packet_count += 1
        if not pkt.haslayer(IP):
            continue

        ip = pkt[IP]
        proto = "tcp" if pkt.haslayer(TCP) else "udp" if pkt.haslayer(UDP) else "ip"
        sport = dport = 0
        if pkt.haslayer(TCP):
            sport = int(pkt[TCP].sport)
            dport = int(pkt[TCP].dport)
        elif pkt.haslayer(UDP):
            sport = int(pkt[UDP].sport)
            dport = int(pkt[UDP].dport)

        # Flow tracking (one entry per unique 5-tuple direction).
        flow_key = (ip.src, sport, ip.dst, dport, proto)
        if flow_key not in seen_flows:
            seen_flows.add(flow_key)
            flows.append(
                {
                    "src": ip.src,
                    "sport": sport,
                    "dst": ip.dst,
                    "dport": dport,
                    "proto": proto,
                }
            )

        # DNS.
        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            dns = pkt[DNS]
            if dns.qr == 0:  # query
                name = (dns.qd.qname or b"").decode(errors="ignore").rstrip(".")
                if name and name not in {q["query"] for q in dns_queries}:
                    dns_queries.append(
                        {
                            "query": name,
                            "type": "A",
                            "src": ip.src,
                            "dst": ip.dst,
                        }
                    )

        # TLS SNI (ClientHello).
        if proto == "tcp" and pkt.haslayer(TLS):
            try:
                sni = _extract_sni(pkt)
                if sni:
                    tls_sni.add(sni)
            except Exception:
                pass

        # HTTP Host header (very naive, but catches plaintext HTTP).
        if proto == "tcp" and pkt.haslayer(TCP) and hasattr(pkt[TCP], "payload"):
            payload = bytes(pkt[TCP].payload)
            if b"HTTP/" in payload[:8] or b"GET " in payload[:4] or b"POST " in payload[:5]:
                host = _extract_http_host(payload)
                if host:
                    http_hosts.add(host)

    # Build IOC-ready indicators.
    iocs: list[dict] = []
    for f in flows:
        if f["dport"] not in (53, 123, 137, 138, 139, 445, 1900, 5353, 5355):
            iocs.append(
                {
                    "type": "ip",
                    "value": f"{f['dst']}:{f['dport']}",
                    "source": "pcap",
                    "confidence": 0.7,
                }
            )
    for d in dns_queries:
        iocs.append(
            {
                "type": "domain",
                "value": d["query"],
                "source": "pcap",
                "confidence": 0.75,
            }
        )
    for s in tls_sni:
        iocs.append(
            {
                "type": "domain",
                "value": s,
                "source": "pcap_tls_sni",
                "confidence": 0.85,
            }
        )

    return {
        "available": True,
        "packets": packet_count,
        "flows": flows,
        "dns_queries": dns_queries,
        "tls_sni": sorted(tls_sni),
        "http_hosts": sorted(http_hosts),
        "iocs": iocs,
    }


def _extract_sni(pkt) -> str | None:
    """TLS SNI from a ClientHello, parsed structurally and then validated.

    The previous version searched the payload for the first ``\\x00\\x00`` and
    took everything up to the next NUL as a hostname. In a real ClientHello that
    byte pair occurs constantly — in every length prefix, in the cipher-suite
    list, in the 32-byte random field — so the offset was arbitrary, and the
    slice was whatever happened to follow it. ``errors="ignore"`` then removed
    nothing, because control characters are valid ASCII.

    The cost of getting this wrong was not cosmetic: a real capture yielded 354
    `domain` indicators made of random bytes, at confidence 0.85 — *higher* than
    the genuine DNS extraction at 0.75 — which then reached the report and every
    STIX/MISP/ECS export. So the extension is now walked properly, the host name
    is decoded strictly, and the result must pass `is_plausible_domain` before it
    is allowed to become an indicator. A malformed packet yields nothing, which
    is the correct answer.
    """
    payload = bytes(pkt[TCP].payload)
    # TLS record header: content_type(1) version(2) length(2).
    if len(payload) < 6 or payload[0] != 0x16:  # 0x16 = handshake
        return None
    rec_len = int.from_bytes(payload[3:5], "big")
    record = payload[5 : 5 + rec_len] if rec_len else payload[5:]
    if len(record) < 4 or record[0] != 0x01:  # 0x01 = ClientHello
        return None
    hs_len = int.from_bytes(record[1:4], "big")
    hello = record[4 : 4 + hs_len] if hs_len else record[4:]
    # version(2) + random(32) before the variable-length fields.
    if len(hello) < 34:
        return None
    pos = 34
    sid_len = hello[pos]
    pos += 1 + sid_len  # session id
    if pos + 2 > len(hello):
        return None
    cs_len = int.from_bytes(hello[pos : pos + 2], "big")
    pos += 2 + cs_len  # cipher suites
    if pos >= len(hello):
        return None
    comp_len = hello[pos]
    pos += 1 + comp_len  # compression methods
    if pos + 2 > len(hello):
        return None
    ext_total = int.from_bytes(hello[pos : pos + 2], "big")
    pos += 2
    end = min(len(hello), pos + ext_total)

    while pos + 4 <= end:
        ext_type = int.from_bytes(hello[pos : pos + 2], "big")
        ext_len = int.from_bytes(hello[pos + 2 : pos + 4], "big")
        pos += 4
        if pos + ext_len > end:
            return None
        if ext_type == 0x0000:  # server_name
            ext = hello[pos : pos + ext_len]
            # name_list_len(2) name_type(1) name_len(2) name
            if len(ext) < 5 or ext[2] != 0x00:  # 0x00 = host_name
                return None
            name_len = int.from_bytes(ext[3:5], "big")
            raw = ext[5 : 5 + name_len]
            if len(raw) != name_len:
                return None
            try:
                host = raw.decode("ascii")
            except UnicodeDecodeError:
                return None
            # Imported lazily: `ioc_scoring` is the single source of truth for
            # "is this the kind of thing the type claims to be", and reusing it
            # here is what stops a new extractor from inventing a new class of
            # false positive.
            from .ioc_scoring import is_plausible_domain

            return host if is_plausible_domain(host) else None
        pos += ext_len
    return None


def _extract_http_host(payload: bytes) -> str | None:
    """Naive HTTP Host header extraction."""
    try:
        text = payload.decode("ascii", errors="ignore")
    except Exception:
        return None
    for line in text.split("\r\n"):
        if line.lower().startswith("host:"):
            return line.split(":", 1)[1].strip()
    return None
