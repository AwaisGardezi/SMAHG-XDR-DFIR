/*
 * NetWire remote control trojan.
 */

rule NetWire_RAT {
    meta:
        description = "NetWire remote control trojan indicators"
        author = "SMAHG Rule Team"
        family = "netwire"
        severity = "CRITICAL"
        tags = "rat netwire c2"
    strings:
        $a1 = "NetWire" ascii wide nocase
        $a2 = "hostkey" ascii wide nocase
        $a3 = "Install Directory" ascii wide nocase
        $b1 = "Software\\NetWire" ascii wide
        $b2 = "hkcu" ascii wide nocase
        $b3 = "Connection" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
