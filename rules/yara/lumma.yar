/*
 * Lumma (LummaC2) Stealer.
 */

rule Lumma_Stealer {
    meta:
        description = "Lumma Stealer (LummaC2) indicators"
        author = "SMAHG Rule Team"
        family = "lumma"
        severity = "CRITICAL"
        tags = "stealer lumma lummac2"
    strings:
        $a1 = "Lumma" ascii wide nocase
        $a2 = "lummac2" ascii wide nocase
        $a3 = "GateDns" ascii wide nocase
        $b1 = "Login Data" ascii wide nocase
        $b2 = "Local Extension Settings" ascii wide nocase
        $b3 = "Wallets" ascii wide nocase
        $b4 = "SoftWare\\Apple Computer, Inc." ascii wide
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 3 of ($b*)))
}
