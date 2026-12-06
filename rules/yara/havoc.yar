/*
 * Havoc C2 (Demon) implant.
 */

rule Havoc_C2_Implant {
    meta:
        description = "Havoc C2 (Demon) implant indicators"
        author = "SMAHG Rule Team"
        family = "havoc"
        severity = "CRITICAL"
        tags = "c2 havoc demon implant"
    strings:
        $a1 = "havoc" ascii wide nocase
        $a2 = "Demon" ascii wide nocase
        $a3 = "SpoofThread" ascii wide nocase
        $a4 = "Sacrificial" ascii wide nocase
        $b1 = "NtOpenProcess" ascii
        $b2 = "RtlAllocateHeap" ascii
        $b3 = "NtProtectVirtualMemory" ascii
        $b4 = "LoadLibraryA" ascii
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 3 of ($b*)))
}
