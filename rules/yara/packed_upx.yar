/*
 * Demonstration rule: packed / obfuscated PE heuristics.
 */
rule Packed_UPX_Heuristic {
    meta:
        description = "UPX or high-entropy packed PE"
        author = "SMAHG Rule Team"
        family = "packed"
        severity = "MEDIUM"
        tags = "packed upx obfuscated defense_evasion"
    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx2 = "UPX2" ascii
    condition:
        uint16(0) == 0x5A4D and any of ($upx*)
}