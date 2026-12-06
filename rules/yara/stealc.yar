/*
 * StealC info-stealer.
 */

rule StealC_Stealer {
    meta:
        description = "StealC stealer indicators"
        author = "SMAHG Rule Team"
        family = "stealc"
        severity = "CRITICAL"
        tags = "stealer stealc"
    strings:
        $a1 = "stealc" ascii wide nocase
        $a2 = "Discord\\Local Storage" ascii wide nocase
        $b1 = "vital information" ascii wide nocase
        $b2 = "Grabber" ascii wide nocase
        $b3 = "steam_path" ascii wide nocase
        $b4 = "system_info" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (1 of ($a*) and 2 of ($b*))
}
