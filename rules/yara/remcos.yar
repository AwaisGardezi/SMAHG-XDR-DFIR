/*
 * Remcos RAT.
 */

rule Remcos_RAT {
    meta:
        description = "Remcos remote control RAT indicators"
        author = "SMAHG Rule Team"
        family = "remcos"
        severity = "CRITICAL"
        tags = "rat remcos c2"
    strings:
        $a1 = "Remcos" ascii wide nocase
        $a2 = "remcos_" ascii wide
        $a3 = "VH Restoration Wizard" ascii wide nocase
        $a4 = "Restart in MS-DOS mode" ascii wide nocase
        $b1 = "Software\\Remcos-" ascii wide
        $b2 = "exepath" ascii wide nocase
        $b3 = "grc CONNECTION" ascii wide nocase
        $b4 = "kelogger" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
