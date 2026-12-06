/*
 * njRAT (Bladabindi) remote access trojan.
 */

rule NjRAT {
    meta:
        description = "njRAT / Bladabindi RAT indicators"
        author = "SMAHG Rule Team"
        family = "njrat"
        severity = "CRITICAL"
        tags = "rat njrat bladabindi c2"
    strings:
        $a1 = "njRAT" ascii wide nocase
        $a2 = "bladabindi" ascii wide nocase
        $a3 = "COMMFactory" ascii wide nocase
        $a4 = "NETIOcean" ascii wide nocase
        $a5 = "MigrationWizard" ascii wide nocase
        $a6 = "cdc_" ascii wide
        $b1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide
        $b2 = "osk.exe" ascii wide nocase
        $b3 = "[End of]" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
