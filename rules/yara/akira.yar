/*
 * Akira ransomware.
 */

rule Akira_Ransomware {
    meta:
        description = "Akira ransomware indicators"
        author = "SMAHG Rule Team"
        family = "akira"
        severity = "CRITICAL"
        tags = "ransomware akira"
    strings:
        $a1 = "akira" ascii wide nocase
        $a2 = "WindowsUpdateProxy" ascii wide nocase
        $b1 = "vssadmin delete shadows /all /quiet" ascii wide nocase
        $b2 = "wevtutil cl" ascii wide nocase
        $b3 = "Get-ChildItem" ascii wide nocase
        $b4 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
