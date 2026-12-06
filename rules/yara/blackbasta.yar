/*
 * Black Basta ransomware.
 */

rule BlackBasta_Ransomware {
    meta:
        description = "Black Basta ransomware indicators"
        author = "SMAHG Rule Team"
        family = "blackbasta"
        severity = "CRITICAL"
        tags = "ransomware blackbasta"
    strings:
        $a1 = "blackbasta" ascii wide nocase
        $a2 = "Restart-Computer -Force" ascii wide nocase
        $a3 = "vssadmin delete shadows /all" ascii wide nocase
        $b1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide
        $b2 = "Remove-ItemProperty" ascii wide nocase
        $b3 = "Get-ChildItem -Path" ascii wide nocase
        $b4 = "del /f /q" ascii wide
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
