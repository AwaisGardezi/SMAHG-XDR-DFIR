/*
 * REvil / Sodinokibi ransomware.
 */

rule Revil_Ransomware {
    meta:
        description = "REvil / Sodinokibi ransomware indicators"
        author = "SMAHG Rule Team"
        family = "revil"
        severity = "CRITICAL"
        tags = "ransomware revil sodinokibi"
    strings:
        $a1 = "revil" ascii wide nocase
        $a2 = "sodinokibi" ascii wide nocase
        $a3 = "GRAND GAME OVER" ascii wide nocase
        $b1 = "vssadmin delete shadows /all /quiet" ascii wide nocase
        $b2 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide
        $b3 = "Global\\\\LS_Preferred" ascii wide
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
