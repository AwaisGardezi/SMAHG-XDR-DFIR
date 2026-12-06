/*
 * Conti ransomware.
 */

rule Conti_Ransomware {
    meta:
        description = "Conti ransomware indicators"
        author = "SMAHG Rule Team"
        family = "conti"
        severity = "CRITICAL"
        tags = "ransomware conti"
    strings:
        $a1 = "conti" ascii wide nocase
        $a2 = "vssadmin.exe Delete Shadows /all /quiet" ascii wide nocase
        $a3 = "bcdedit.exe /set recoveryenabled No" ascii wide nocase
        $a4 = "wevtutil.exe cl" ascii wide nocase
        $b1 = "esentutl.exe" ascii wide nocase
        $b2 = "shutdown.exe /r /f /t" ascii wide nocase
        $b3 = "icacls" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
