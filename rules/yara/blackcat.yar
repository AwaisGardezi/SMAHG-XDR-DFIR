/*
 * BlackCat / ALPHV ransomware (Rust).
 */

rule BlackCat_Ransomware {
    meta:
        description = "BlackCat (ALPHV) Rust ransomware"
        author = "SMAHG Rule Team"
        family = "blackcat"
        severity = "CRITICAL"
        tags = "ransomware blackcat alphv"
    strings:
        $a1 = "alphv" ascii wide nocase
        $a2 = "RECOVERY" ascii wide nocase
        $a3 = "CREATE_FAILED" ascii wide nocase
        $b1 = "vssadmin delete shadows /all /quiet" ascii wide nocase
        $b2 = "shutdown.exe /r /f /t" ascii wide nocase
        $b3 = "esentutl.exe" ascii wide nocase
        $b4 = "bcdedit /set recoveryenabled no" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
