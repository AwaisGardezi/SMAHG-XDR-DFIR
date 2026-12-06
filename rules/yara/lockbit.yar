/*
 * LockBit ransomware.
 */

rule LockBit_Ransomware {
    meta:
        description = "LockBit ransomware indicators"
        author = "SMAHG Rule Team"
        family = "lockbit"
        severity = "CRITICAL"
        tags = "ransomware lockbit"
    strings:
        $a1 = "lockbit" ascii wide nocase
        $a2 = "RestorePoint" ascii wide nocase
        $a3 = "shadow copies" ascii wide nocase
        $a4 = "vssadmin" ascii wide nocase
        $a5 = "wbadmin" ascii wide nocase
        $b1 = "vssadmin delete shadows /all /quiet" ascii wide
        $b2 = "bcdedit /set recoveryenabled no" ascii wide
        $b3 = "wevtutil cl" ascii wide
        $b4 = "cmd.exe /c" ascii wide
    condition:
        uint16(0) == 0x5A4D and (1 of ($a*) and 2 of ($b*))
}
