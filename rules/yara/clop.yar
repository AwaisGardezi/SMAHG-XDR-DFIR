/*
 * Cl0p (TA505) ransomware.
 */

rule Clop_Ransomware {
    meta:
        description = "Cl0p (TA505) ransomware indicators"
        author = "SMAHG Rule Team"
        family = "clop"
        severity = "CRITICAL"
        tags = "ransomware clop ta505"
    strings:
        $a1 = "Clop" ascii wide nocase
        $a2 = "CL0P" ascii wide nocase
        $a3 = "Global\\\\CL0P" ascii wide
        $b1 = "vssadmin delete shadows /all /quiet" ascii wide nocase
        $b2 = "bcdedit /set recoveryenabled no" ascii wide nocase
        $b3 = "wbadmin delete catalog -quiet" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
