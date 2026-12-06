/*
 * Ryuk ransomware.
 */

rule Ryuk_Ransomware {
    meta:
        description = "Ryuk ransomware indicators"
        author = "SMAHG Rule Team"
        family = "ryuk"
        severity = "CRITICAL"
        tags = "ransomware ryuk"
    strings:
        $a1 = "RYUK" ascii wide nocase
        $a2 = "Ryuk" ascii wide nocase
        $a3 = "RDPapikey" ascii wide nocase
        $b1 = "net stop" ascii wide nocase
        $b2 = "vssadmin delete shadows /all /quiet" ascii wide nocase
        $b3 = "icacls" ascii wide nocase
        $b4 = "cmd.exe /c" ascii wide
    condition:
        uint16(0) == 0x5A4D and (1 of ($a*) and 2 of ($b*))
}
