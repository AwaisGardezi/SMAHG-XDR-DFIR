/*
 * RedLine info-stealer.
 */

rule RedLine_Stealer {
    meta:
        description = "RedLine password/cookie stealer indicators"
        author = "SMAHG Rule Team"
        family = "redline"
        severity = "CRITICAL"
        tags = "stealer redline credentials"
    strings:
        $a1 = "RedLine" ascii wide nocase
        $a2 = "RestorePoint_Enabled" ascii wide
        $b1 = "Select * From Win32_Bios" ascii wide nocase
        $b2 = "winmgmts:\\\\root\\securitycenter2" ascii wide nocase
        $b3 = "GetGeolocationFromIP" ascii wide nocase
        $b4 = "UpdateSqliteDatabase" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (1 of ($a*) and 2 of ($b*))
}
