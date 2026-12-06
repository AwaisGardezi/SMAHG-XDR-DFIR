/*
 * LaZagne credential recovery tool.
 */

rule LaZagne {
    meta:
        description = "LaZagne credential recovery tool"
        author = "SMAHG Rule Team"
        family = "lazagne"
        severity = "HIGH"
        tags = "credential_access lazagne"
    strings:
        $a1 = "lazagne" ascii wide nocase
        $a2 = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders" ascii wide
        $a3 = "Chrome\\User Data\\Default\\Login Data" ascii wide nocase
        $b1 = "PasswordList" ascii wide nocase
        $b2 = "Unprotect" ascii wide nocase
        $b3 = "CryptUnprotectData" ascii
        $b4 = "sqlite3" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (1 of ($a*) and 2 of ($b*))
}
