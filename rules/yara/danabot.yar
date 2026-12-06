/*
 * DanaBot banking trojan.
 */

rule DanaBot {
    meta:
        description = "DanaBot banking trojan indicators"
        author = "SMAHG Rule Team"
        family = "danabot"
        severity = "CRITICAL"
        tags = "banking_trojan danabot"
    strings:
        $a1 = "danabot" ascii wide nocase
        $a2 = "HNKS" ascii wide
        $a3 = "CryptDecrypt" ascii
        $a4 = "GetSystemMetrics" ascii
        $b1 = "Adobe" ascii wide
        $b2 = "x64" ascii wide
        $b3 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion" ascii wide
        $b4 = "GetUserNameA" ascii
    condition:
        uint16(0) == 0x5A4D and (1 of ($a*) and 3 of ($b*))
}
