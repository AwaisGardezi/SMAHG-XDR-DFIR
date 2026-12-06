/*
 * Zeus / ZeusVM banking trojan.
 */

rule Zeus_Banking_Trojan {
    meta:
        description = "Zeus banking trojan indicators"
        author = "SMAHG Rule Team"
        family = "zeus"
        severity = "CRITICAL"
        tags = "banking_trojan zeus"
    strings:
        $a1 = "zeus" ascii wide nocase
        $a2 = "Software\\Microsoft\\Windows NT\\CurrentVersion" ascii wide
        $a3 = "config.txt" ascii wide nocase
        $a4 = "ntldr" ascii wide nocase
        $b1 = "ws2_32.dll" ascii wide nocase
        $b2 = "NtUnmapViewOfSection" ascii wide
        $b3 = "GetAsyncKeyState" ascii
        $b4 = "VirtualAllocEx" ascii
    condition:
        uint16(0) == 0x5A4D and (1 of ($a*) and 3 of ($b*))
}
