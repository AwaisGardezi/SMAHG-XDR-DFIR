/*
 * IcedID (Bokbot) banking trojan.
 */

rule IcedID {
    meta:
        description = "IcedID (Bokbot) banking trojan indicators"
        author = "SMAHG Rule Team"
        family = "icedid"
        severity = "CRITICAL"
        tags = "banking_trojan icedid bokbot"
    strings:
        $a1 = "icedid" ascii wide nocase
        $a2 = "RewrittenHistory" ascii wide nocase
        $a3 = "browser_data" ascii wide nocase
        $a4 = "Chrome\\User Data" ascii wide nocase
        $b1 = "ping 127.0.0.1" ascii wide nocase
        $b2 = "ntdll.dll" ascii
        $b3 = "cmd.exe /c ping -n 3 127.0.0.1" ascii wide
        $b4 = "TLS" ascii wide
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 3 of ($b*)))
}
