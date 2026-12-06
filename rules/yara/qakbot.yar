/*
 * QakBot (Qbot) banking trojan / loader.
 */

rule QakBot {
    meta:
        description = "QakBot (Qbot) banking trojan / loader"
        author = "SMAHG Rule Team"
        family = "qakbot"
        severity = "CRITICAL"
        tags = "banking_trojan qakbot qbot loader"
    strings:
        $a1 = "qakbot" ascii wide nocase
        $a2 = "qwertyuiopasdfghjklzxcvbnm" ascii
        $a3 = "Microsoft Corporation" ascii wide
        $a4 = "kernel32.dll" ascii
        $b1 = "\\\\[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}" ascii
        $b2 = "Global\\\\%s" ascii wide
        $b3 = "POST /" ascii wide
        $b4 = "User-Agent: " ascii wide
    condition:
        uint16(0) == 0x5A4D and (1 of ($a*) and 3 of ($b*))
}
