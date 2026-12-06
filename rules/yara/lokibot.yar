/*
 * LokiBot credential stealer.
 */

rule LokiBot_Stealer {
    meta:
        description = "LokiBot credential stealer indicators"
        author = "SMAHG Rule Team"
        family = "lokibot"
        severity = "CRITICAL"
        tags = "stealer lokibot"
        reference = "https://attack.mitre.org/software/S0440/"
    strings:
        $a1 = "lokibot" ascii wide nocase
        $a2 = "cmd.exe /c ping 1.2.3.4" ascii wide
        $b1 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer" ascii wide
        $b2 = "GetAsyncKeyState" ascii
        $b3 = "\\Data\\login data" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (1 of ($a*) and 2 of ($b*))
}
