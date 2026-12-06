/*
 * TrickBot banking trojan / loader.
 */

rule TrickBot {
    meta:
        description = "TrickBot banking trojan / module loader"
        author = "SMAHG Rule Team"
        family = "trickbot"
        severity = "CRITICAL"
        tags = "banking_trojan trickbot loader"
    strings:
        $a1 = "trickbot" ascii wide nocase
        $a2 = "TRICKBOT" ascii wide nocase
        $a3 = "worming" ascii wide nocase
        $a4 = "pwgrab" ascii wide nocase
        $a5 = "background.dat" ascii wide nocase
        $b1 = "data\\pw.dat" ascii wide nocase
        $b2 = "\\\\pipe\\" ascii wide
        $b3 = "cmd.exe /c schtasks /create" ascii wide
        $b4 = "Runtime_Executor" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 3 of ($b*)))
}
