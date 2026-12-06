/*
 * Metasploit Meterpreter payload.
 */

rule Metasploit_Meterpreter {
    meta:
        description = "Metasploit Meterpreter / msfvenom payload indicators"
        author = "SMAHG Rule Team"
        family = "meterpreter"
        severity = "CRITICAL"
        tags = "c2 metasploit meterpreter"
    strings:
        $a1 = "meterpreter" ascii wide nocase
        $a2 = "msfvenom" ascii wide nocase
        $a3 = "reverse_tcp" ascii wide nocase
        $a4 = "bind_tcp" ascii wide nocase
        $a5 = "reversetcp" ascii wide nocase
        $b1 = "reverse_http" ascii wide nocase
        $b2 = "reverse_https" ascii wide nocase
        $b3 = "ReverseTcp" ascii wide nocase
        $b4 = "Windows 6.1" ascii wide
        $b5 = "Windows 10" ascii wide
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 1 of ($b*)))
}
