/*
 * Detects Remote Access Trojan (RAT) indicators.
 */
rule RAT_Generic_Indicators {
    meta:
        description = "Generic Remote Access Trojan indicators"
        author = "SMAHG Rule Team"
        family = "rat"
        severity = "HIGH"
        tags = "rat backdoor remote_access trojan"
    strings:
        $rat1 = "keylogger" ascii wide nocase
        $rat2 = "screenshot" ascii wide nocase
        $rat3 = "webcam" ascii wide nocase
        $rat4 = "microphone" ascii wide nocase
        $rat5 = "clipboard" ascii wide nocase
        $rat6 = "password" ascii wide nocase
        $rat7 = "credential" ascii wide nocase
        $rat8 = "reverse shell" ascii wide nocase
        $rat9 = "meterpreter" ascii wide nocase
        $rat10 = "payload" ascii wide nocase
        $cnc1 = "command and control" ascii wide nocase
        $cnc2 = "c2 server" ascii wide nocase
        $cnc3 = "beacon" ascii wide nocase
        $persist1 = "CurrentVersion\\Run" ascii wide
        $persist2 = "schtasks" ascii wide nocase
        $persist3 = "HKLM\\SOFTWARE" ascii wide
        $persist4 = "ServiceMain" ascii wide
    condition:
        uint16(0) == 0x5A4D and (4 of ($rat*) or (2 of ($rat*) and 2 of ($cnc*)) or (2 of ($rat*) and 2 of ($persist*)))
}
