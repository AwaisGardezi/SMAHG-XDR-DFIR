/*
 * AgentTesla / OriginLogger keylogger and credential stealer.
 */

rule AgentTesla_Stealer {
    meta:
        description = "AgentTesla / OriginLogger keylogger indicators"
        author = "SMAHG Rule Team"
        family = "agenttesla"
        severity = "CRITICAL"
        tags = "stealer keylogger agenttesla originlogger"
        reference = "https://attack.mitre.org/software/S0367/"
    strings:
        $a1 = "AgentTesla" ascii wide nocase
        $a2 = "Keyword_logger" ascii wide nocase
        $a3 = "\\Telegram Desktop\\tdata" ascii wide nocase
        $a4 = "mail settings" ascii wide nocase
        $b1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall" ascii wide
        $b2 = "ScreenLogger" ascii wide nocase
        $b3 = "ClipboardLogger" ascii wide nocase
        $b4 = "keyboard_hook" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (3 of ($a*) or (2 of ($a*) and 2 of ($b*)))
}
