/*
 * Snake Keylogger (.NET).
 */

rule Snake_Keylogger {
    meta:
        description = "Snake Keylogger (.NET) indicators"
        author = "SMAHG Rule Team"
        family = "snake-keylogger"
        severity = "HIGH"
        tags = "keylogger snake"
    strings:
        $a1 = "KeyLog" ascii wide nocase
        $a2 = "TimerCounter" ascii wide nocase
        $a3 = "smtp.gmail.com" ascii wide nocase
        $a4 = "ReceivePassword" ascii wide nocase
        $b1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide
        $b2 = "My.Settings" ascii wide nocase
        $b3 = "SetSystemStartTime" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (3 of ($a*) or (2 of ($a*) and 2 of ($b*)))
}
