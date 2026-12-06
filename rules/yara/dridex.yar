/*
 * Dridex banking trojan.
 */

rule Dridex {
    meta:
        description = "Dridex banking trojan indicators"
        author = "SMAHG Rule Team"
        family = "dridex"
        severity = "CRITICAL"
        tags = "banking_trojan dridex"
    strings:
        $a1 = "dridex" ascii wide nocase
        $a2 = "refunctor" ascii wide nocase
        $a3 = "GetWin32OperatingSystem" ascii wide nocase
        $a4 = "OleInitialize" ascii
        $b1 = "netapi32.dll" ascii
        $b2 = "KiUserExceptionDispatcher" ascii
        $b3 = "InternetCrackUrlA" ascii
        $b4 = "ChangeWindowMessageFilter" ascii
    condition:
        uint16(0) == 0x5A4D and (1 of ($a*) and 3 of ($b*))
}
