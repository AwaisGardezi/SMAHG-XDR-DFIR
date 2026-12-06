/*
 * Vidar stealer.
 */

rule Vidar_Stealer {
    meta:
        description = "Vidar stealer indicators"
        author = "SMAHG Rule Team"
        family = "vidar"
        severity = "CRITICAL"
        tags = "stealer vidar"
    strings:
        $a1 = "VIDAR" ascii wide nocase
        $a2 = "\\Vidar\\" ascii wide
        $a3 = "Default\\Login Data" ascii wide nocase
        $b1 = "chrome_default_profile" ascii wide nocase
        $b2 = "firefox_default_profile" ascii wide nocase
        $b3 = "wallet_default_profile" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
