/*
 * Raccoon Stealer.
 */

rule Raccoon_Stealer {
    meta:
        description = "Raccoon Stealer indicators"
        author = "SMAHG Rule Team"
        family = "raccoon"
        severity = "CRITICAL"
        tags = "stealer raccoon"
    strings:
        $a1 = "raccoon" ascii wide nocase
        $a2 = "Password\\Login Data" ascii wide nocase
        $b1 = "Browsers" ascii wide nocase
        $b2 = "SystemInfo" ascii wide nocase
        $b3 = "CryptedStrings" ascii wide nocase
        $b4 = "soft_corpus" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (1 of ($a*) and 2 of ($b*))
}
