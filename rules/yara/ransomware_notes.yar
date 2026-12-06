/*
 * Ransomware family detection — known ransom note strings.
 */
rule Ransomware_Note_Strings {
    meta:
        description = "Detects common ransomware note strings"
        author = "SMAHG Rule Team"
        family = "ransomware"
        severity = "CRITICAL"
        tags = "ransomware extortion encryption"
    strings:
        $n1 = "your files have been encrypted" ascii wide nocase
        $n2 = "decrypt" ascii wide nocase
        $n3 = "bitcoin" ascii wide nocase
        $n4 = "wallet" ascii wide nocase
        $n5 = "ransom" ascii wide nocase
        $n6 = "pay" ascii wide nocase
        $n7 = "restore" ascii wide nocase
        $n8 = "decryption key" ascii wide nocase
        $n9 = ".onion" ascii wide nocase
        $n10 = "AES" ascii wide
        $n11 = "RSA" ascii wide
    condition:
        uint16(0) == 0x5A4D and 4 of them
}
