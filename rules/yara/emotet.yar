/*
 * Emotet banking trojan detection.
 */
rule Emotet_Indicators {
    meta:
        description = "Emotet banking trojan indicators"
        author = "SMAHG Rule Team"
        family = "emotet"
        severity = "CRITICAL"
        tags = "emotet banking_trojan malware"
    strings:
        $em1 = "emotet" ascii wide nocase
        $em2 = "Epoch" ascii wide
        $em3 = "ClientID" ascii wide
        $em4 = "ModuleID" ascii wide
        $em5 = "GroupID" ascii wide
        $em6 = "rsa" ascii wide
        $em7 = "SHA256" ascii wide
        $em8 = "rc4" ascii wide nocase
        $em9 = "HTTP/1.0" ascii wide
        $em10 = "Content-Type: application/x-www-form-urlencoded" ascii wide
        $em11 = "User-Agent:" ascii wide
        $em12 = "GET /" ascii wide
        $em13 = "POST /" ascii wide
        $em14 = "Mozilla/5.0" ascii wide
    condition:
        uint16(0) == 0x5A4D and 5 of them
}
