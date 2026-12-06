/*
 * AsyncRAT remote access trojan.
 */

rule AsyncRAT {
    meta:
        description = "AsyncRAT remote access trojan (C# client)"
        author = "SMAHG Rule Team"
        family = "asyncrat"
        severity = "CRITICAL"
        tags = "rat asyncrat c2"
    strings:
        $a1 = "AsyncRAT" ascii wide nocase
        $a2 = "ClientPlugin" ascii wide nocase
        $a3 = "AesEncryption" ascii wide nocase
        $a4 = "SendPerformance" ascii wide nocase
        $b1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide
        $b2 = "svchost.exe" ascii wide nocase
        $b3 = "getDisk" ascii wide nocase
        $b4 = "InitializeClient" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 3 of ($b*)))
}
