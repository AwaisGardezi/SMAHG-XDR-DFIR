/*
 * NanoCore RAT.
 */

rule NanoCore_RAT {
    meta:
        description = "NanoCore RAT indicators"
        author = "SMAHG Rule Team"
        family = "nanocore"
        severity = "CRITICAL"
        tags = "rat nanocore c2"
    strings:
        $a1 = "NanoCore" ascii wide nocase
        $a2 = "ClientPlugin" ascii wide nocase
        $a3 = "SurveillanceEx" ascii wide nocase
        $a4 = "Persistence" ascii wide nocase
        $b1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide
        $b2 = "nanocore.dat" ascii wide nocase
        $b3 = "BuildClient" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
