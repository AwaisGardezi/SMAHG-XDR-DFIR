/*
 * DarkComet RAT.
 */

rule DarkComet_RAT {
    meta:
        description = "DarkComet RAT indicators"
        author = "SMAHG Rule Team"
        family = "darkcomet"
        severity = "CRITICAL"
        tags = "rat darkcomet c2"
    strings:
        $a1 = "DarkComet" ascii wide nocase
        $a2 = "FWB" ascii wide
        $a3 = "MUTEX" ascii wide nocase
        $a4 = "SCKeyLog" ascii wide nocase
        $a5 = "K100" ascii wide
        $b1 = "Software\\DC3_FEXEC" ascii wide
        $b2 = "DelBehind" ascii wide nocase
        $b3 = "Grabber" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
