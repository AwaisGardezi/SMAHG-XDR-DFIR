/*
 * Quasar RAT.
 */

rule Quasar_RAT {
    meta:
        description = "Quasar RAT indicators"
        author = "SMAHG Rule Team"
        family = "quasar"
        severity = "CRITICAL"
        tags = "rat quasar quasarrat c2"
    strings:
        $a1 = "Quasar" ascii wide nocase
        $a2 = "ClientConfiguration" ascii wide nocase
        $a3 = "Install-Client" ascii wide nocase
        $a4 = "SubDirName" ascii wide nocase
        $b1 = "TaskScheduler" ascii wide nocase
        $b2 = "AddTask" ascii wide nocase
        $b3 = "msg" ascii wide nocase
        $b4 = "GetStartupFolder" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 3 of ($b*)))
}
