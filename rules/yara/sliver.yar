/*
 * Sliver C2 (Go) implant.
 */

rule Sliver_C2_Implant {
    meta:
        description = "Sliver C2 (Go) implant indicators"
        author = "SMAHG Rule Team"
        family = "sliver"
        severity = "CRITICAL"
        tags = "c2 sliver implant"
    strings:
        $a1 = "sliver" ascii wide nocase
        $a2 = "implant" ascii wide nocase
        $a3 = "Go build ID" ascii wide nocase
        $a4 = "encoding/json" ascii wide
        $b1 = "GetSystemDefaultLangID" ascii
        $b2 = "cmd.exe /c" ascii wide
        $b3 = "main.main" ascii wide nocase
        $b4 = "runtime.gopanic" ascii wide
    condition:
        uint16(0) == 0x5A4D and (1 of ($a*) and 3 of ($b*))
}
