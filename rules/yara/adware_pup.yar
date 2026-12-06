/*
 * Adware / potentially-unwanted program (PUP) heuristics.
 */

rule Adware_Pup_Heuristics {
    meta:
        description = "Adware / PUP behavioural markers"
        author = "SMAHG Rule Team"
        family = "adware"
        severity = "MEDIUM"
        tags = "adware pup"
    strings:
        $a1 = "browser hijack" ascii wide nocase
        $a2 = "homepage" ascii wide nocase
        $a3 = "search engine" ascii wide nocase
        $a4 = "toolbar" ascii wide nocase
        $b1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall" ascii wide
        $b2 = "shell open command" ascii wide nocase
        $b3 = "appinit_dlls" ascii wide nocase
        $b4 = "browser assistant" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) and 2 of ($b*))
}
