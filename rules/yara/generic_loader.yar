/*
 * Generic loader / dropper heuristics.
 */

rule Generic_Loader_Dropper {
    meta:
        description = "Generic loader/dropper indicators (payload fetch + exec)"
        author = "SMAHG Rule Team"
        family = "loader"
        severity = "HIGH"
        tags = "loader dropper download"
    strings:
        $a1 = "URLDownloadToFileA" ascii
        $a2 = "URLDownloadToFileW" ascii
        $a3 = "InternetOpenUrlA" ascii
        $a4 = "WinHttpOpenRequest" ascii
        $a5 = "WinExec" ascii
        $a6 = "ShellExecuteA" ascii
        $a7 = "CreateProcessA" ascii
        $b1 = ".exe" ascii wide nocase
        $b2 = "http://" ascii wide nocase
        $b3 = "https://" ascii wide nocase
        $b4 = "GET " ascii wide
        $c1 = "wget " ascii wide nocase
        $c2 = "curl -" ascii wide nocase
        $c3 = "powershell -c" ascii wide nocase
        $c4 = "mshta http" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (3 of ($a*) and 2 of ($b*)) or 3 of ($c*)
}
