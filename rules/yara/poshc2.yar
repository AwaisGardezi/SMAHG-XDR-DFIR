/*
 * PoshC2 / PowerShell Empire / Koadic stagers.
 */

rule PowerShell_C2_Stager {
    meta:
        description = "PoshC2 / PowerShell Empire / Koadic stager patterns"
        author = "SMAHG Rule Team"
        family = "poshc2"
        severity = "CRITICAL"
        tags = "c2 poshc2 empire koadic powershell"
    strings:
        $a1 = "PoshC2" ascii wide nocase
        $a2 = "powershell -noP -sta -w 1 -enc " ascii wide nocase
        $a3 = "powershell.exe -ExecutionPolicy Bypass -File" ascii wide nocase
        $a4 = "IEX (New-Object Net.WebClient).DownloadString" ascii wide nocase
        $a5 = "DownloadString('http" ascii wide nocase
        $b1 = "rundll32.exe javascript:" ascii wide nocase
        $b2 = "Koadic" ascii wide nocase
        $b3 = "FromBase64String" ascii wide nocase
        $b4 = "certutil -urlcache -f http" ascii wide nocase
        $b5 = "bitsadmin /transfer" ascii wide nocase
    condition:
        2 of ($a*) or (1 of ($a*) and 2 of ($b*))
}
