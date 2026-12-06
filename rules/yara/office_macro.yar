/*
 * Detects malicious Office macro documents.
 */
rule Office_Macro_Malicious {
    meta:
        description = "Malicious Office document with macros"
        author = "SMAHG Rule Team"
        family = "macro-malware"
        severity = "HIGH"
        tags = "macro office vba phishing"
    strings:
        $macro1 = "Auto_Open" ascii wide
        $macro2 = "Document_Open" ascii wide
        $macro3 = "AutoOpen" ascii wide
        $macro4 = "AutoOpenMac" ascii wide
        $macro5 = "Module1" ascii wide
        $macro6 = "VBA_PROJECT" ascii wide
        $vba1 = "Shell(" ascii wide
        $vba2 = "CreateObject(" ascii wide
        $vba3 = "WScript.Shell" ascii wide
        $vba4 = "PowerShell" ascii wide nocase
        $vba5 = "cmd.exe" ascii wide nocase
        $vba6 = "certutil" ascii wide nocase
        $vba7 = "bitsadmin" ascii wide nocase
        $vba8 = "Invoke-Expression" ascii wide nocase
        $vba9 = "DownloadString" ascii wide
        $vba10 = "Net.WebClient" ascii wide
    condition:
        (2 of ($macro*) and 2 of ($vba*)) or (1 of ($macro*) and 4 of ($vba*))
}
