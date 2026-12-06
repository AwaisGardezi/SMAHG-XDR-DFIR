/*
 * AZORult stealer/loader.
 */

rule AZORult_Stealer {
    meta:
        description = "AZORult stealer indicators"
        author = "SMAHG Rule Team"
        family = "azorult"
        severity = "CRITICAL"
        tags = "stealer azorult loader"
    strings:
        $a1 = "AZORULT" ascii wide nocase
        $a2 = "NewBuild" ascii wide nocase
        $a3 = "saltedhash" ascii wide nocase
        $b1 = "Winlogon" ascii wide nocase
        $b2 = "chrome.dll" ascii wide nocase
        $b3 = "frmLocateUsr" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
