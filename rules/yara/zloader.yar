/*
 * ZLoader / Terdot banking trojan.
 */

rule ZLoader {
    meta:
        description = "ZLoader (Zebrocy/Terdot) banking trojan"
        author = "SMAHG Rule Team"
        family = "zloader"
        severity = "CRITICAL"
        tags = "banking_trojan zloader terdot"
    strings:
        $a1 = "zloader" ascii wide nocase
        $a2 = "MSYS2" ascii wide nocase
        $a3 = "ntshrui.dll" ascii wide nocase
        $a4 = "Chrome\\User Data" ascii wide nocase
        $b1 = "spoolss.dll" ascii wide nocase
        $b2 = "Application Initialization" ascii wide nocase
        $b3 = "User Data\\Default\\Preferences" ascii wide nocase
        $b4 = "cmd.exe /c taskkill" ascii wide
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 3 of ($b*)))
}
