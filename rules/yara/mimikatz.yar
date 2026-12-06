/*
 * Mimikatz credential dumper.
 */

rule Mimikatz {
    meta:
        description = "Mimikatz credential dumping tool"
        author = "SMAHG Rule Team"
        family = "mimikatz"
        severity = "CRITICAL"
        tags = "credential_access mimikatz lsass"
        reference = "https://attack.mitre.org/software/S0002/"
    strings:
        $a1 = "mimikatz" ascii wide nocase
        $a2 = "gentilkiwi" ascii wide nocase
        $a3 = "SECPNG" ascii wide nocase
        $a4 = "sekurlsa::logonpasswords" ascii wide nocase
        $a5 = "lsadump::sam" ascii wide nocase
        $b1 = "lsass.exe" ascii wide nocase
        $b2 = "SeDebugPrivilege" ascii wide nocase
        $b3 = "wdigest" ascii wide nocase
        $b4 = "kerberos" ascii wide nocase
        $b5 = "MiniDumpWriteDump" ascii
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
