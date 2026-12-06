/*
 * Detects credential theft and data exfiltration indicators.
 */
rule Credential_Theft_Indicators {
    meta:
        description = "Credential theft and data exfiltration indicators"
        author = "SMAHG Rule Team"
        family = "credential-theft"
        severity = "CRITICAL"
        tags = "credential_theft data_exfiltration lsa_dump"
    strings:
        $cred1 = "LSASS" ascii wide
        $cred2 = "mimikatz" ascii wide nocase
        $cred3 = "sekurlsa" ascii wide nocase
        $cred4 = "kerberos" ascii wide nocase
        $cred5 = "SAM" ascii wide
        $cred6 = "SYSTEM" ascii wide
        $cred7 = "ntlm" ascii wide nocase
        $cred8 = "hashdump" ascii wide nocase
        $cred9 = "procdump" ascii wide nocase
        $cred10 = "comsvcs" ascii wide nocase
        $exfil1 = "ftp://" ascii wide
        $exfil2 = "sftp://" ascii wide
        $exfil3 = "scp " ascii wide
        $exfil4 = "exfil" ascii wide nocase
        $exfil5 = "upload" ascii wide nocase
        $exfil6 = "pastebin" ascii wide nocase
        $exfil7 = "hastebin" ascii wide nocase
        $exfil8 = "filezilla" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (3 of ($cred*) or 3 of ($exfil*) or (2 of ($cred*) and 2 of ($exfil*)))
}
