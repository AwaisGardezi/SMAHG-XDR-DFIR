/*
 * Demonstration rule — tuned for the bundled test sample (eicar-ish PE).
 * In a real deployment these rules come from detection-as-code CI + analysts.
 */
rule Suspicious_Powershell_Obfuscation {
    meta:
        description = "Encoded PowerShell execution indicators"
        author = "SMAHG Rule Team"
        family = ""
        severity = "HIGH"
        tags = "powershell obfuscated defense_evasion"
    strings:
        $enc = "-enc" ascii
        $b64 = "FromBase64String" ascii
        $iex = "iex" ascii wide
        $download = "DownloadString" ascii
    condition:
        uint16(0) == 0x5A4D and 2 of them
}