/*
 * Demonstration rule: generic stealer-ish indicators.
 */
rule Generic_Credential_Stealer {
    meta:
        description = "Generic credential-stealing indicators"
        author = "SMAHG Rule Team"
        family = "generic-stealer"
        severity = "HIGH"
        tags = "stealer credential_access collection"
    strings:
        $chrome = "login data" ascii wide nocase
        $firefox = "logins.json" ascii wide nocase
        $cookies = "cookies.sqlite" ascii wide nocase
        $creds = "credentials" ascii wide nocase
        $keylog = "GetAsyncKeyState" ascii
    condition:
        uint16(0) == 0x5A4D and 2 of them
}