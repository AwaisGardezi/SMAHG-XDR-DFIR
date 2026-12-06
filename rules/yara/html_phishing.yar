/*
 * HTML phishing / credential-harvest kit markers.
 */

rule Html_Phishing_Kit {
    meta:
        description = "HTML phishing/credential-harvesting page markers"
        author = "SMAHG Rule Team"
        family = "phishing"
        severity = "MEDIUM"
        tags = "phishing html credentials"
    strings:
        $a1 = "office365" ascii wide nocase
        $a2 = "microsoftonline" ascii wide nocase
        $a3 = "verify your account" ascii wide nocase
        $a4 = "one-time password" ascii wide nocase
        $b1 = "action=\"post.php\"" ascii wide nocase
        $b2 = "action=\"login.php\"" ascii wide nocase
        $b3 = "seed phrase" ascii wide nocase
    condition:
        filesize < 3MB and 2 of ($a*) and 1 of ($b*)
}
