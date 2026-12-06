/*
 * Formbook / XLoader form-grabber.
 */

rule Formbook_Stealer {
    meta:
        description = "Formbook / XLoader form-grabbing stealer"
        author = "SMAHG Rule Team"
        family = "formbook"
        severity = "CRITICAL"
        tags = "stealer formbook xloader keylogger"
    strings:
        $a1 = "formbook" ascii wide nocase
        $a2 = "FormGrabber" ascii wide nocase
        $a3 = "cococ" ascii wide nocase
        $b1 = "SharedZlib" ascii wide nocase
        $b2 = "xx-fourteen-percent-hhd" ascii wide nocase
        $b3 = "\\cache\\dirty" ascii wide
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
