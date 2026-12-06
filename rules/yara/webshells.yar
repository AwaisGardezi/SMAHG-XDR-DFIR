/*
 * Detects common web shells used in server-side attacks.
 */
rule Webshell_Generic {
    meta:
        description = "Generic webshell detection"
        author = "SMAHG Rule Team"
        family = "webshell"
        severity = "HIGH"
        tags = "webshell backdoor web server"
    strings:
        $php1 = "<?php" ascii wide
        $php2 = "eval(" ascii wide
        $php3 = "system(" ascii wide
        $php4 = "exec(" ascii wide
        $php5 = "passthru(" ascii wide
        $php6 = "shell_exec(" ascii wide
        $php7 = "base64_decode(" ascii wide
        $php8 = "assert(" ascii wide
        $asp1 = "Execute(" ascii wide nocase
        $asp2 = "Eval(" ascii wide nocase
        $asp3 = "WScript.Shell" ascii wide nocase
        $jsp1 = "Runtime.getRuntime().exec" ascii wide
        $jsp2 = "ProcessBuilder" ascii wide
    condition:
        ($php1 and 3 of ($php2, $php3, $php4, $php5, $php6, $php7, $php8)) or
        (2 of ($asp1, $asp2, $asp3)) or
        (2 of ($jsp1, $jsp2))
}
