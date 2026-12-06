/*
 * Process injection / hollowing API patterns.
 */

rule Process_Injection_Heuristics {
    meta:
        description = "Process injection / hollowing API patterns"
        author = "SMAHG Rule Team"
        family = "injection"
        severity = "HIGH"
        tags = "injection hollowing defence_evasion"
    strings:
        $a1 = "VirtualAllocEx" ascii
        $a2 = "WriteProcessMemory" ascii
        $a3 = "CreateRemoteThread" ascii
        $a4 = "NtUnmapViewOfSection" ascii
        $a5 = "NtCreateThreadEx" ascii
        $a6 = "SetThreadContext" ascii
        $b1 = "svchost.exe" ascii wide nocase
        $b2 = "notepad.exe" ascii wide nocase
        $b3 = "rundll32.exe" ascii wide nocase
        $c1 = "cmd /c" ascii wide nocase
        $c2 = "powershell" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (4 of ($a*) or (3 of ($a*) and 1 of ($b*))) or (3 of ($a*) and 2 of ($c*))
}
