/*
 * Detects process injection and evasion techniques.
 */
rule Evasion_Techniques {
    meta:
        description = "Process injection and anti-analysis evasion techniques"
        author = "SMAHG Rule Team"
        family = "evasion"
        severity = "HIGH"
        tags = "evasion anti_analysis process_injection"
    strings:
        $inj1 = "WriteProcessMemory" ascii wide
        $inj2 = "VirtualAllocEx" ascii wide
        $inj3 = "CreateRemoteThread" ascii wide
        $inj4 = "NtCreateThreadEx" ascii wide
        $inj5 = "RtlCreateUserThread" ascii wide
        $inj6 = "QueueUserAPC" ascii wide
        $inj7 = "SetWindowsHookEx" ascii wide
        $evasion1 = "IsDebuggerPresent" ascii wide
        $evasion2 = "CheckRemoteDebuggerPresent" ascii wide
        $evasion3 = "NtQueryInformationProcess" ascii wide
        $evasion4 = "OutputDebugString" ascii wide
        $evasion5 = "GetTickCount" ascii wide
        $evasion6 = "QueryPerformanceCounter" ascii wide
        $evasion7 = "vmware" ascii wide nocase
        $evasion8 = "virtualbox" ascii wide nocase
        $evasion9 = "sandbox" ascii wide nocase
        $evasion10 = "wireshark" ascii wide nocase
        $evasion11 = "procmon" ascii wide nocase
        $evasion12 = "ollydbg" ascii wide nocase
        $evasion13 = "x64dbg" ascii wide nocase
        $evasion14 = "ida" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (3 of ($inj*) or 4 of ($evasion*))
}
