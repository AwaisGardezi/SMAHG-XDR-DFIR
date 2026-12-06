/*
 * Brute Ratel C4 implant.
 */

rule BruteRatel_C4 {
    meta:
        description = "Brute Ratel C4 implant indicators"
        author = "SMAHG Rule Team"
        family = "brute-ratel"
        severity = "CRITICAL"
        tags = "c2 brute_ratel implant"
    strings:
        $a1 = "brute ratel" ascii wide nocase
        $a2 = "bruteratel" ascii wide nocase
        $a3 = "C4 Core" ascii wide nocase
        $a4 = "tokengroup" ascii wide nocase
        $b1 = "NtAllocateVirtualMemory" ascii
        $b2 = "RtlNtStatusToDosError" ascii
        $b3 = "ZwQuerySystemInformation" ascii
        $b4 = "cmd.exe /c" ascii wide
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 3 of ($b*)))
}
