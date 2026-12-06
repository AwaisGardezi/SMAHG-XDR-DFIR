/*
 * Cobalt Strike Beacon detection — most common threat actor tool.
 */
rule Cobalt_Strike_Beacon {
    meta:
        description = "Cobalt Strike beacon indicators"
        author = "SMAHG Rule Team"
        family = "cobalt-strike"
        severity = "CRITICAL"
        tags = "cobalt_strike apt red_team c2"
    strings:
        $cs1 = "%1!s://%2!s:%3!d" ascii wide
        $cs2 = "beacon.dll" ascii wide nocase
        $cs3 = "beacon.exe" ascii wide nocase
        $cs4 = "beacon_x64.exe" ascii wide nocase
        $cs5 = "%windir%\\syswow64\\rundll32.exe" ascii wide nocase
        $cs6 = "ipc:: pipe \\\\.\\pipe\\msagent_" ascii wide
        $cs7 = "pipe \\.\\" ascii wide
        $cs8 = "malleable" ascii wide nocase
        $cs9 = "profile" ascii wide nocase
        $cs10 = "stager" ascii wide nocase
        $jmp1 = "VirtualAlloc" ascii wide
        $jmp2 = "VirtualProtect" ascii wide
        $jmp3 = "InternetOpenA" ascii wide
        $jmp4 = "InternetConnectA" ascii wide
        $jmp5 = "HttpSendRequestA" ascii wide
        $jmp6 = "URLDownloadToFileA" ascii wide
        $jmp7 = "WinHTTPOpen" ascii wide
    condition:
        uint16(0) == 0x5A4D and (2 of ($cs*) or (1 of ($cs*) and 3 of ($jmp*)))
}
