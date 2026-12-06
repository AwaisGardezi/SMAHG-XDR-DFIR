/*
 * Demonstration rule: C2 / botnet-ish beaconing strings.
 */
rule Beacon_C2_Indicators {
    meta:
        description = "C2 beaconing indicators"
        author = "SMAHG Rule Team"
        family = "c2-beacon"
        severity = "HIGH"
        tags = "c2 botnet command_and_control"
    strings:
        $beacon = "beacon" ascii wide nocase
        $sleep = "sleep" ascii wide nocase
        $task = "/task" ascii wide
        $cmd = "cmd.exe" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and 2 of them
}