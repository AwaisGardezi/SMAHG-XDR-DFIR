/*
 * XMRig-style cryptominer markers.
 */

rule Xmrig_Miner {
    meta:
        description = "XMRig / cryptomining markers"
        author = "SMAHG Rule Team"
        family = "cryptominer"
        severity = "HIGH"
        tags = "cryptominer xmrig cryptojacking"
    strings:
        $a1 = "xmrig" ascii wide nocase
        $a2 = "stratum+tcp://" ascii wide nocase
        $a3 = "pool.minexmr.com" ascii wide nocase
        $a4 = "cryptonight" ascii wide nocase
        $b1 = "RandomX" ascii wide nocase
        $b2 = "cpu-mining" ascii wide nocase
        $b3 = "donate-level" ascii wide nocase
        $b4 = "NiceHash" ascii wide nocase
    condition:
        2 of ($a*) or (1 of ($a*) and 2 of ($b*))
}
