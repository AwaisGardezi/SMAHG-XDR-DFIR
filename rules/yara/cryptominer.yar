/*
 * Detects crypto miner indicators.
 */
rule CryptoMiner_Indicators {
    meta:
        description = "Cryptocurrency miner indicators"
        author = "SMAHG Rule Team"
        family = "cryptominer"
        severity = "HIGH"
        tags = "cryptominer mining cryptocurrency"
    strings:
        $miner1 = "stratum+tcp://" ascii wide
        $miner2 = "stratum+ssl://" ascii wide
        $miner3 = "xmrig" ascii wide nocase
        $miner4 = "minerd" ascii wide nocase
        $miner5 = "cpuminer" ascii wide nocase
        $miner6 = "ethminer" ascii wide nocase
        $miner7 = "nicehash" ascii wide nocase
        $miner8 = "monero" ascii wide nocase
        $miner9 = "coinhive" ascii wide nocase
        $miner10 = "hashrate" ascii wide nocase
        $miner11 = "difficulty" ascii wide nocase
        $miner12 = "share" ascii wide nocase
        $pool1 = "pool." ascii wide
        $pool2 = ".pool." ascii wide
        $pool3 = ":3333" ascii wide
        $pool4 = ":4444" ascii wide
        $pool5 = ":5555" ascii wide
        $pool6 = ":8888" ascii wide
        $pool7 = ":9999" ascii wide
    condition:
        uint16(0) == 0x5A4D and (3 of ($miner*) or (2 of ($miner*) and 2 of ($pool*)))
}
