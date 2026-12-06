"""Shannon entropy.

Used for whole-file entropy, per-section entropy and packer heuristics.
High entropy alone is never treated as proof of malware — it is one input
among many (see risk.py).
"""
from __future__ import annotations

import math


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    length = len(data)
    entropy = 0.0
    for count in counts:
        if count == 0:
            continue
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def block_entropies(data: bytes, block_size: int = 4096) -> list[float]:
    return [
        shannon_entropy(data[i : i + block_size])
        for i in range(0, len(data), block_size)
    ]