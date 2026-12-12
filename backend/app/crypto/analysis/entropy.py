"""
Shannon entropy of bytes (Lab 09 — spotting packed or encrypted files).

Entropy measures how unpredictable data is, in bits per byte:

    H = − Σ p_i · log2(p_i)      over the 256 possible byte values

where p_i is the fraction of bytes that have value i.

    0          every byte is the same (completely predictable)
    ≈ 4–5      normal English text
    ≈ 6        program code and many documents
    ≈ 7.9–8    compressed, packed or encrypted data — looks random
    8          all 256 byte values equally common (the maximum)

Malware is often packed or encrypted to hide from antivirus signatures, so a
file with very high entropy is worth a closer look.
"""

import math
from collections import Counter

#: Highest possible entropy for bytes: log2(256) = 8 bits per byte.
MAX_ENTROPY = 8.0


def shannon(data: bytes) -> float:
    """Return the Shannon entropy of ``data`` in bits per byte (0 to 8).

    Empty data has entropy 0.

    >>> shannon(b"AAAA")
    0.0
    >>> shannon(b"ABAB")
    1.0

    Raises:
        TypeError: if ``data`` is not bytes (encode text first).
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("shannon() needs bytes — encode text first, e.g. text.encode('utf-8').")
    data = bytes(data)
    n = len(data)
    if n == 0:
        return 0.0

    counts = Counter(data)
    # p · log2(1/p) equals −p · log2(p), written this way so the result is never −0.0.
    entropy = sum(c / n * math.log2(n / c) for c in counts.values())
    return min(entropy, MAX_ENTROPY)
