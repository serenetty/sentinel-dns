"""Synthetic positive examples for the domain classifier.

This is a stand-in for real DGA/tunneling name datasets, which mostly need registration
now (e.g. DGArchive). It generates names that *look* machine-made: random alphanumeric
labels, hex/base32-encoded subdomain payloads, and consonant-heavy pseudo-words. These
are only random strings, not any real malware family's algorithm. Replace or complement
them with real labeled data (`--malicious`, or lab captures via `sentinel export queries`)
before drawing conclusions in the evaluation.
"""

from __future__ import annotations

import random
import string

TLDS = ["com", "net", "org", "info", "biz", "ru", "top", "xyz", "cc", "io"]
_B32 = string.ascii_lowercase + "234567"
_CONS = "bcdfghjklmnpqrstvwxz"


def _random_label(rng: random.Random) -> str:
    alphabet = string.ascii_lowercase + (string.digits if rng.random() < 0.5 else "")
    return "".join(rng.choices(alphabet, k=rng.randint(10, 28)))


def _pseudo_word(rng: random.Random) -> str:
    return "".join(
        rng.choice(_CONS) + (rng.choice("aeiou") if rng.random() < 0.25 else "")
        for _ in range(rng.randint(5, 10))
    )


def _encoded_payload(rng: random.Random, base: list[str]) -> str:
    alphabet = "0123456789abcdef" if rng.random() < 0.5 else _B32
    labels = [
        "".join(rng.choices(alphabet, k=rng.randint(20, 63))) for _ in range(rng.randint(1, 3))
    ]
    return ".".join(labels + [rng.choice(["t", "d", "x", "ns"]), rng.choice(base)])


def synthetic_malicious(n: int, benign_sample: list[str], seed: int = 0) -> list[str]:
    """n machine-looking names. Payload names are placed under real-looking parent domains,
    because tunnels use registered domains too."""
    rng = random.Random(seed)
    parents = benign_sample[:5000] or ["example.com"]
    out = []
    for _ in range(n):
        r = rng.random()
        if r < 0.45:
            out.append(f"{_random_label(rng)}.{rng.choice(TLDS)}")
        elif r < 0.75:
            out.append(_encoded_payload(rng, parents))
        else:
            out.append(f"{_pseudo_word(rng)}.{rng.choice(TLDS)}")
    return out
