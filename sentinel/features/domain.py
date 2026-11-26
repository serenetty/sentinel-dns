"""Per-query lexical features of a DNS name.

DGA domains and tunneling payloads look different from human-chosen names: they are long
and high-entropy, with many digits/hex characters, long consonant runs and deep labels.
Most features are computed on the part *below* the registered domain. In
`a8f3e1.tunnel.evil.lab`, that part is `a8f3e1.tunnel`, which is where tunnels put their data.
"""

from __future__ import annotations

import math
import re
from collections import Counter

VOWELS = frozenset("aeiou")
HEX = frozenset("0123456789abcdef")
_CONSONANT_RUN = re.compile(r"[bcdfghjklmnpqrstvwxyz]+")

FEATURE_NAMES: tuple[str, ...] = (
    "fqdn_len",
    "num_labels",
    "max_label_len",
    "sub_len",
    "sub_num_labels",
    "sub_entropy",
    "sub_digit_ratio",
    "sub_vowel_ratio",
    "sub_hex_ratio",
    "sub_special_ratio",
    "sub_max_consonant_run",
    "reg_label_len",
    "reg_entropy",
    "reg_digit_ratio",
)


def shannon_entropy(s: str) -> float:
    """Shannon entropy in bits per character (0.0 for the empty string)."""
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def _normalize(qname: str) -> str:
    return qname.strip().lower().rstrip(".")


def split_registered(qname: str, registered_domain: str | None = None) -> tuple[str, str]:
    """Split a name into (subdomain, registered_domain).

    Pass `registered_domain` from the Elasticsearch `registered_domain` processor (it is
    public-suffix aware) whenever it is available. Otherwise this falls back to the last
    two labels, which is wrong for suffixes like co.uk but consistent between training
    and serving.
    """
    name = _normalize(qname)
    if registered_domain:
        reg = _normalize(registered_domain)
        if name == reg:
            return "", reg
        if name.endswith("." + reg):
            return name[: -len(reg) - 1], reg
    labels = name.split(".") if name else []
    if len(labels) <= 2:
        return "", name
    return ".".join(labels[:-2]), ".".join(labels[-2:])


def _ratio(chars: str, pred) -> float:
    return sum(1 for ch in chars if pred(ch)) / len(chars) if chars else 0.0


def domain_features(qname: str, registered_domain: str | None = None) -> dict[str, float]:
    """Return the features named in FEATURE_NAMES for one query name."""
    name = _normalize(qname)
    labels = [lbl for lbl in name.split(".") if lbl]
    sub, reg = split_registered(name, registered_domain)
    sub_chars = sub.replace(".", "")
    reg_label = reg.split(".")[0] if reg else ""

    runs = _CONSONANT_RUN.findall(sub_chars)
    return {
        "fqdn_len": float(len(name)),
        "num_labels": float(len(labels)),
        "max_label_len": float(max((len(lbl) for lbl in labels), default=0)),
        "sub_len": float(len(sub)),
        "sub_num_labels": float(len([lbl for lbl in sub.split(".") if lbl])),
        "sub_entropy": shannon_entropy(sub_chars),
        "sub_digit_ratio": _ratio(sub_chars, str.isdigit),
        "sub_vowel_ratio": _ratio(sub_chars, VOWELS.__contains__),
        "sub_hex_ratio": _ratio(sub_chars, HEX.__contains__),
        "sub_special_ratio": _ratio(sub_chars, lambda ch: not ch.isalnum()),
        "sub_max_consonant_run": float(max((len(r) for r in runs), default=0)),
        "reg_label_len": float(len(reg_label)),
        "reg_entropy": shannon_entropy(reg_label),
        "reg_digit_ratio": _ratio(reg_label, str.isdigit),
    }
