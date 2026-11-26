"""Feature extraction shared by model training (notebooks/, sentinel.models) and live scoring.

Training and serving must both go through this package, so the features can't drift apart.
"""

from sentinel.features.domain import FEATURE_NAMES, domain_features, shannon_entropy
from sentinel.features.window import (
    WINDOW_FEATURE_NAMES,
    DnsEvent,
    WindowKey,
    group_windows,
    top_registered,
    window_features,
)

__all__ = [
    "FEATURE_NAMES",
    "WINDOW_FEATURE_NAMES",
    "DnsEvent",
    "WindowKey",
    "domain_features",
    "group_windows",
    "shannon_entropy",
    "top_registered",
    "window_features",
]
