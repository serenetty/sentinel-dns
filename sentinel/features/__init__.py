"""Feature extraction shared by model training (notebooks/, sentinel.models) and live scoring.

Training and serving must both go through this package, so the features can't drift apart.
"""

from sentinel.features.domain import FEATURE_NAMES, domain_features, shannon_entropy

__all__ = ["FEATURE_NAMES", "domain_features", "shannon_entropy"]
