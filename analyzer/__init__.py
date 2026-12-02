"""
PhishGuard URL Analyzer Package
Provides URL normalization, feature extraction, and explainable risk scoring.
"""

from .url_features import extract_url_features, normalize_url
from .risk_scoring import calculate_risk_score, analyze_url
from .config import INDICATOR_WEIGHTS, RISK_THRESHOLDS

__all__ = [
    "extract_url_features",
    "normalize_url",
    "calculate_risk_score",
    "analyze_url",
    "INDICATOR_WEIGHTS",
    "RISK_THRESHOLDS",
]
