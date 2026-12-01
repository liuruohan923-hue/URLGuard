"""The URLGuard feature transformer and saved classifier interface."""

from collections.abc import Sequence

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.pipeline import Pipeline
from sklearn.utils.validation import check_is_fitted

from src.detector import URLRuleDetector


class RuleFeatures(TransformerMixin, BaseEstimator):
    """Use the rule baseline's 16 URL features as numerical model inputs."""

    def fit(self, urls: Sequence[str], y=None):
        self.detector_ = URLRuleDetector()
        self.feature_names_ = tuple(self.detector_.features(urls[0]))
        return self

    def transform(self, urls: Sequence[str]) -> np.ndarray:
        check_is_fitted(self, "feature_names_")
        rows = []
        for url in urls:
            features = self.detector_.features(url)
            rows.append([features[name] for name in self.feature_names_])
        return np.asarray(rows, dtype=np.float64).reshape(-1, len(self.feature_names_))


def phishing_scores(pipeline: Pipeline, urls: Sequence[str]) -> np.ndarray:
    positive_column = list(pipeline.classes_).index(1)
    return pipeline.predict_proba(urls)[:, positive_column]
