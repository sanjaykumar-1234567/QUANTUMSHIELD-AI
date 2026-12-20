"""Lightweight pure-NumPy Random Forest Regressor & Isolation Forest for cross-platform compatibility."""

import math
import numpy as np


def _c_factor(n: int) -> float:
    """Average path length of unsuccessful search in a BST (Liu et al., 2008)."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2.0 * (math.log(n - 1.0) + 0.5772156649) - (2.0 * (n - 1.0) / n)


class PureNumpyRandomForestRegressor:
    """Bootstrap-aggregated CART regression trees using MSE impurity reduction."""

    def __init__(
        self,
        n_estimators: int = 25,
        max_depth: int = 5,
        min_samples_split: int = 3,
        random_seed: int = 42,
    ) -> None:
        self.n_estimators = n_estimators
        self.max_depth = max_depth
        self.min_samples_split = min_samples_split
        self.random_seed = random_seed
        self.trees: list[dict[str, object]] = []
        self.feature_importances_: np.ndarray = np.array([])
        self.n_features_: int = 0

    def _build_tree(
        self,
        X: np.ndarray,
        y: np.ndarray,
        depth: int,
        rng: np.random.Generator,
        imp_accum: np.ndarray,
    ) -> dict[str, object]:
        n, d = X.shape
        if depth >= self.max_depth or n < self.min_samples_split or np.std(y) < 1e-9:
            return {"leaf": True, "value": float(np.mean(y))}

        max_feats = max(1, int(math.ceil(d * 0.6)))
        feat_indices = rng.choice(d, size=max_feats, replace=False)

        best_gain = 0.0
        best_feat = -1
        best_thresh = 0.0
        parent_var = float(np.var(y)) * n

        for f in feat_indices:
            vals = np.unique(X[:, f])
            if len(vals) <= 1:
                continue
            thresholds = (vals[:-1] + vals[1:]) / 2.0
            for thr in thresholds:
                left_mask = X[:, f] <= thr
                n_left = int(np.sum(left_mask))
                n_right = n - n_left
                if n_left == 0 or n_right == 0:
                    continue
                gain = parent_var - (
                    float(np.var(y[left_mask])) * n_left + float(np.var(y[~left_mask])) * n_right
                )
                if gain > best_gain:
                    best_gain = gain
                    best_feat = int(f)
                    best_thresh = float(thr)

        if best_feat == -1 or best_gain <= 1e-12:
            return {"leaf": True, "value": float(np.mean(y))}

        imp_accum[best_feat] += best_gain
        left_mask = X[:, best_feat] <= best_thresh
        return {
            "leaf": False,
            "feature": best_feat,
            "threshold": best_thresh,
            "left": self._build_tree(X[left_mask], y[left_mask], depth + 1, rng, imp_accum),
            "right": self._build_tree(X[~left_mask], y[~left_mask], depth + 1, rng, imp_accum),
        }

    def fit(self, X: np.ndarray, y: np.ndarray) -> "PureNumpyRandomForestRegressor":
        rng = np.random.default_rng(self.random_seed)
        n, d = X.shape
        self.n_features_ = d
        self.trees = []
        imp_accum = np.zeros(d, dtype=np.float64)

        for _ in range(self.n_estimators):
            idx = rng.integers(0, n, size=n)
            tree = self._build_tree(X[idx], y[idx], 0, rng, imp_accum)
            self.trees.append(tree)

        total = float(np.sum(imp_accum))
        self.feature_importances_ = (imp_accum / total) if total > 0 else np.full(d, 1.0 / max(1, d))
        return self

    def _predict_row(self, node: dict[str, object], row: np.ndarray) -> float:
        while not node["leaf"]:
            if row[int(node["feature"])] <= float(node["threshold"]):
                node = node["left"]  # type: ignore[assignment]
            else:
                node = node["right"]  # type: ignore[assignment]
        return float(node["value"])

    def predict(self, X: np.ndarray) -> np.ndarray:
        preds = np.zeros(len(X), dtype=np.float64)
        for i, row in enumerate(X):
            preds[i] = float(np.mean([self._predict_row(t, row) for t in self.trees]))
        return preds

    def to_dict(self) -> dict[str, object]:
        return {
            "n_estimators": self.n_estimators,
            "max_depth": self.max_depth,
            "min_samples_split": self.min_samples_split,
            "random_seed": self.random_seed,
            "n_features": self.n_features_,
            "feature_importances": [round(float(v), 6) for v in self.feature_importances_],
            "trees": self.trees,
        }

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> "PureNumpyRandomForestRegressor":
        obj = cls(
            n_estimators=int(data["n_estimators"]),
            max_depth=int(data["max_depth"]),
            min_samples_split=int(data["min_samples_split"]),
            random_seed=int(data["random_seed"]),
        )
        obj.n_features_ = int(data["n_features"])
        obj.feature_importances_ = np.array(data["feature_importances"], dtype=np.float64)
        obj.trees = data["trees"]  # type: ignore[assignment]
        return obj


class PureNumpyIsolationForest:
    """Isolation Forest anomaly detector (Liu, Ting, Zhou 2008)."""

    def __init__(
        self,
        n_estimators: int = 50,
        max_samples: int = 256,
        contamination: float = 0.1,
        random_seed: int = 42,
    ) -> None:
        self.n_estimators = n_estimators
        self.max_samples = max_samples
        self.contamination = contamination
        self.random_seed = random_seed
        self.trees: list[dict[str, object]] = []
        self.psi_: int = 0
        self.threshold_: float = 0.6
        self.feature_means_: np.ndarray = np.array([])
        self.feature_stds_: np.ndarray = np.array([])

    def _build_itree(
        self, X: np.ndarray, depth: int, max_depth: int, rng: np.random.Generator
    ) -> dict[str, object]:
        n, d = X.shape
        if depth >= max_depth or n <= 1:
            return {"leaf": True, "size": n}

        feat = int(rng.integers(0, d))
        f_min, f_max = float(np.min(X[:, feat])), float(np.max(X[:, feat]))
        if f_max - f_min <= 1e-12:
            return {"leaf": True, "size": n}

        split_val = float(rng.uniform(f_min, f_max))
        left_mask = X[:, feat] < split_val
        return {
            "leaf": False,
            "feature": feat,
            "threshold": split_val,
            "left": self._build_itree(X[left_mask], depth + 1, max_depth, rng),
            "right": self._build_itree(X[~left_mask], depth + 1, max_depth, rng),
        }

    def fit(self, X: np.ndarray) -> "PureNumpyIsolationForest":
        rng = np.random.default_rng(self.random_seed)
        n, _ = X.shape
        self.psi_ = min(self.max_samples, n)
        max_depth = max(1, int(math.ceil(math.log2(max(2, self.psi_)))))
        self.trees = []
        self.feature_means_ = np.mean(X, axis=0)
        self.feature_stds_ = np.std(X, axis=0) + 1e-6

        for _ in range(self.n_estimators):
            idx = rng.choice(n, size=self.psi_, replace=False) if n > self.psi_ else np.arange(n)
            self.trees.append(self._build_itree(X[idx], 0, max_depth, rng))

        scores = self.anomaly_scores(X)
        self.threshold_ = float(np.quantile(scores, max(0.0, min(1.0, 1.0 - self.contamination))))
        return self

    def _path_length(self, node: dict[str, object], row: np.ndarray, depth: int) -> float:
        if node["leaf"]:
            return float(depth) + _c_factor(int(node["size"]))
        if row[int(node["feature"])] < float(node["threshold"]):
            return self._path_length(node["left"], row, depth + 1)  # type: ignore[arg-type]
        return self._path_length(node["right"], row, depth + 1)  # type: ignore[arg-type]

    def anomaly_scores(self, X: np.ndarray) -> np.ndarray:
        c_psi = max(1e-6, _c_factor(self.psi_))
        scores = np.zeros(len(X), dtype=np.float64)
        for i, row in enumerate(X):
            avg_path = float(np.mean([self._path_length(t, row, 0) for t in self.trees]))
            scores[i] = 2.0 ** (-avg_path / c_psi)
        return scores

    def predict(self, X: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        scores = self.anomaly_scores(X)
        is_anom = scores >= self.threshold_
        return scores, is_anom

    def explain_row(self, row: np.ndarray, feature_names: list[str]) -> dict[str, float]:
        z_scores = np.abs(row - self.feature_means_) / self.feature_stds_
        return {name: round(float(z), 3) for name, z in zip(feature_names, z_scores)}

    def to_dict(self) -> dict[str, object]:
        return {
            "n_estimators": self.n_estimators,
            "max_samples": self.max_samples,
            "contamination": self.contamination,
            "random_seed": self.random_seed,
            "psi": self.psi_,
            "threshold": self.threshold_,
            "feature_means": [round(float(v), 6) for v in self.feature_means_],
            "feature_stds": [round(float(v), 6) for v in self.feature_stds_],
            "trees": self.trees,
        }

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> "PureNumpyIsolationForest":
        obj = cls(
            n_estimators=int(data["n_estimators"]),
            max_samples=int(data["max_samples"]),
            contamination=float(data["contamination"]),
            random_seed=int(data["random_seed"]),
        )
        obj.psi_ = int(data["psi"])
        obj.threshold_ = float(data["threshold"])
        obj.feature_means_ = np.array(data["feature_means"], dtype=np.float64)
        obj.feature_stds_ = np.array(data["feature_stds"], dtype=np.float64)
        obj.trees = data["trees"]  # type: ignore[assignment]
        return obj
