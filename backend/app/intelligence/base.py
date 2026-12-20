"""Abstract interfaces for future ML and DL models (Phase 2-3).

No placeholder models are trained in Phase 1.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class ModelProvenance:
    model_id: str
    model_family: str  # xgboost | random_forest | isolation_forest | mlp | autoencoder | 1d_cnn | lstm
    dataset_source: str
    random_seed: int
    feature_schema_version: str


class BaseTabularModel(ABC):
    """Interface for XGBoost, Random Forest, Isolation Forest, and MLP tabular models."""

    @abstractmethod
    def fit(self, X: Any, y: Any | None = None, *, random_seed: int = 42) -> None:
        raise NotImplementedError

    @abstractmethod
    def predict(self, X: Any) -> Any:
        raise NotImplementedError

    @abstractmethod
    def explain(self, X: Any) -> dict[str, Any]:
        """Return feature attributions (e.g. SHAP values) for predictions."""
        raise NotImplementedError


class BaseSequenceModel(ABC):
    """Interface for PyTorch 1D-CNN, Autoencoder, and LSTM sequence/trace models."""

    @abstractmethod
    def fit(self, sequences: Any, labels: Any | None = None, *, random_seed: int = 42) -> None:
        raise NotImplementedError

    @abstractmethod
    def predict(self, sequences: Any) -> Any:
        raise NotImplementedError
