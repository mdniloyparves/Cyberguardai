"""Independent dataset evaluation module for deepfake detection benchmarks.

Computes exact binary classification metrics using pure NumPy:
- ROC-AUC (exact Mann-Whitney U / rank statistic with tie handling)
- Precision
- Recall (True Positive Rate)
- F1 Score
- False Positive Rate (FPR)
- False Negative Rate (FNR)

Requires an independent test dataset containing both real (0) and manipulated (1) samples.
Never fabricates benchmark accuracy.
"""

from datetime import datetime, timezone

import numpy as np

from app.model.metadata import EvaluationMetrics


def _compute_roc_auc(y_true: np.ndarray, y_scores: np.ndarray) -> float:
    """Exact ROC-AUC via rank-sum (Mann-Whitney U) with average rank for ties."""
    pos_mask = y_true == 1
    neg_mask = y_true == 0
    n_pos = int(np.sum(pos_mask))
    n_neg = int(np.sum(neg_mask))
    if n_pos == 0 or n_neg == 0:
        raise ValueError("ROC-AUC requires at least one positive and one negative sample.")

    order = np.argsort(y_scores, kind="mergesort")
    sorted_scores = y_scores[order]
    n = len(sorted_scores)
    ranks = np.empty(n, dtype=np.float64)

    i = 0
    while i < n:
        j = i
        while j + 1 < n and sorted_scores[j + 1] == sorted_scores[i]:
            j += 1
        avg_rank = 0.5 * (i + j) + 1.0  # 1-indexed average rank
        ranks[i : j + 1] = avg_rank
        i = j + 1

    inv_ranks = np.empty(n, dtype=np.float64)
    inv_ranks[order] = ranks
    sum_pos_ranks = float(np.sum(inv_ranks[pos_mask]))
    u_stat = sum_pos_ranks - (n_pos * (n_pos + 1) / 2.0)
    return float(u_stat / (n_pos * n_neg))


def evaluate_predictions(
    y_true: list[int] | np.ndarray,
    y_scores: list[float] | np.ndarray,
    *,
    dataset_name: str,
    is_cross_dataset: bool = False,
    threshold: float = 0.5,
    notes: str = "",
) -> EvaluationMetrics:
    """Evaluate predicted probabilities against independent ground-truth labels."""
    clean_name = (dataset_name or "").strip()
    if not clean_name:
        raise ValueError("dataset_name is required for independent evaluation provenance.")
    if not (0.0 <= threshold <= 1.0):
        raise ValueError("threshold must be between 0.0 and 1.0.")

    labels = np.asarray(y_true, dtype=np.int32).ravel()
    scores = np.asarray(y_scores, dtype=np.float64).ravel()

    if labels.size != scores.size:
        raise ValueError("y_true and y_scores must contain the same number of elements.")
    if labels.size < 2:
        raise ValueError("At least 2 independent test samples are required.")
    if not np.all(np.isin(labels, [0, 1])):
        raise ValueError("y_true must contain binary labels (0=real, 1=manipulated).")
    if not np.all(np.isfinite(scores)):
        raise ValueError("y_scores must contain only finite numeric values.")
    if np.any(scores < 0.0) or np.any(scores > 1.0):
        raise ValueError("y_scores must be probabilities in the range [0.0, 1.0].")

    pos_count = int(np.sum(labels == 1))
    neg_count = int(np.sum(labels == 0))
    if pos_count == 0 or neg_count == 0:
        raise ValueError("Evaluation dataset must include both real (0) and manipulated (1) samples.")

    preds = (scores >= threshold).astype(np.int32)
    tp = int(np.sum((preds == 1) & (labels == 1)))
    fp = int(np.sum((preds == 1) & (labels == 0)))
    tn = int(np.sum((preds == 0) & (labels == 0)))
    fn = int(np.sum((preds == 0) & (labels == 1)))

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2.0 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0
    roc_auc = _compute_roc_auc(labels, scores)

    return EvaluationMetrics(
        dataset_name=clean_name[:160],
        is_cross_dataset=bool(is_cross_dataset),
        sample_count=int(labels.size),
        positive_count=pos_count,
        negative_count=neg_count,
        threshold=round(float(threshold), 4),
        roc_auc=round(roc_auc, 4),
        precision=round(precision, 4),
        recall=round(recall, 4),
        f1_score=round(f1, 4),
        false_positive_rate=round(fpr, 4),
        false_negative_rate=round(fnr, 4),
        evaluated_at=datetime.now(timezone.utc).isoformat(),
        notes=notes[:400],
    )
