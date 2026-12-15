"""Turn the trust signals into a calibrated score, and measure how calibrated any score is.

The calibrated score is a small logistic regression, P(verdict is right | signals), fitted
on the golden set. Scores reported for the golden set itself are out-of-fold: each item is
scored by a model fitted without it (k-fold), so the report never grades the calibrator on
the answers it learned from.

Calibration is measured the same way for both the calibrated score and the model's
self-reported confidence: a reliability table (predicted against observed accuracy per
bin), expected calibration error (ECE) and Brier score. Lower is better for both.
"""

from __future__ import annotations

import json
import math
import random
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence

FEATURES = (
    "agreement",
    "agreement_missing",
    "verdict_prob",
    "verdict_prob_missing",
    "evidence_coverage",
)


def vector(signals: Dict[str, Optional[float]]) -> List[float]:
    """Fixed-order features; a missing signal is 0 with its own missing flag set."""
    agreement = signals.get("agreement")
    prob = signals.get("verdict_prob")
    coverage = signals.get("evidence_coverage")
    return [
        agreement if agreement is not None else 0.0,
        1.0 if agreement is None else 0.0,
        prob if prob is not None else 0.0,
        1.0 if prob is None else 0.0,
        coverage if coverage is not None else 0.0,
    ]


def _sigmoid(z: float) -> float:
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    e = math.exp(z)
    return e / (1.0 + e)


@dataclass
class Calibrator:
    weights: List[float] = field(default_factory=lambda: [0.0] * len(FEATURES))
    bias: float = 0.0
    trained_on: int = 0

    def score(self, signals: Dict[str, Optional[float]]) -> float:
        x = vector(signals)
        return _sigmoid(self.bias + sum(w * v for w, v in zip(self.weights, x)))

    def to_dict(self) -> Dict:
        return {
            "features": list(FEATURES),
            "weights": self.weights,
            "bias": self.bias,
            "trained_on": self.trained_on,
        }

    def save(self, path: Path) -> None:
        Path(path).write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> "Calibrator":
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        if list(raw["features"]) != list(FEATURES):
            raise ValueError("calibrator was fitted on different features")
        return cls(weights=list(raw["weights"]), bias=float(raw["bias"]), trained_on=int(raw["trained_on"]))


def fit(
    xs: Sequence[Sequence[float]],
    ys: Sequence[int],
    l2: float = 1.0,
    steps: int = 3000,
    rate: float = 0.5,
) -> Calibrator:
    """Logistic regression by full-batch gradient descent with an L2 penalty.

    The penalty keeps a small golden set from producing extreme weights. With a single
    class present there is nothing to separate: the score is that class's rate.
    """
    n = len(xs)
    if n == 0:
        return Calibrator()
    positives = sum(ys)
    if positives in (0, n):
        rate_seen = (positives + 0.5) / (n + 1.0)
        return Calibrator(bias=math.log(rate_seen / (1 - rate_seen)), trained_on=n)
    dims = len(xs[0])
    w = [0.0] * dims
    b = 0.0
    for _ in range(steps):
        grad_w = [0.0] * dims
        grad_b = 0.0
        for x, y in zip(xs, ys):
            err = _sigmoid(b + sum(wi * xi for wi, xi in zip(w, x))) - y
            grad_b += err
            for i in range(dims):
                grad_w[i] += err * x[i]
        for i in range(dims):
            w[i] -= rate * (grad_w[i] / n + l2 * w[i] / n)
        b -= rate * grad_b / n
    return Calibrator(weights=w, bias=b, trained_on=n)


def out_of_fold(
    signals: Sequence[Dict[str, Optional[float]]],
    correct: Sequence[int],
    folds: int = 5,
    seed: int = 7,
) -> List[float]:
    """Each item's calibrated score from a calibrator fitted on the other folds."""
    n = len(signals)
    if n < 2:
        return [fit([vector(s) for s in signals], correct).score(s) for s in signals]
    k = max(2, min(folds, n))
    order = list(range(n))
    random.Random(seed).shuffle(order)
    scores = [0.0] * n
    for fold in range(k):
        held = set(order[fold::k])
        train = [i for i in range(n) if i not in held]
        model = fit([vector(signals[i]) for i in train], [correct[i] for i in train])
        for i in held:
            scores[i] = model.score(signals[i])
    return scores


@dataclass
class Bin:
    low: float
    high: float
    count: int
    mean_predicted: Optional[float]
    accuracy: Optional[float]


@dataclass
class CalibrationReport:
    bins: List[Bin]
    ece: float
    brier: float
    mean_predicted: float
    accuracy: float
    n: int


def calibration(predicted: Sequence[float], correct: Sequence[int], bins: int = 10) -> CalibrationReport:
    """Reliability table, ECE and Brier score for probabilities in [0, 1]."""
    n = len(predicted)
    if n == 0:
        return CalibrationReport([], 0.0, 0.0, 0.0, 0.0, 0)
    table: List[Bin] = []
    ece = 0.0
    for b in range(bins):
        low, high = b / bins, (b + 1) / bins
        members = [
            i
            for i, p in enumerate(predicted)
            if (low <= p < high) or (b == bins - 1 and p == 1.0)
        ]
        if members:
            mean_p = sum(predicted[i] for i in members) / len(members)
            acc = sum(correct[i] for i in members) / len(members)
            ece += len(members) / n * abs(mean_p - acc)
            table.append(Bin(low, high, len(members), mean_p, acc))
        else:
            table.append(Bin(low, high, 0, None, None))
    brier = sum((p - y) ** 2 for p, y in zip(predicted, correct)) / n
    return CalibrationReport(
        bins=table,
        ece=ece,
        brier=brier,
        mean_predicted=sum(predicted) / n,
        accuracy=sum(correct) / n,
        n=n,
    )
