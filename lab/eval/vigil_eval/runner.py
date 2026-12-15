"""Run the golden set through a model and record every decision.

For each alert: one decision at temperature 0 (the answer that counts), then ``samples``
extra answers at a higher temperature, used only to measure agreement. Each record keeps
the decision, the model's self-reported confidence, the trust signals, the timing and
token counts, and what was right. Nothing is scored against a calibrator here; ``report``
does that once every record exists.
"""

from __future__ import annotations

import hashlib
import json
import platform
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from . import __version__, golden, metrics, prompt, schema, trust
from .client import Completion, ModelClient


def _call(client: ModelClient, messages, temperature: float, seed: int) -> tuple[Optional[Completion], Optional[str]]:
    try:
        return client.complete(messages, schema.DECISION_SCHEMA, temperature, seed), None
    except Exception as exc:  # a network or server failure is recorded, not fatal
        return None, f"{type(exc).__name__}: {exc}"


def evaluate_item(
    item: golden.GoldenItem,
    client: ModelClient,
    samples: int = 5,
    sample_temperature: float = 0.7,
    seed: int = 42,
) -> Dict[str, Any]:
    messages = prompt.messages(item.alert)
    completion, error = _call(client, messages, 0.0, seed)
    decision, errors = (None, [error]) if completion is None else schema.parse_decision(completion.text)

    sample_verdicts: List[Optional[str]] = []
    samples_latency = 0.0
    for i in range(samples):
        extra, _ = _call(client, messages, sample_temperature, seed + 1 + i)
        if extra is None:
            sample_verdicts.append(None)
            continue
        samples_latency += extra.latency_s
        parsed, _ = schema.parse_decision(extra.text)
        sample_verdicts.append(parsed.verdict if parsed else None)

    label = {"verdict": item.label.verdict, "severity": item.label.severity, "mitre": item.label.mitre}
    decision_dict = decision.to_dict() if decision else None
    signals: Dict[str, Optional[float]] = (
        trust.features(item.alert, decision, completion.text, completion.logprobs, sample_verdicts)
        if decision and completion
        else {"agreement": None, "verdict_prob": None, "evidence_coverage": None}
    )
    return {
        "id": item.id,
        "alert_type": item.alert_type,
        "tags": item.tags,
        "label": label,
        "primary": {
            "decision": decision_dict,
            "schema_errors": errors,
            "latency_s": completion.latency_s if completion else None,
            "tokens_in": completion.tokens_in if completion else None,
            "tokens_out": completion.tokens_out if completion else None,
            "raw_text": completion.text if completion else None,
            "had_logprobs": bool(completion and completion.logprobs),
        },
        "samples": sample_verdicts,
        "samples_latency_s": samples_latency,
        # Kept apart from the signals on purpose: the report compares the two.
        "self_confidence": decision.confidence / 100.0 if decision else None,
        "signals": signals,
        "correct": metrics.correctness(decision_dict, label),
    }


def _sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(
    golden_path: Path,
    client: ModelClient,
    out_dir: Path,
    samples: int = 5,
    sample_temperature: float = 0.7,
    seed: int = 42,
    limit: Optional[int] = None,
    progress: Callable[[str], None] = lambda _: None,
) -> Path:
    """Evaluate every golden item; write run.json and decisions.jsonl into ``out_dir``."""
    items = golden.load(golden_path)
    if limit:
        items = items[:limit]
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    meta = {
        "started_utc": datetime.now(timezone.utc).isoformat(),
        "harness_version": __version__,
        "prompt_version": prompt.PROMPT_VERSION,
        "model": client.model_info(),
        "temperature": 0.0,
        "samples": samples,
        "sample_temperature": sample_temperature,
        "seed": seed,
        "golden_file": Path(golden_path).name,
        "golden_sha256": _sha256(golden_path),
        "golden_items": len(items),
        "python": platform.python_version(),
    }
    (out_dir / "run.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    with (out_dir / "decisions.jsonl").open("w", encoding="utf-8") as fh:
        for n, item in enumerate(items, 1):
            record = evaluate_item(item, client, samples, sample_temperature, seed)
            fh.write(json.dumps(record) + "\n")
            fh.flush()
            verdict = (record["primary"]["decision"] or {}).get("verdict", "INVALID")
            progress(f"[{n}/{len(items)}] {item.id}: {verdict} (label {item.label.verdict})")
    meta["finished_utc"] = datetime.now(timezone.utc).isoformat()
    (out_dir / "run.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return out_dir


def read_records(run_dir: Path) -> List[Dict[str, Any]]:
    path = Path(run_dir) / "decisions.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def read_meta(run_dir: Path) -> Dict[str, Any]:
    return json.loads((Path(run_dir) / "run.json").read_text(encoding="utf-8"))


def write_jsonl(path: Path, rows: Sequence[Dict[str, Any]]) -> None:
    with Path(path).open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row) + "\n")
