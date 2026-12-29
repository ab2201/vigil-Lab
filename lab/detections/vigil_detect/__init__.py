"""Detection-as-code for the Vigil lab: Sigma rules in git, converted to Wazuh XML,
tested in CI, drafted by an AI agent through pull requests, deployed shadow first.

This package is a thin layer over Vigil's own detection code: it calls Vigil's Sigma
linter (``core.detections.engineering.lint``), Vigil's Sigma replay
(``core.detections.replay``) and Vigil's Wazuh XML reader and linter
(``core.detections.wazuh_xml``, ``core.detections.lint``). Those need only PyYAML,
so CI installs nothing else. Model calls reuse the Phase 1 provider config
(``lab/eval/vigil_eval``).
"""

from __future__ import annotations

import sys
from pathlib import Path

__version__ = "0.1.0"

HERE = Path(__file__).resolve().parent
DETECTIONS = HERE.parent  # lab/detections
REPO = DETECTIONS.parent.parent  # the vigil-lab checkout
EVAL = REPO / "lab" / "eval"

# Vigil's core package and the Phase 1 harness are imported from the checkout.
for path in (REPO, EVAL):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))
