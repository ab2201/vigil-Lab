import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import vigil_detect  # noqa: E402,F401  (puts the repo root and lab/eval on sys.path)
