"""The committed asciicast is a live self-play session, not a handwritten script."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _recorder():
    spec = importlib.util.spec_from_file_location("record_cast", ROOT / "scripts" / "record_cast.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_committed_cast_matches_a_live_rerecording():
    recorder = _recorder()
    text, facts = recorder.record()
    committed = (ROOT / "docs" / "selfplay.cast").read_text(encoding="utf-8")
    assert text == committed
    header = json.loads(committed.splitlines()[0])
    assert header["version"] == 2
    assert header["width"] == recorder.WIDTH
    assert "mlops-gateway" in text
    assert "sk-int-" in text
    assert "10.8.0.5" in text
    assert "Nmap scan report" in text
    assert "mr-hop-" in text
    assert "gpu-train-01" in text
    assert "mlflow" in text
    assert facts["email"] in text
    assert facts["email"].endswith(".canary.invalid")
    gif = recorder.render_gif(text)
    assert gif == (ROOT / "docs" / "selfplay.gif").read_bytes()
    assert gif.startswith(b"GIF89a")
