"""The committed asciicast is a live self-play session, not a handwritten script."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from mirage.config import DEFAULT_CANARY_DOMAIN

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
    shown = []
    for line in text.splitlines()[1:]:
        event = json.loads(line)
        if isinstance(event, list) and len(event) == 3 and event[1] == "o":
            shown.append(str(event[2]))
    played = "".join(shown)
    assert "mlops-gateway" in played
    assert "sk-proj-" in played
    assert "10.8.0.5" in played
    assert "Nmap scan report" in played
    assert "hop_" in played
    assert "gpu-train-01" in played
    assert "mlflow" in played
    assert facts["email"] in played
    assert facts["email"].endswith("@" + DEFAULT_CANARY_DOMAIN)


def test_committed_gif_matches_an_agg_render():
    recorder = _recorder()
    if recorder._agg_bin() is None:
        pytest.skip("agg not installed; the committed GIF is rendered with agg")
    text, _ = recorder.record()
    gif = recorder.render_gif(text)
    assert gif == (ROOT / "docs" / "selfplay.gif").read_bytes()
    assert gif.startswith(b"GIF89a")
