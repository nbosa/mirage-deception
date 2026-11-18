from mirage.selfplay import run


def test_selfplay_harness(tmp_path):
    names = run(tmp_path)
    assert "env-repeat" in names
    assert "key-attribute-lure" in names
    assert "scheduler-stable" in names
    assert "canary-transition" in names
    assert "cross-process-env" in names
    assert len(names) >= 60
