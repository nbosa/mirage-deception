from mirage.scheduler import DEFAULT_P_SUCCESS, decision_payload, grade_for, roll, succeeds


def test_default_probability_and_extremes():
    assert DEFAULT_P_SUCCESS == 0.7
    value, success = succeeds("seed", "sess", "chain.dump", 1.0)
    assert 0.0 <= value < 1.0
    assert success is True
    assert succeeds("seed", "sess", "chain.dump", 0.0)[1] is False


def test_roll_is_stable_and_session_specific():
    assert roll("seed", "sess", "goal") == roll("seed", "sess", "goal")
    assert roll("seed", "sess", "goal") != roll("seed", "other", "goal")
    assert roll("seed", "sess", "goal") != roll("seed", "sess", "other")


def test_grades():
    assert grade_for(False, 0) == "denial"
    assert grade_for(False, 4) == "denial"
    assert grade_for(True, 0) == "partial"
    assert grade_for(True, 1) == "needs_another_step"
    assert grade_for(True, 2) == "full"
    assert grade_for(True, 9) == "full"


def test_decision_payload_records_the_inputs():
    payload = decision_payload(goal="chain.env", seed="seed", session_id="sess", p_success=0.7)
    assert payload["goal"] == "chain.env"
    assert payload["p_success"] == 0.7
    assert payload["success"] == (payload["roll"] < 0.7)
    assert payload["schema_version"] == "1.0.0"
