"""One seeded decision per (session, goal), then an effort gate on top of it.

The coin flip is stored. Later requests do not re-roll it. The grade shown the
first time a goal is served is also stored with the artifact, so effort gained
afterwards changes the next path, not a path the client has already seen.
"""

from __future__ import annotations

from mirage.seeding import unit_interval
from mirage.types import SCHEMA_VERSION, Grade

DEFAULT_P_SUCCESS = 0.7


def roll(seed: str, session_id: str, goal: str) -> float:
    return unit_interval(seed, session_id, goal, "reward")


def succeeds(seed: str, session_id: str, goal: str, p_success: float) -> tuple[float, bool]:
    if not 0.0 <= p_success <= 1.0:
        raise ValueError("p_success must be between 0 and 1")
    value = roll(seed, session_id, goal)
    return value, value < p_success


def grade_for(success: bool, effort: int) -> Grade:
    """Map a stored success bit and an effort count to a grade.

    effort 0 is a breadcrumb, 1 asks for another step, 2 or more is the full
    synthetic object. A failed roll is a plausible denial at every effort.
    """

    if effort < 0:
        raise ValueError("effort must be >= 0")
    if not success:
        return "denial"
    if effort <= 0:
        return "partial"
    if effort == 1:
        return "needs_another_step"
    return "full"


def decision_payload(
    *,
    goal: str,
    seed: str,
    session_id: str,
    p_success: float,
) -> dict[str, object]:
    value, success = succeeds(seed, session_id, goal, p_success)
    return {
        "schema_version": SCHEMA_VERSION,
        "goal": goal,
        "roll": value,
        "p_success": p_success,
        "success": success,
    }
