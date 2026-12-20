"""Evaluate declarative pass/fail conditions against asset facts.

Check authors write YAML. This module is the only place that interprets it.
Supported keys: all, any, not, fact, equals, contains, contains_any,
contains_none, lt, lte, gt, gte, in, exists, truthy.
"""

from __future__ import annotations

from typing import Any


def evaluate(condition: dict[str, Any] | None, facts: dict[str, Any]) -> bool:
    """Return True when the condition holds. A missing condition is True."""
    if not condition:
        return True
    if "all" in condition:
        return all(evaluate(item, facts) for item in condition["all"])
    if "any" in condition:
        return any(evaluate(item, facts) for item in condition["any"])
    if "not" in condition:
        return not evaluate(condition["not"], facts)

    fact_name = condition.get("fact")
    if not fact_name:
        raise ValueError(f"condition needs a fact: {condition}")
    present = fact_name in facts and facts[fact_name] is not None
    value = facts.get(fact_name)

    if "exists" in condition:
        return present is bool(condition["exists"])
    if not present and "equals" not in condition:
        # Missing evidence cannot satisfy a positive test.
        return False
    if "truthy" in condition:
        return bool(value) is bool(condition["truthy"])
    if "equals" in condition:
        return value == condition["equals"]
    if "contains" in condition:
        return _contains(value, condition["contains"])
    if "contains_any" in condition:
        return any(_contains(value, item) for item in condition["contains_any"])
    if "contains_none" in condition:
        return not any(_contains(value, item) for item in condition["contains_none"])
    if "in" in condition:
        return value in condition["in"]
    if "lt" in condition:
        return value is not None and value < condition["lt"]
    if "lte" in condition:
        return value is not None and value <= condition["lte"]
    if "gt" in condition:
        return value is not None and value > condition["gt"]
    if "gte" in condition:
        return value is not None and value >= condition["gte"]
    raise ValueError(f"unsupported condition: {condition}")


def _contains(value: Any, item: Any) -> bool:
    """Membership that treats strings as exact values, not character lists."""
    if value is None:
        return False
    if isinstance(value, str):
        return value == item or str(item).lower() in value.lower()
    try:
        return item in value
    except TypeError:
        return False


def explain(condition: dict[str, Any] | None, facts: dict[str, Any]) -> str:
    """Short reason string for the report. Keeps the observed fact visible."""
    if not condition:
        return "No condition was defined."
    if "fact" in condition:
        name = condition["fact"]
        return f"{name}={facts.get(name)!r}"
    return "See the check condition and the asset facts."
