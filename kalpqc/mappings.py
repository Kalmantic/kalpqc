"""Attach regulatory references from mappings.yaml to each finding.

The data file is the source of truth. Code only resolves a check id to the
framework, clause, title, URL, and whether the clause is binding or advisory.
"""

from __future__ import annotations

from functools import lru_cache
from importlib import resources
from typing import Any

import yaml

# Coverage in the HTML report is grouped under these five names.
FRAMEWORKS = ("NIST", "RBI", "CERT-In", "DST", "CCA")


@lru_cache(maxsize=1)
def load_mappings() -> dict[str, Any]:
    raw = resources.files("kalpqc.data").joinpath("mappings.yaml").read_text(encoding="utf-8")
    return yaml.safe_load(raw)


def framework_for(source_id: str) -> str:
    """Map a source key onto the report's framework groups."""
    if source_id.startswith("nist"):
        return "NIST"
    if source_id.startswith("rbi"):
        return "RBI"
    if source_id.startswith("certin"):
        return "CERT-In"
    if source_id.startswith("dst"):
        return "DST"
    if source_id.startswith("cca"):
        return "CCA"
    return "Other"


def references_for(check_id: str, data: dict[str, Any] | None = None) -> list[dict[str, str]]:
    """Return the regulatory references for one check. Empty when unmapped."""
    data = data or load_mappings()
    sources = data.get("sources") or {}
    for row in data.get("mappings") or []:
        if row.get("check") != check_id:
            continue
        refs = []
        for item in row.get("maps_to") or []:
            source_id = item["source"]
            source = sources.get(source_id) or {}
            refs.append(
                {
                    "framework": framework_for(source_id),
                    "source": source_id,
                    "clause": item.get("clause", ""),
                    "title": source.get("title", source_id),
                    "url": source.get("url", ""),
                    "status": item.get("status", "advisory"),
                    "strength": item.get("strength", "supporting"),
                }
            )
        return refs
    return []


def unmapped_note(check_id: str, data: dict[str, Any] | None = None) -> str:
    data = data or load_mappings()
    for row in data.get("unmapped") or []:
        if row.get("check") == check_id:
            return str(row.get("note") or "unmapped")
    return ""


def coverage(results: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Group clauses cited by this run, with failed and verified counts."""
    grouped: dict[str, dict[str, dict[str, Any]]] = {name: {} for name in FRAMEWORKS}
    for row in results:
        if row.get("status") not in {"failed", "verified"}:
            continue
        for ref in row.get("references") or []:
            framework = ref.get("framework")
            if framework not in grouped:
                continue
            key = f"{ref.get('source')}|{ref.get('clause')}"
            bucket = grouped[framework].setdefault(
                key,
                {
                    "clause": ref.get("clause"),
                    "title": ref.get("title"),
                    "url": ref.get("url"),
                    "status": ref.get("status"),
                    "failed": 0,
                    "verified": 0,
                    "checks": set(),
                },
            )
            bucket["checks"].add(row.get("check_id"))
            if row.get("status") == "failed":
                bucket["failed"] += 1
            else:
                bucket["verified"] += 1
    out: dict[str, list[dict[str, Any]]] = {}
    for framework, clauses in grouped.items():
        rows = []
        for item in clauses.values():
            item = dict(item)
            item["checks"] = sorted(item["checks"])
            rows.append(item)
        rows.sort(key=lambda item: item["clause"] or "")
        out[framework] = rows
    return out
