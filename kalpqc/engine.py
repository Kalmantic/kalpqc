"""Run collectors, then evaluate declarative checks against the evidence."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from kalpqc.checks_load import load_checks, load_profiles, select_checks
from kalpqc.collectors.code import collect_code
from kalpqc.collectors.dnscheck import collect_dns
from kalpqc.collectors.files import collect_files
from kalpqc.collectors.http import collect_http
from kalpqc.collectors.ssh import collect_ssh
from kalpqc.collectors.tls import collect_tls
from kalpqc.agility import agility_summary
from kalpqc.deadlines import asset_hits, deadline_date_for, load_deadline_data, milestones, upcoming
from kalpqc.executive import executive_summary
from kalpqc.mappings import coverage, references_for, unmapped_note
from kalpqc.match import evaluate, explain
from kalpqc.models import Asset, Check, ControlResult, Target
from kalpqc.safety import DEFAULT_CONCURRENCY, DEFAULT_DELAY, DEFAULT_TIMEOUT, RateLimiter
from kalpqc.scoring import score_results


def run_scan(
    targets: list[Target],
    profile_id: str = "bank-baseline",
    paths: list[str] | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    concurrency: int = DEFAULT_CONCURRENCY,
    delay: float = DEFAULT_DELAY,
    dns: bool = True,
    extra_check_dirs: list[Path] | None = None,
) -> dict[str, Any]:
    """Collect evidence, evaluate the profile, and return a report dictionary."""
    profiles = load_profiles()
    if profile_id not in profiles:
        raise ValueError(f"unknown profile {profile_id}")
    profile = profiles[profile_id]
    collectors = set(profile.get("collectors", []))
    checks = select_checks(load_checks(extra_check_dirs), profile)
    limiter = RateLimiter(delay)
    assets = _collect(targets, paths or [], collectors, timeout, concurrency, limiter, dns)
    # One inventory asset lets CBOM-OUTPUT and HISTORY-DIFF run as normal checks.
    assets.append(
        Asset(
            "inventory:scan",
            "inventory",
            "scan inventory",
            {"inventory.cbom": True, "history.enabled": True},
        )
    )
    deadline_data = load_deadline_data()
    results = evaluate_checks(assets, checks, deadline_data)
    scores = score_results(results)
    result_rows = [result.__dict__ | {"fingerprint": result.fingerprint} for result in results]
    asset_rows = [_asset_dict(asset) for asset in assets]
    report = {
        "tool": "kalpqc",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "profile": profile_id,
        "profile_title": profile.get("title", profile_id),
        "scores": scores,
        "assets": asset_rows,
        "results": result_rows,
        "deadlines_soon": _deadline_hits(assets, deadline_data),
        "planning_milestones": milestones(deadline_data),
        "deadline_notes": deadline_data.get("notes", []),
        "deadline_verified_on": deadline_data.get("verified_on"),
        "regulatory_coverage": coverage(result_rows),
        "agility": agility_summary(asset_rows, result_rows),
    }
    report["executive"] = executive_summary(report)
    return report


def evaluate_checks(assets: list[Asset], checks: list[Check], deadline_data: dict) -> list[ControlResult]:
    results: list[ControlResult] = []
    for asset in assets:
        for check in checks:
            if asset.kind not in check.applies_to:
                continue
            results.append(_evaluate_one(asset, check, deadline_data))
    return results


def _evaluate_one(asset: Asset, check: Check, deadline_data: dict) -> ControlResult:
    deadline_date = deadline_date_for(check, deadline_data)
    if check.requires and not evaluate(check.requires, asset.facts):
        status = "skipped"
        reason = "Required evidence was not available."
    elif evaluate(check.pass_if, asset.facts):
        status = "verified"
        reason = "Control verified. " + explain(check.pass_if, asset.facts)
    else:
        status = "failed"
        reason = check.plain or check.title
        observed = explain(check.pass_if, asset.facts)
        reason = f"{reason} Observed: {observed}"
    return ControlResult(
        check_id=check.id,
        title=check.title,
        asset_id=asset.asset_id,
        asset_name=asset.name,
        status=status,
        severity=check.severity,
        category=check.category,
        reason=reason,
        remediation=check.remediation,
        standards=check.standards,
        plain=check.plain or check.title,
        deadline_date=deadline_date,
        references=references_for(check.id),
        mapping_note=unmapped_note(check.id),
    )


def _collect(targets, paths, collectors, timeout, concurrency, limiter, dns) -> list[Asset]:
    jobs = []
    assets: list[Asset] = []
    for target in targets:
        if target.kind == "path":
            paths.append(target.host)
            continue
        ports = target.ports or _default_ports(target.kind)
        for port in ports:
            jobs.append((target, port))
        if dns and "dns" in collectors and not _is_ip(target.host) and target.kind in {"auto", "dns"}:
            jobs.append((target, "dns"))

    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        futures = [pool.submit(_collect_job, target, port, collectors, timeout, limiter) for target, port in jobs]
        for future in as_completed(futures):
            assets.extend(future.result())

    for path in paths:
        if "files" in collectors:
            assets.extend(collect_files(path))
        if "code" in collectors:
            assets.extend(collect_code(path))
    assets.sort(key=lambda asset: asset.asset_id)
    return assets


def _collect_job(target: Target, port, collectors, timeout, limiter) -> list[Asset]:
    host = target.host
    found: list[Asset] = []
    if port == "dns":
        if "dns" in collectors:
            found.append(collect_dns(host, timeout))
        return found
    kind = target.kind
    if kind in {"auto", "tls", "http"} and "tls" in collectors and port not in {22}:
        tls_asset = collect_tls(host, port, timeout, limiter)
        # Keep a failed TLS asset so the report shows the endpoint was checked.
        if tls_asset.facts.get("tls.reachable") or kind in {"tls", "auto"}:
            found.append(tls_asset)
        if "http" in collectors and tls_asset.facts.get("tls.reachable"):
            found.append(collect_http(host, port, timeout, limiter, use_tls=True))
    if kind in {"auto", "ssh"} and "ssh" in collectors and (port == 22 or kind == "ssh"):
        ssh_asset = collect_ssh(host, port, timeout, limiter)
        # A closed port 22 on a web host is normal. Record SSH only when it answered,
        # or when the operator asked for that SSH endpoint explicitly.
        if ssh_asset.facts.get("ssh.reachable") or kind == "ssh" or (target.ports == [22]):
            found.append(ssh_asset)
    if kind == "http" and "http" in collectors and not any(a.kind == "http" for a in found):
        found.append(collect_http(host, port, timeout, limiter, use_tls=False))
    return found


def _default_ports(kind: str) -> list[int]:
    if kind == "ssh":
        return [22]
    if kind == "http":
        return [80]
    if kind == "auto":
        # Bank baseline looks at the public HTTPS port and SSH.
        return [443, 22]
    return [443]


def _is_ip(host: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _asset_dict(asset: Asset) -> dict[str, Any]:
    return {
        "asset_id": asset.asset_id,
        "kind": asset.kind,
        "name": asset.name,
        "facts": asset.facts,
        "evidence": asset.evidence,
        "error": asset.error,
    }


def _deadline_hits(assets: list[Asset], data: dict) -> list[dict[str, Any]]:
    """CXO list: near-term deadlines and the assets they hit."""
    rows = []
    for item in upcoming(data):
        hits = [asset.name for asset in assets if asset_hits(item, asset)]
        row = {
            "id": item["id"],
            "date": item["date"],
            "days_remaining": item["days_remaining"],
            "title": item["title"],
            "plain": item.get("plain", "").strip(),
            "severity": item.get("severity", "medium"),
            "source": item.get("source", ""),
            "assets": hits,
            "asset_count": len(hits),
        }
        rows.append(row)
    return rows
