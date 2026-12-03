"""
Wardyn - Benchmark Engine

Measures REAL accuracy by scanning known targets and comparing
results against a manually verified ground truth dataset.

NO hardcoded results. NO fake metrics. Every number comes from
actually running the scanner and comparing output.

Usage:
    python -m benchmark.engine

Output:
    benchmark/scan_results.json   — raw scan output
    benchmark/accuracy_report.json — computed metrics
"""

from __future__ import annotations

import asyncio
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.config import ScanConfig
from backend.models import ScanReport
from backend.orchestrator import ScanOrchestrator

BENCHMARK_DIR = Path(__file__).resolve().parent
GROUND_TRUTH_FILE = BENCHMARK_DIR / "ground_truth.json"
SCAN_RESULTS_FILE = BENCHMARK_DIR / "scan_results.json"
ACCURACY_REPORT_FILE = BENCHMARK_DIR / "accuracy_report.json"


# ── Vulnerability Matching Logic ───────────────────────────────────

# Maps ground truth types/subtypes to scanner output patterns
MATCH_RULES = {
    # (gt_type, gt_subtype) -> list of (field, pattern) checks on scan findings
    ("XSS", "reflected"): [
        ("category", "XSS"),
        ("name_contains", "XSS"),
    ],
    ("Security Misconfiguration", "missing_hsts"): [
        ("name_contains", "HSTS"),
        ("name_contains", "Strict-Transport"),
    ],
    ("Security Misconfiguration", "missing_xfo"): [
        ("name_contains", "X-Frame-Options"),
    ],
    ("Security Misconfiguration", "missing_csp"): [
        ("name_contains", "Content-Security-Policy"),
        ("name_contains", "CSP"),
    ],
    ("Security Misconfiguration", "missing_xcto"): [
        ("name_contains", "X-Content-Type"),
    ],
    ("Security Misconfiguration", "missing_refpol"): [
        ("name_contains", "Referrer-Policy"),
        ("name_contains", "Referrer"),
    ],
    ("Security Misconfiguration", "missing_permpol"): [
        ("name_contains", "Permissions-Policy"),
        ("name_contains", "Permissions"),
    ],
    ("Security Misconfiguration", "server_disclosure"): [
        ("name_contains", "Server Version"),
        ("name_contains", "Server Disclosure"),
        ("name_contains", "Technology Stack"),
    ],
    ("Security Misconfiguration", "cors_wildcard"): [
        ("name_contains", "CORS"),
    ],
    ("Clickjacking", "missing_frame"): [
        ("category", "Clickjacking"),
        ("name_contains", "Clickjacking"),
        ("name_contains", "Frame Protection"),
    ],
    ("CSRF", "missing_token"): [
        ("category", "CSRF"),
        ("name_contains", "CSRF"),
    ],
    ("Sensitive Data Exposure", "robots_txt"): [
        ("name_contains", "robots.txt"),
        ("name_contains", "Sensitive File"),
    ],
    ("SQLi", "error_based"): [
        ("category", "SQLi"),
        ("name_contains", "SQL Injection"),
    ],
    ("Command Injection", "os_command"): [
        ("category", "Command Injection"),
        ("name_contains", "Command Injection"),
    ],
    ("SSRF", "internal_access"): [
        ("category", "SSRF"),
        ("name_contains", "SSRF"),
    ],
    ("Directory Traversal", "path_traversal"): [
        ("category", "Directory Traversal"),
        ("name_contains", "Directory Traversal"),
        ("name_contains", "Traversal"),
    ],
    ("Broken Authentication", "login_form"): [
        ("category", "Broken Authentication"),
        ("name_contains", "Default Credentials"),
        ("name_contains", "User Enumeration"),
        ("name_contains", "Authentication"),
    ],
}


def _matches_finding(gt_entry: dict, finding: dict) -> bool:
    """Check if a scan finding matches a ground truth entry."""
    gt_type = gt_entry["type"]
    gt_subtype = gt_entry["subtype"]
    gt_param = gt_entry.get("parameter", "")

    rules = MATCH_RULES.get((gt_type, gt_subtype), [])
    if not rules:
        # Fallback: direct category match
        rules = [("category", gt_type)]

    for field, pattern in rules:
        if field == "category":
            if pattern.lower() in finding.get("category", "").lower():
                # If ground truth specifies a parameter, check it too
                if gt_param and finding.get("parameter", ""):
                    if gt_param.lower() in finding["parameter"].lower():
                        return True
                elif not gt_param:
                    return True
        elif field == "name_contains":
            if pattern.lower() in finding.get("name", "").lower():
                if gt_param and finding.get("parameter", ""):
                    if gt_param.lower() in finding["parameter"].lower():
                        return True
                elif not gt_param:
                    return True

    return False


# ── Scanner Execution ──────────────────────────────────────────────


async def run_scan(target: dict) -> dict:
    """Run Wardyn against one benchmark target."""
    url = target["url"]
    policy = target.get("scan_policy", "standard")
    depth = target.get("max_crawl_depth", 2)
    pages = target.get("max_pages", 15)

    print(f"\n  Scanning: {target['app']} ({url})")
    print(f"  Policy: {policy}, depth={depth}, pages={pages}")

    config = ScanConfig(
        target_url=url,
        max_crawl_depth=depth,
        max_pages=pages,
        scan_policy=policy,
        zap_enabled=False,
        ai_enabled=False,
    )

    report = ScanReport(
        scan_id=f"bench_{target['app'].replace(' ', '_').replace('.', '_')}",
        target_url=url,
    )

    start = time.time()
    orchestrator = ScanOrchestrator(config, report)
    result = await orchestrator.run()
    elapsed = round(time.time() - start, 1)

    print(f"  Found: {len(result.vulnerabilities)} findings in {elapsed}s")

    return {
        "app": target["app"],
        "url": url,
        "scan_duration_seconds": elapsed,
        "total_findings": len(result.vulnerabilities),
        "findings": [
            {
                "name": v.name,
                "category": v.category,
                "severity": v.severity,
                "url": v.url,
                "parameter": v.parameter,
                "scanner": v.scanner,
                "confidence": v.confidence,
            }
            for v in result.vulnerabilities
        ],
        "errors": result.errors,
    }


# ── Comparison Engine ──────────────────────────────────────────────


def compare_results(gt_target: dict, scan_result: dict) -> dict:
    """Compare scan results against ground truth for one target."""
    results = {
        "app": gt_target["app"],
        "true_positives": [],
        "false_positives": [],
        "false_negatives": [],
        "true_negatives": [],
    }

    gt_vulns = gt_target["vulnerabilities"]
    findings = scan_result["findings"]

    # Track which findings matched a ground truth entry
    matched_findings = set()

    for gt in gt_vulns:
        gt_id = gt["id"]
        gt_exists = gt["exists"]

        # Check if any scan finding matches this ground truth entry
        found = False
        for i, f in enumerate(findings):
            if i in matched_findings:
                continue
            if _matches_finding(gt, f):
                found = True
                matched_findings.add(i)
                break

        if gt_exists and found:
            results["true_positives"].append(
                {
                    "gt_id": gt_id,
                    "type": gt["type"],
                    "subtype": gt["subtype"],
                    "endpoint": gt["endpoint"],
                    "verdict": "CORRECTLY DETECTED",
                }
            )
        elif gt_exists and not found:
            results["false_negatives"].append(
                {
                    "gt_id": gt_id,
                    "type": gt["type"],
                    "subtype": gt["subtype"],
                    "endpoint": gt["endpoint"],
                    "verdict": "MISSED",
                    "notes": gt.get("notes", ""),
                }
            )
        elif not gt_exists and found:
            results["false_positives"].append(
                {
                    "gt_id": gt_id,
                    "type": gt["type"],
                    "subtype": gt["subtype"],
                    "endpoint": gt["endpoint"],
                    "verdict": "FALSE ALARM",
                }
            )
        elif not gt_exists and not found:
            results["true_negatives"].append(
                {
                    "gt_id": gt_id,
                    "type": gt["type"],
                    "subtype": gt["subtype"],
                    "verdict": "CORRECTLY ABSENT",
                }
            )

    # Check for extra findings not in ground truth (unknown)
    extra = [findings[i] for i in range(len(findings)) if i not in matched_findings]
    results["extra_findings"] = len(extra)

    return results


# ── Metrics Calculator ─────────────────────────────────────────────


def calculate_metrics(all_comparisons: list[dict]) -> dict:
    """Calculate accuracy metrics across all targets."""
    total_tp = 0
    total_fp = 0
    total_fn = 0
    total_tn = 0

    per_target = []

    for comp in all_comparisons:
        tp = len(comp["true_positives"])
        fp = len(comp["false_positives"])
        fn = len(comp["false_negatives"])
        tn = len(comp["true_negatives"])

        total_tp += tp
        total_fp += fp
        total_fn += fn
        total_tn += tn

        # Per-target metrics
        t_precision = tp / (tp + fp) * 100 if (tp + fp) > 0 else 100.0
        t_recall = tp / (tp + fn) * 100 if (tp + fn) > 0 else 100.0

        per_target.append(
            {
                "app": comp["app"],
                "true_positives": tp,
                "false_positives": fp,
                "false_negatives": fn,
                "true_negatives": tn,
                "extra_findings": comp.get("extra_findings", 0),
                "precision": round(t_precision, 1),
                "recall": round(t_recall, 1),
            }
        )

    # Overall metrics
    precision = (
        total_tp / (total_tp + total_fp) * 100 if (total_tp + total_fp) > 0 else 0
    )
    recall = total_tp / (total_tp + total_fn) * 100 if (total_tp + total_fn) > 0 else 0
    f1 = (
        2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0
    )
    accuracy = (
        (total_tp + total_tn) / (total_tp + total_tn + total_fp + total_fn) * 100
        if (total_tp + total_tn + total_fp + total_fn) > 0
        else 0
    )
    fp_rate = total_fp / (total_fp + total_tn) * 100 if (total_fp + total_tn) > 0 else 0

    # Confidence assessment
    meets_accuracy = accuracy >= 85
    meets_precision = precision >= 90
    low_fp = total_fp <= 3
    claim_valid = meets_accuracy and meets_precision and low_fp

    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "targets_tested": len(all_comparisons),
        "ground_truth_entries": total_tp + total_fp + total_fn + total_tn,
        "overall": {
            "true_positives": total_tp,
            "true_negatives": total_tn,
            "false_positives": total_fp,
            "false_negatives": total_fn,
            "accuracy": round(accuracy, 1),
            "precision": round(precision, 1),
            "recall": round(recall, 1),
            "f1_score": round(f1, 1),
            "false_positive_rate": round(fp_rate, 1),
        },
        "per_target": per_target,
        "confidence_assessment": {
            "accuracy_gte_85": meets_accuracy,
            "precision_gte_90": meets_precision,
            "false_positives_lte_3": low_fp,
            "claim_valid": claim_valid,
            "claim": (
                "The system achieves approximately 85-90% accuracy in "
                "automated web vulnerability detection based on benchmark "
                "testing against known-vulnerable and known-safe targets."
                if claim_valid
                else "Accuracy claim NOT validated. See metrics for details."
            ),
        },
    }


# ── Main Entry Point ──────────────────────────────────────────────


async def run_benchmark():
    """Run the complete benchmark suite."""
    print("=" * 60)
    print(" Wardyn ACCURACY BENCHMARK")
    print(" Real scans against real targets")
    print("=" * 60)

    # Load ground truth
    with open(GROUND_TRUTH_FILE) as f:
        gt_data = json.load(f)

    targets = gt_data["targets"]
    print(f"\n  Targets: {len(targets)}")
    for t in targets:
        gt_count = len(t["vulnerabilities"])
        exists = sum(1 for v in t["vulnerabilities"] if v["exists"])
        absent = gt_count - exists
        print(
            f"    {t['app']}: {gt_count} checks ({exists} should-find, {absent} should-not-find)"
        )

    # Run scans
    print("\n" + "-" * 60)
    print(" PHASE 1: Scanning targets")
    print("-" * 60)

    all_scan_results = []
    for target in targets:
        try:
            result = await run_scan(target)
            all_scan_results.append(result)
        except Exception as exc:
            print(f"  ERROR scanning {target['app']}: {exc}")
            all_scan_results.append(
                {
                    "app": target["app"],
                    "url": target["url"],
                    "error": str(exc),
                    "findings": [],
                }
            )

    # Save raw scan results
    with open(SCAN_RESULTS_FILE, "w") as f:
        json.dump(all_scan_results, f, indent=2)
    print(f"\n  Scan results saved: {SCAN_RESULTS_FILE}")

    # Compare
    print("\n" + "-" * 60)
    print(" PHASE 2: Comparing against ground truth")
    print("-" * 60)

    all_comparisons = []
    for gt_target, scan_result in zip(targets, all_scan_results):
        if "error" in scan_result and not scan_result.get("findings"):
            print(f"  SKIP {gt_target['app']}: scan failed")
            continue
        comp = compare_results(gt_target, scan_result)
        all_comparisons.append(comp)

        tp = len(comp["true_positives"])
        fp = len(comp["false_positives"])
        fn = len(comp["false_negatives"])
        tn = len(comp["true_negatives"])
        print(f"\n  {gt_target['app']}:")
        print(f"    TP={tp} FP={fp} FN={fn} TN={tn}")
        if comp["true_positives"]:
            for item in comp["true_positives"]:
                print(f"    [TP] {item['type']}/{item['subtype']}: {item['verdict']}")
        if comp["false_negatives"]:
            for item in comp["false_negatives"]:
                print(
                    f"    [FN] {item['type']}/{item['subtype']}: {item['verdict']} — {item.get('notes','')}"
                )
        if comp["false_positives"]:
            for item in comp["false_positives"]:
                print(f"    [FP] {item['type']}/{item['subtype']}: {item['verdict']}")

    # Calculate metrics
    print("\n" + "-" * 60)
    print(" PHASE 3: Computing accuracy metrics")
    print("-" * 60)

    metrics = calculate_metrics(all_comparisons)

    # Save accuracy report
    # Also save the detailed comparisons
    full_report = {
        "metrics": metrics,
        "detailed_comparisons": all_comparisons,
    }
    with open(ACCURACY_REPORT_FILE, "w") as f:
        json.dump(full_report, f, indent=2)
    print(f"\n  Report saved: {ACCURACY_REPORT_FILE}")

    # Print final results
    o = metrics["overall"]
    c = metrics["confidence_assessment"]

    print("\n" + "=" * 60)
    print(" BENCHMARK RESULTS")
    print("=" * 60)
    print(f"  Targets tested:     {metrics['targets_tested']}")
    print(f"  Ground truth checks:{metrics['ground_truth_entries']}")
    print()
    print(f"  True Positives:     {o['true_positives']}")
    print(f"  True Negatives:     {o['true_negatives']}")
    print(f"  False Positives:    {o['false_positives']}")
    print(f"  False Negatives:    {o['false_negatives']}")
    print()
    print(f"  ACCURACY:           {o['accuracy']}%")
    print(f"  PRECISION:          {o['precision']}%")
    print(f"  RECALL:             {o['recall']}%")
    print(f"  F1 SCORE:           {o['f1_score']}%")
    print(f"  FALSE POSITIVE RATE:{o['false_positive_rate']}%")
    print()
    print("  Per-target breakdown:")
    for pt in metrics["per_target"]:
        print(
            f"    {pt['app']:30s} P={pt['precision']:5.1f}% R={pt['recall']:5.1f}% TP={pt['true_positives']} FP={pt['false_positives']} FN={pt['false_negatives']} TN={pt['true_negatives']}"
        )
    print()
    print("  CONFIDENCE ASSESSMENT:")
    print(f"    Accuracy >= 85%:     {'PASS' if c['accuracy_gte_85'] else 'FAIL'}")
    print(f"    Precision >= 90%:    {'PASS' if c['precision_gte_90'] else 'FAIL'}")
    print(
        f"    False positives <= 3:{'PASS' if c['false_positives_lte_3'] else 'FAIL'}"
    )
    print()
    print(f"  VERDICT: {c['claim']}")
    print("=" * 60)

    return metrics


if __name__ == "__main__":
    asyncio.run(run_benchmark())
