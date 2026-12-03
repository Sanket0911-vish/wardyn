"""Enterprise report generation tests."""

import json
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete

from backend import main as main_module
from backend.database.connection import async_session
from backend.database.crud import ScanCRUD
from backend.database.models import DBScan, DBUser
import backend.report.generator as generator_module
from backend.models import (
    AIAnalysis,
    RetestRecord,
    ScanReport,
    ScanStatus,
    SeveritySummary,
    Vulnerability,
)
from backend.report import content as C
from backend.report import registry as report_registry
from backend.report.generator import ReportGenerator
from backend.report.options import ReportOptions


def make_finding(vuln_id="v1", severity="high", **kwargs):
    defaults = dict(
        vuln_id=vuln_id,
        name=f"Finding {vuln_id}",
        category="XSS",
        severity=severity,
        url="https://example.com/search",
        parameter="q",
        payload="token=abcdefghijklmnop",
        evidence="Set-Cookie: session=abcdefghijklmnop",
        description="A reflected input issue. --- ATTACKER PERSPECTIVE --- Extra narrative.",
        impact="Session theft",
        recommendation="Encode output",
        scanner="xss",
        confidence="high",
    )
    defaults.update(kwargs)
    return Vulnerability(**defaults)


def make_report(findings=None, **kwargs):
    defaults = dict(
        scan_id="aabbccddeeff",
        target_url="https://example.com",
        status=ScanStatus.COMPLETED,
        user_id="owner",
        client_name="Acme Corp",
        application_name="Example App",
        severity_summary=SeveritySummary(high=1),
        vulnerabilities=findings if findings is not None else [],
    )
    defaults.update(kwargs)
    return ScanReport(**defaults)


def test_options_validation():
    opts = ReportOptions()
    with pytest.raises(Exception):
        ReportOptions(version="bad version")
    with pytest.raises(Exception):
        ReportOptions(template="unknown")
    with pytest.raises(Exception):
        ReportOptions(logo_data_url="https://example.com/logo.png")
    assert opts.options_fingerprint()
    assert ReportOptions(finding_ids=["a", "a", " ", "b"]).finding_ids == ["a", "b"]


def test_redaction_and_grounded_content():
    assert "[REDACTED]" in C.redact("Authorization: Bearer abcdefghijklmnop")
    assert "[REDACTED]" in C.redact("api_key: abcdefghijklmnop")
    assert C.available("") == C.NOT_RECORDED
    v = make_finding(cvss_score=0, cvss_vector="")
    assert C.cvss_display(v)[0] == C.REQUIRES_ASSESSMENT
    assert (
        "not confirmed" in C.root_cause(v).lower()
        or "insufficient evidence" in C.root_cause(v).lower()
    )


@pytest.mark.parametrize("count", [0, 1, 5])
def test_pdf_generation_counts(tmp_path, count):
    findings = [
        make_finding(f"v{i}", severity=["critical", "high", "low"][i % 3])
        for i in range(count)
    ]
    report = make_report(findings)
    gen = ReportGenerator(report, data_dir=tmp_path)
    path = Path(gen.generate_pdf())
    assert path.name == f"report_{report.scan_id}.pdf"
    assert path.stat().st_size > 2000
    assert path.read_bytes()[:4] == b"%PDF"


def test_large_dataset_and_long_description(tmp_path):
    findings = [
        make_finding(f"v{i}", description="Long data " * 400) for i in range(40)
    ]
    gen = ReportGenerator(make_report(findings), data_dir=tmp_path)
    path = Path(gen.generate_pdf())
    assert path.stat().st_size > 2000


def test_multiple_evidence_and_missing_evidence(tmp_path):
    present = tmp_path / "screen.png"
    present.write_bytes(b"fake-image")
    finding = make_finding(
        evidence=f"Request GET /search?q=x screenshot: {present}",
        raw_response_snippet="HTTP/1.1 200 OK",
        evidence_refs=[str(present), "EV-MISSING"],
        evidence_hashes=["hash-present", "hash-missing"],
    )
    gen = ReportGenerator(make_report([finding]), data_dir=tmp_path)
    items = gen._evidence[finding.vuln_id]
    assert len(items) == 3
    assert items[0].sha256 == "hash-present"
    assert items[0].image_path is not None
    assert items[2].description == "Safe validation payload"

    no_evidence = ReportGenerator(
        make_report(
            [
                make_finding(
                    vuln_id="no-evidence",
                    evidence="",
                    raw_response_snippet="",
                    payload="",
                )
            ]
        ),
        data_dir=tmp_path,
    )
    assert no_evidence._evidence["no-evidence"] == []


def test_unvalidated_and_retest_fields_render(tmp_path):
    finding = make_finding(
        vuln_id="retest-1",
        confidence="medium",
        validation_status="needs-validation",
        remediation_status="pending-retest",
    )
    report = make_report(
        [finding],
        retests=[
            RetestRecord(
                vuln_id=finding.vuln_id, result="partial", closure_status="open"
            )
        ],
    )
    gen = ReportGenerator(report, data_dir=tmp_path)
    html = Path(gen.generate_html()).read_text(encoding="utf-8")
    assert C.validation_label(finding) == "needs-validation"
    assert Path(gen.generate_pdf()).exists()
    assert "AI-Assisted Analysis" not in html


def test_finding_ids_selection_and_report_types(tmp_path):
    findings = [make_finding("keep"), make_finding("drop")]
    report = make_report(findings)
    gen = ReportGenerator(
        report,
        ReportOptions(
            finding_ids=["keep"], report_type="executive", include_ai_analysis=False
        ),
        data_dir=tmp_path,
    )
    assert [v.vuln_id for v in gen._findings] == ["keep"]

    remediation = ReportGenerator(
        report,
        ReportOptions(report_type="remediation", include_ai_analysis=False),
        data_dir=tmp_path,
    )
    html = Path(remediation.generate_html()).read_text(encoding="utf-8")
    assert "Finding keep" in html


def test_ai_analysis_review_label(tmp_path):
    report = make_report(
        [make_finding()],
        ai_analysis=AIAnalysis(
            summary="AI summary text", attacker_narrative="Attacker narrative"
        ),
    )
    gen = ReportGenerator(
        report, ReportOptions(ai_review_status="approved"), data_dir=tmp_path
    )
    pdf = Path(gen.generate_pdf())
    assert pdf.exists()


def test_snapshot_is_immutable(tmp_path):
    report = make_report([make_finding()])
    first = ReportGenerator(report, data_dir=tmp_path).generate_pdf_snapshot()
    second = ReportGenerator(report, data_dir=tmp_path).generate_pdf_snapshot()
    assert first != second
    assert Path(first).exists() and Path(second).exists()


def test_registry(tmp_path):
    snap = tmp_path / "report_snapshot.pdf"
    snap.write_bytes(b"%PDF-test")
    entry = report_registry.record(
        tmp_path,
        snap,
        scan_id="aabbccddeeff",
        owner_id="owner",
        version="1.0",
        report_type="full",
        generated_at="now",
        finding_count=1,
    )
    assert (
        report_registry.load(tmp_path)[entry["report_id"]]["sha256"] == entry["sha256"]
    )


async def _create_db_scan(scan_id, owner):
    async with async_session() as db:
        if await db.get(DBUser, owner) is None:
            db.add(
                DBUser(
                    id=owner,
                    email=f"{owner}@example.com",
                    name=owner,
                    password_hash="x",
                    role="user",
                    provider="local",
                )
            )
            await db.commit()
        await ScanCRUD.create(
            db, user_id=owner, target_url="https://example.com", scan_id=scan_id
        )


async def _delete_db_scans(scan_ids):
    async with async_session() as db:
        await db.execute(delete(DBScan).where(DBScan.id.in_(scan_ids)))
        await db.execute(delete(DBUser).where(DBUser.id.in_(["owner", "someone-else"])))
        await db.commit()


@pytest.fixture
def api_env(tmp_path, monkeypatch):
    monkeypatch.setattr(main_module, "DATA_DIR", tmp_path)
    monkeypatch.setattr(generator_module, "DATA_DIR", tmp_path)
    monkeypatch.setattr(
        main_module,
        "REPORT_REGISTRY_PATH",
        tmp_path / "report_registry.json",
        raising=False,
    )
    main_module.scan_store["aabbccddeeff"] = make_report([make_finding()])
    yield tmp_path
    main_module.scan_store.pop("aabbccddeeff", None)
    main_module.app.dependency_overrides.pop(main_module._auth_guard, None)


@pytest.mark.asyncio
async def test_report_api_generate_download_and_ownership(api_env):
    await _create_db_scan("aabbccddeeff", "owner")
    main_module.app.dependency_overrides[main_module._auth_guard] = lambda: {
        "sub": "owner",
        "email": "owner@example.com",
        "role": "user",
    }
    transport = ASGITransport(app=main_module.app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/scan/aabbccddeeff/report",
            json={
                "client_name": "API Client",
                "report_type": "full",
                "include_ai_analysis": False,
            },
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["finding_count"] == 1
        assert data["download_url"].startswith("/report/")

        download = await client.get(data["download_url"])
        assert download.status_code == 200
        assert download.content[:4] == b"%PDF"

        main_module.app.dependency_overrides[main_module._auth_guard] = lambda: {
            "sub": "attacker",
            "email": "attacker@example.com",
            "role": "user",
        }
        denied = await client.get(data["download_url"])
        assert denied.status_code == 403

        await _create_db_scan("112233445566", "someone-else")
        other_scan = make_report(
            [make_finding()], scan_id="112233445566", user_id="someone-else"
        )
        main_module.scan_store["112233445566"] = other_scan
        denied_scan = await client.post("/scan/112233445566/report", json={})
        assert denied_scan.status_code == 403
        main_module.scan_store.pop("112233445566", None)
        await _delete_db_scans(["aabbccddeeff", "112233445566"])


@pytest.mark.asyncio
async def test_orphan_report_json_cannot_resurrect_deleted_scan(tmp_path, monkeypatch):
    monkeypatch.setattr(main_module, "DATA_DIR", tmp_path)
    (tmp_path / "report_deadbeef0011.json").write_text(
        json.dumps(
            {
                "scan_id": "deadbeef0011",
                "user_id": "owner",
                "target_url": "https://old.example.com",
                "status": "completed",
                "vulnerabilities": [],
            }
        )
    )
    main_module.scan_store["deadbeef0011"] = make_report(
        scan_id="deadbeef0011", target_url="https://old.example.com"
    )
    try:
        transport = ASGITransport(app=main_module.app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            listing = await client.get("/scans")
            assert listing.status_code == 200
            assert all(s["scan_id"] != "deadbeef0011" for s in listing.json())

            pdf = await client.get("/scan/deadbeef0011/pdf")
            assert pdf.status_code == 404
    finally:
        main_module.scan_store.pop("deadbeef0011", None)
        await _delete_db_scans(["deadbeef0011"])
