# Enterprise Reporting

Wardyn's reporting engine produces a structured VAPT report from the data that was actually recorded during an assessment. It does not invent findings, evidence, CVSS vectors, dates, screenshots, approvals, or remediation owners. Missing values are rendered as `Not recorded in assessment records` or `Requires assessment — insufficient scoring data`.

## Report formats

| Output | Path | Purpose |
| --- | --- | --- |
| JSON | `data/report_<scan_id>.json` | Machine-readable scan report plus the selected report options |
| HTML | `data/report_<scan_id>.html` | Backwards-compatible interactive findings table |
| PDF (latest) | `data/report_<scan_id>.pdf` | Canonical PDF used by `GET /scan/{scan_id}/pdf` |
| PDF (snapshot) | `data/report_<scan_id>_<version>_<timestamp>_<fingerprint>_<id>.pdf` | Immutable version created by the report API or scan completion |

The PDF is A4, uses a two-pass build for accurate page numbers and a populated table of contents, and includes a header, confidentiality marking, and footer with `Page X of Y`.

## Report sections

The full report contains 14 sections:

1. Cover page
2. Document control
3. Confidentiality statement
4. Executive summary
5. Assessment scope
6. Methodology
7. Risk rating methodology
8. Vulnerability dashboard with severity/category/remediation/risk charts
9. Vulnerability summary
10. Detailed findings: description, technical details, sanitized PoC, evidence register, technical/business impact, root cause, remediation, developer guidance, and retest recommendations
11. Remediation roadmap
12. Retesting results
13. Conclusion
14. Appendix: evidence register, tools, limitations, references, and sign-off

`complete` reports add a compliance cross-reference supplement. `executive` reports omit detailed findings. `remediation` reports focus on findings, fixes, and the roadmap.

## Report options

`POST /scan/{scan_id}/report` accepts the following JSON fields. Every field has a safe default, so `{}` is valid.

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `report_type` | `full`, `executive`, `remediation`, `complete` | `full` | Controls included sections |
| `title` | string | standard VAPT title | Max 300 characters |
| `client_name` | string | `""` | Max 200 characters |
| `application_name` | string | `""` | Max 200 characters |
| `assessment_period` | string | `""` | Free text, e.g. `1–5 Sep 2026` |
| `version` | string | `1.0` | Letters, digits, `.`, `_`, `-` only |
| `prepared_by`, `reviewed_by`, `approved_by` | string | `""` / `Wardyn` | Sign-off context |
| `include_evidence` | boolean | `true` | Include recorded evidence only |
| `include_retest` | boolean | `true` | Include documented retest results |
| `include_ai_analysis` | boolean | `true` | AI content is always labelled unverified/pending review |
| `ai_review_status` | `pending`, `approved`, `edited`, `rejected` | `pending` | Human review state for AI text |
| `finding_ids` | array of strings | `[]` | Empty means all findings; unknown IDs are ignored |
| `template` | `enterprise`, `classic` | `enterprise` | Visual style |
| `logo_data_url` | string | `""` | Inline PNG/JPEG base64 data URL; remote URLs are never fetched |

Logo data must be a `data:image/png;base64,...` or `data:image/jpeg;base64,...` URL under 2 MB. It is written to disk and rendered locally; no external network request is made by the PDF engine.

## APIs

Backwards-compatible endpoints remain unchanged:

- `GET /scan/{scan_id}/pdf` — latest canonical PDF
- `GET /scan/{scan_id}/html` — interactive HTML report

New endpoints:

### Generate a snapshot

```http
POST /scan/{scan_id}/report
Content-Type: application/json
Authorization: Bearer <token>
```

Example response:

```json
{
  "report_id": "report_aabbccddeeff_1.0_20261118T141655Z_ab12cd_9f8e7d",
  "scan_id": "aabbccddeeff",
  "version": "1.0",
  "report_type": "full",
  "generated_at": "2026-11-18 14:16:55 UTC",
  "finding_count": 7,
  "download_url": "/report/report_aabbccddeeff_1.0_20261118T141655Z_ab12cd_9f8e7d/download"
}
```

The endpoint verifies scan ownership, writes the immutable snapshot, updates `data/report_registry.json`, writes an audit event, and refreshes the canonical PDF/HTML files.

### Download a snapshot

```http
GET /report/{report_id}/download
Authorization: Bearer <token>
```

The report ID is validated against `[A-Za-z0-9_.-]`. The registry entry is checked for ownership, the resolved path must remain under `data/`, and a `report_downloaded` audit event is written.

## Snapshot registry

`data/report_registry.json` records:

- `report_id`, `scan_id`, `owner_id`
- `version`, `report_type`, `generated_at`
- `file_name`, `sha256`, `finding_count`

Snapshots are never overwritten. A new generation attempt creates a new file even when all options are identical. The registry is additive and safe to delete; existing PDF files remain on disk but become undiscoverable through the snapshot download endpoint until regenerated.

## Frontend

The Reports page (`autosec-frontend/app/dashboard/reports/page.tsx`) provides a **Configure report** action in each completed scan's Export menu. The dialog exposes report type, version, title, client/application context, assessment period, sign-off names, AI review status, optional finding-ID filter, template, logo upload, and section toggles. After generation it shows the snapshot version, finding count, timestamp, and a direct download button. Existing export actions remain unchanged.

## Integrity rules

- CVSS scores are displayed only when a score and vector were recorded. No new score is calculated.
- CVSS v3.1 mappings derived from severity are labelled as scanner-derived and not independently recalculated.
- AI summaries and narratives are labelled as unverified and carry the selected human review status.
- Evidence items are built only from recorded evidence, response excerpts, payloads, and files that exist under `data/`.
- Sensitive patterns such as authorization headers, cookies, passwords, API keys, and tokens are redacted before rendering.
- Root-cause explanations are either grounded in recorded descriptions or explicitly labelled as common, unconfirmed explanations.
- Retest results, closure status, owners, target dates, and ticket references appear only when recorded.

## Tests

Run the reporting tests with:

```bash
venv/bin/python -m pytest tests/test_report_generator.py -q
```

Coverage includes zero/one/multiple/critical findings, long descriptions, large datasets, multiple/missing evidence, unvalidated findings, retests, report-type selection, finding-ID filters, AI review labels, immutable snapshots, registry entries, report API generation, authenticated download, and cross-user access denial.

Full backend test suite:

```bash
venv/bin/python -m pytest -q
```

Frontend build/typecheck:

```bash
cd autosec-frontend && npm run build
```
