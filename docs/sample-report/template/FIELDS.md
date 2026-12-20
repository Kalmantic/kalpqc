# KalPQC bank scan report: field reference

Design reference for the Rust PDF renderer. The template (`template.html` + `styles.css`) reads one signed findings JSON (`sample-findings.json`).

Template syntax (deliberately small so a Rust renderer can implement it, e.g. with minijinja or a hand-written pass):
- `{{ path }}`: insert the value, HTML-escaped. Paths resolve against the current repeated item first, then the document root; prefix `root.` to force the root.
- `data-each="path"`: repeat the element once per array item.
- `data-if="path"`: keep the element only if the value is truthy (non-empty array counts as true).
- `{{ path | raw }}`: insert unescaped HTML (used for the generated SVG).
- Filters: `date`, `datetime`, `short`, `join`, `plural "word"`, `delta <cur>`, `deltaShort <cur>`, `posture`, `statusLabel`, `barh`, `cites`, `wbr` (adds break opportunities after . : / _ - in hostnames).

| Field | Meaning |
|---|---|
| `schema_version` | Findings schema version ("1.1"; topology added in 1.1). |
| `sample_data` | true shows the red SAMPLE DATA marks. |
| `tool.name/version/profile/profile_title` | Scanner identity and profile. |
| `report.report_id/title/subtitle/classification/prepared_for/generated_at` | Report metadata. |
| `organisation.name/short_name/type` | The bank. |
| `scan.run_id/started_at/completed_at/mode/scope_summary/assets_*` / `checks_*` | Scan scope and coverage. |
| `summary.posture` | `action_required`, `attention` or `good`; drives the verdict label. |
| `summary.verdict_headline/verdict_plain` | Answer-first headline and plain-words explanation. |
| `summary.failed_by_severity` / `open_findings` | Counts by critical/high/medium/low. |
| `summary.binding_rule_relevant`, `quantum_vulnerable_assets`, `pq_ready_key_exchange_assets`, `key_exchange_assets_assessed` | Context figures on the summary page. |
| `summary.top_actions[]` | `rank, action, why, owner, target, finding_ids[]`. |
| `findings[]` | `id, check_id, severity, status, change (new/unchanged), title, asset{name,type,business_use}, weakness, why_it_matters, fix, deadline?, citations[]{source, clause, status}`. `status` of a citation: `binding`, `binding_ca`, `advisory`, `planning`. |
| `history.previous_run` | `run_id, scanned_at, failed_by_severity, open_findings`. |
| `history.current_failed_by_severity`, `resolved[]`, `new[]`, `unchanged_count`, `trend[]` | Before-and-after from scan history. |
| `cbom.format/components_total/entries[]` | `asset, component, algorithm, key_size, usage, quantum_status, annex_iii_domain`. |
| `assurance.read_only/offline/telemetry/egress_proof/limitations` | Methods and assurance page. |
| `references[]` | `id, source, detail, status`. |
| `topology.source/source_note/headline` | Network map inputs (section 2, landscape A4 pages). The map is drawn from the scope file the bank supplies plus scan observations; KalPQC does no network discovery. |
| `topology.zones[]` | `id, name, kind` (`external` or `internal`), `layout {col, row}` (column 0–3 left to right, row 0–1 top to bottom on the map). |
| `topology.assets[]` | `id, name, kind, zone, role, protocol_port, crypto_in_use, map_label, contains[]?` (items held inside the asset, e.g. a certificate kept in a key store), `connections[] {to, protocol_port, crypto, finding_ids[], route?}`. `to` is another asset id or an external-network id. |
| `findings[].asset_id` | Links a finding to a topology asset, so each asset and link gets a severity badge and finding IDs, and each finding shows its "Location on map". |
| `integrity` | `canonicalization, hash_algorithm, report_sha256, signature_algorithm, signature, signer_key_id, signed_at`. The hash covers the document with the `integrity` block removed, keys sorted, no insignificant whitespace. |

Derived by the renderer (not stored): `topology.svg` (the SVG map, built by `topo.mjs`), `topology.rows` (where-is-what table), `topology.links` (connections table with link IDs L01…), `findings[].location`; `findings_by_severity` (grouped, with `is_new`, `no_citations`), `history.rows` (before/after per severity), `history.change_headline`, `open_minus_critical` for trend bars.

Render on this box (WeasyPrint; Chromium's fixed-position headers overlapped content on continuation pages):
`node render.mjs template.html sample-findings.json rendered.html && /workspace/.venv-report/bin/weasyprint rendered.html KalPQC_Sample_Report.pdf && pdftoppm -r 110 -png KalPQC_Sample_Report.pdf page`


## Sites and location inference (schema 1.2)

| Field | Meaning |
|---|---|
| `sites[]` | Physical sites shown on the Part 3 physical map: `id`, `name`, `short_name`, `city`, `lat`, `lon`, `type`, `scanned` (false = grey ring, not in this scan's scope), optional `status_note`, optional `zones` (board-level zones for the primary DC inset). |
| `topology.assets[].site` | Object `{ id, location_source, location_source_type, confidence }`, or `null` with `external_point: true` for external networks (NPCI/UPI, SWIFT, card networks, internet customers). |
| `site.location_source` | One of: "asset register" (confirmed), "subnet-to-site map" (confirmed), "hostname pattern" (inferred), "certificate L/ST" (inferred), "cloud IP range" (inferred), "offline GeoIP, city-level" (inferred, public IPs only). |
| `site.location_source_type` | `confirmed` or `inferred`. A site is drawn with a solid marker if at least one of its assets is confirmed; otherwise hollow with a dashed ring. |
| `site.confidence` | `high`, `medium` or `low`. A confirmed site shows the lowest confidence among its confirmed assets; an inferred site shows the lowest among all its assets. |
| `physical_map` | Headline, plain-language callouts (`finding_id`, `system`, `text`), legend entries and the location note for the physical map. |

Report order (layout pass, Dec 2026; 16 pages): cover; Part 1 Summary = one-page board brief (verdict headline, 3 large numbers, thumbnail of the physical map, 3 actions with owner and target); Part 2 Detail (findings as cards, most serious first, then changes since the previous scan); Part 3 Map (physical site map, then the technical logical map, where is what, connections); Appendices divider; Appendix A CBOM; Appendix B compliance mapping (finding → rule → status); Appendix C method, assurance, sources and the site location-source table.

Layout pass notes:
- Every page opens with a full-sentence takeaway headline (`h1.sec`).
- Body text is at least 10.5pt and captions, notes, pills and table fine print at least 8.5pt. The physical map labels are at least about 8.5pt; the technical logical map's link labels are smaller (about 6–7pt) because 18 links must fit on one landscape page.
- Finding cards use a fixed order: What is wrong → Why it matters → What to do (owner, target) → Where it is (site · zone, map ref) → grey Compliance line (exact rule references).

Derived fields added by `render.mjs` (not in the JSON):
| Derived field | Meaning |
|---|---|
| `findings[].owner`, `findings[].target` | Owner and target date shown on each card; defaults from the finding's severity/top action when the JSON has none. |
| `findings[].location` | "Site · Zone" text used in the Where it is row. |
| `findings_pages.a–d` | Findings split into fixed pages so each page gets its own headline: a = critical, b = first two high, c = remaining high + first medium, d = remaining medium + low. |
| `physical_map.thumb` | Simplified SVG of the physical map for the board brief (markers only, no labels). |
| `compliance_rows[]`, `compliance_binding_count` | Rows of Appendix B: finding, rule references with status, and whether a binding RBI/CCA rule applies. |
| `physical_map.site_rows[]` | Site, location source and confidence, shown in Appendix C. |
