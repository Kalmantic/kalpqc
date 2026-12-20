# Sample bank scan report (SAMPLE DATA)

> **SAMPLE DATA.** The report describes **Meridian Bank Ltd**, a fictional bank. Every system, finding, owner and date in it is made up for illustration. It is not the result of a scan of any real organisation.

[Download the sample report (PDF, 16 pages)](KalPQC_Sample_Report.pdf)

## What the report is

This is the post-scan report that a bank's board, CEO and CISO would receive after a KalPQC scan. It is written for readers who make decisions, not for engineers alone: every page opens with a plain-English sentence that states the finding, and the technical detail follows underneath.

The layout follows design principles adapted from Julie Zhuo (former VP of Product Design at Facebook):

- **Insight first.** Each page leads with the takeaway, such as "Action required: 2 critical weaknesses need fixing now."
- **Design for the reader's decision.** The board brief puts the verdict, the key numbers and the top actions with an owner and a deadline on one page.
- **Remove what isn't needed.** Compliance references stay on each finding as a small grey line, with the full mapping in an appendix.
- **Say what the data can't show.** Locations that are inferred are marked as inferred, and the method appendix states the limits of the scan.

The look is sober navy and white.

## Structure: Summary, Detail, Map, Appendices

| Part | Pages | What the reader gets |
| --- | --- | --- |
| Cover | 1 | Title, classification and the SAMPLE DATA mark |
| **Part 1: Summary** | 2 | One-page board brief: verdict, three key numbers, a small map of where the critical weaknesses are, and three actions, each with an owner and a target |
| **Part 2: Detail** | 3–7 | One card per finding, most serious first. Each card says what is wrong, why it matters, what to do (owner and target) and where it is, then a grey compliance line. Page 7 shows the changes since the previous scan |
| **Part 3: Map** | 8–12 | Page 8 is the physical site map of India on one page a board member can read. Pages 9–12 are technical detail for the IT and CISO team: the logical network map, the where-is-what table and the connections |
| Appendices | 13–16 | Appendix A: cryptographic bill of materials. Appendix B: compliance mapping of each finding to its RBI, CCA, CERT-In or NIST rule. Appendix C: method, assurance, sources and location sources |

## Where the weaknesses are

The physical map shows the real site of each weakness, not a logical network diagram. KalPQC works out each asset's site offline and labels it:

- **Confirmed** (solid marker): from the bank's asset register or its subnet-to-site map.
- **Inferred** (hollow marker with a dashed ring): from a hostname pattern, the city in a certificate, a cloud provider IP range, or an optional offline GeoIP database.
- **Unknown**: an internal address the bank has not mapped to a site. It is never guessed.

In the sample, both critical weaknesses are in the Mumbai Primary Data Centre.

## Previews

| Part 1, Summary: board brief (page 2) | Part 2, Detail: critical findings (page 3) |
| --- | --- |
| ![Board brief, page 2, SAMPLE DATA](page-02-board-brief.png) | ![Critical findings, page 3, SAMPLE DATA](page-03-critical-findings.png) |

**Part 3, Map: physical site map (page 8)**

![Physical site map, page 8, SAMPLE DATA](page-08-physical-map.png)

## Template sources

[template/](template/) holds the HTML and CSS template, the Node.js scripts that fill it and draw the maps, the sample findings JSON and a field reference ([FIELDS.md](template/FIELDS.md)). KalPQC itself writes the report data with `kalpqc report --format pdf-data`. The PDF in this folder was rendered from the filled template with an HTML-to-PDF renderer.

## See also

- [Benchmark](../benchmark.md)
- [Comparison with other tools](../comparison.md)
