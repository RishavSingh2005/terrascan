# Architecture

## MVP components
- Feed connectors retrieve public CISA KEV and FIRST EPSS data.
- SQLAlchemy persists vulnerability, organisation, asset and observation records.
- FastAPI exposes read/write endpoints.
- Streamlit provides an operator dashboard.
- Scoring module produces an explainable triage heuristic.

## TEI evolution
The current schema is an MVP foundation. The next iteration should introduce:
- Explicit evidence records with source URI, content hash, collection time and licence metadata.
- Typed graph nodes and edges with confidence and validity intervals.
- Append-only observation events and reproducible materialised snapshots.
- Tenant-scoped database access and audit events.
- Evaluation datasets with independently verified labels.

## Trust boundaries
Public feeds are untrusted external inputs. Validate schemas, constrain payload sizes, apply request timeouts, preserve source provenance, and avoid interpreting external strings as instructions. Customer assets must be explicitly authorised.

## TERRASCAN 5.0 temporal exposure engine
- `temporal_exposure.py` evaluates directed relationships at a requested UTC instant.
- Edges outside their `valid_from` / `valid_until` interval are excluded.
- Low-confidence edges are excluded using a configurable threshold.
- For each reachable asset, the engine retains the strongest bounded path from a business-critical source. The score is source criticality × path confidence × hop decay.
- The output includes the source asset, path, relation sequence, hop count and confidence product so analysts can inspect why an asset received a contextual score.
- This is graph-context prioritisation only. It is not a vulnerability match, exploitability determination, compromise probability or proof of compromise.

API: `GET /graph/{organisation_id}/temporal-exposure` with optional `as_of`, `min_confidence`, `max_hops`, and `hop_decay` query parameters.


## TERRASCAN 6.0 verified vulnerability applicability
- `SoftwareComponent` stores observed CPE 2.3 identifiers against explicitly authorised assets, with collection source, evidence reference, confidence and observation time.
- `VulnerabilityCPECriterion` stores affected CPE criteria with source URI, evidence reference and confidence. Criteria are not guessed from vulnerability descriptions.
- `vulnerability_matching.py` conservatively compares CPE part, vendor, product and version. Exact versions produce `exact`; wildcard affected/unknown asset versions produce `possible`; clear mismatches produce `not_applicable`; malformed CPEs remain `unknown`.
- `GET /organisations/{id}/applicability` only considers authorised assets and reports evidence lineage and limitations.
- Current matching is intentionally narrower than the full NVD CPE match specification: version-range bounds, edition/platform attributes and logical AND/OR configuration trees are not implemented. A match is triage evidence, not proof of a vulnerable code path or exploitability.
