# Architecture Decision Records (ADRs)

## ADR-001: Retain FastAPI + SQLAlchemy + Alembic + PostgreSQL + NetworkX
- **Decision:** Keep the existing 9.0.x backend stack rather than rewriting or introducing premature microservices/Neo4j.
- **Rationale:** The modular monolith supports rapid iteration on Windows 11 (16 GB RAM), clean tenant isolation via PostgreSQL `FORCE ROW LEVEL SECURITY`, and deterministic graph analytics via NetworkX. Neo4j will only be evaluated if benchmarked graph sizes exceed NetworkX performance budgets.

## ADR-002: Fail-closed OIDC with TTL-bounded JWK Set cache
- **Decision:** In production mode, require RS256 OIDC JWTs validated against `PyJWKClient(cache_keys=False, cache_jwk_set=True, lifespan=300, cooldown_duration=30)`.
- **Rationale:** PyJWT's per-key LRU cache (`cache_keys=True`) has no TTL, risking indefinite trust of revoked keys. JWK Set caching preserves DoS protection (30s refresh cooldown) while dropping removed keys after refresh.

## ADR-003: Keep Heuristic Risk Scoring Distinct from ML Probabilities
- **Decision:** Retain `scoring.py` as an explicitly labelled transparent heuristic baseline (`v0.4`) alongside TerraPredict ML pipelines once trained on real timestamped data.
- **Rationale:** Never present heuristic points or uncalibrated rankings as exploitation probabilities.

## ADR-004: Conservative Vulnerability Applicability Matching
- **Decision:** Use exact, wildcard, and numeric dotted version-range matching with explicit `unknown` fallback for vendor suffixes and unsupported NVD logical trees.
- **Rationale:** Avoid false negatives from guessing version ordering and avoid false positives claiming exploitability from product presence alone.

## ADR-005: Separate Development Streamlit UI from Production Next.js Frontend
- **Decision:** Keep Streamlit for local research/development inspection while building a Next.js + TypeScript frontend for production SaaS workflows.
- **Future packaging note:** Move `streamlit` (and its transitive `pillow` dependency) into an optional `[project.optional-dependencies]` `dashboard` extra so production API containers do not ship `pillow` at all (mitigates `CVE-2026-137940` attack surface in API containers). Deferred until `Dockerfile`/Compose scripts are updated together to preserve compatibility.

## ADR-006: Optional Redis Rate Limiter with Safe Local Fallback
- **Decision:** Abstract rate limiting behind a common interface supporting bounded in-memory sliding window (local dev/single-worker) and atomic Redis Lua sliding window (multi-worker production via `TERRASCAN_REDIS_URL`).
- **Rationale:** Avoid making Redis mandatory for local Windows 11 development while providing a production-ready distributed implementation.
