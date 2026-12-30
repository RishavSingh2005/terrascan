# TERRASCAN 9.0.3 — Deployment and assessment hardening

## Changes

- Fixed the development dashboard container bind address. Streamlit now listens on `0.0.0.0` inside the container while Docker publishes the port only on host loopback (`127.0.0.1`).
- Updated dashboard and API version labels to 9.0.3.
- Extended CI with a high-severity Bandit static security scan and a Python dependency vulnerability audit using pip-audit.

## Validation

- Source compilation and automated tests are re-run for this build; see `docs/SECURITY_ASSESSMENT_9.0.3.md`.
- CI security scans are configured but have not yet run on GitHub for this release. A clean local test suite is not a substitute for those scans.
- Live PostgreSQL RLS integration still requires a real PostgreSQL test instance and non-superuser runtime credentials.

## Release status

Development/security-assessment build only. Not certified, independently penetration-tested, or approved for production customer data or commercial launch.
