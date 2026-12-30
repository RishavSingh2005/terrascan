# TERRASCAN 9.0 — Tenant isolation and access control

## Tenant selection contract

Production requests (except health, shared vulnerability catalogue, and platform-admin operations) must include `X-Organisation-ID`. The value must be present in the verified OIDC `org_ids` claim. The API additionally checks an active `organisation_memberships` row for the exact OIDC `sub`. Never accept tenant IDs from a browser as proof of membership.

Roles: `viewer` is read-only; `analyst`, `admin`, and `owner` can perform tenant write operations. Platform-wide provisioning and global intelligence/audit operations require the OIDC `platform_admin` role.

## Provisioning

1. Create an organisation through a trusted platform-admin workflow (or controlled database migration/operator process).
2. Obtain the exact immutable OIDC `sub` from the identity provider.
3. Run `python scripts/provision-membership.py --organisation-id ID --subject 'EXACT_SUB' --role viewer` using a privileged operator DB identity.
4. Ensure the identity provider issues a signed `org_ids` claim containing that organisation ID. Claim issuance must be controlled by the identity provider, not by the client.
5. Test read and write access using separate viewer and analyst accounts.

The provisioning script is intentionally an operator tool, not an unauthenticated public endpoint. Protect the database credentials used by the operator.

## PostgreSQL RLS deployment requirements

Migration `0004_tenant_membership_rls` enables and forces row-level security on `assets`, `asset_relationships`, and `evidence`, and applies asset-parent tenant policies to `observations` and `software_components`. The API sets a connection-session `terrascan.organisation_id` only after OIDC and membership checks, then explicitly clears it before returning the connection to the pool. This is required because existing handlers commit within requests; transaction-local context would disappear after the first commit. Validate cleanup and pool reuse against the target PostgreSQL driver/version before customer data is loaded.

**Use separate database roles:** a migration/schema owner and a runtime API role. The runtime role must not own protected tables, must not have `BYPASSRLS`, and must not be a superuser. Run migrations with the schema owner, then configure the API with the restricted runtime role. Otherwise PostgreSQL's privileged-role semantics can undermine RLS assumptions.

SQLite is for local development and does not enforce PostgreSQL RLS. Application-level tenant checks still run in production mode, but SQLite is not an acceptable commercial production database.

## Known boundaries

- OIDC `org_ids` is an identity-provider-issued coarse allowlist; the database membership row is the authoritative active role check.
- Organisation creation and membership changes remain controlled platform/operator workflows; this release does not implement customer self-service invitations, SSO setup, or billing.
- Global vulnerability intelligence is shared across tenants. CPE criteria mutation must be limited to platform administrators.
- RLS policies must be verified against the exact PostgreSQL version, grants, connection pool behaviour, and deployment roles before customer data is loaded.
- Independent penetration testing and endpoint-by-endpoint security review remain mandatory before commercial customer launch.


## Docker Compose database roles

The 9.0 Compose stack bootstraps `terrascan_admin` for migrations and a separate `terrascan_app` login for API traffic. Set distinct strong values for `POSTGRES_PASSWORD` and `TERRASCAN_APP_DB_PASSWORD`. The migration grants the runtime role table/sequence privileges while leaving it subject to RLS. Do not use the bootstrap admin URL for the running API. The init script runs only when PostgreSQL initialises an empty data directory; for an existing database, create and grant the runtime role through your controlled DBA procedure before switching the deployment. Do not delete a production volume to force reinitialisation.
