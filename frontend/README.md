# TERRASCAN frontend

Next.js App Router interface for the existing TERRASCAN 9.0.4 API. The Streamlit dashboard remains unchanged and available for research use.

## Local start (Windows PowerShell)

1. Start FastAPI using the root project instructions and ensure its development API key matches the value configured below.
2. In this folder, copy `.env.example` to `.env.local` and set `TERRASCAN_API_URL` and `TERRASCAN_API_KEY`. These values are read only by the Next.js server. Never use a `NEXT_PUBLIC_` prefix for credentials.
3. Run:

   ```powershell
   npm ci
   npm run dev
   ```

4. Open `http://localhost:3000`. The browser calls the same-origin `/api/backend` route; the server forwards requests to FastAPI and does not expose the API key to client JavaScript.

The API's production mode requires a verified OIDC bearer token and organisation claim. The current frontend has no configured OIDC sign-in flow; its proxy intentionally returns `503` in production and never forwards a shared development API key. Do not expose the development API or use this frontend proxy with a public development API. Configure a production OIDC flow and a reachable, hardened API before public use.

## Implemented data views

- Overview metrics are calculated from `/assets`, `/vulnerabilities`, `/risk`, `/evidence`, and the organisation Chronicle response.
- Asset inventory reads `/assets`; search and sorting are local to the returned records.
- TerraGraph visualises `/graph/{organisation_id}` and preserves the API's distinction between registered edges and ownership proof.
- Chronicle, Threats, Risks, and Evidence views use the corresponding existing API responses.
- Remediation, TerraAgent, Reports, and Administration are explicitly unavailable because the current OpenAPI schema has no corresponding workflows.

No demo records, risk probabilities, AI responses, or remediation outcomes are generated.

## Checks

```powershell
npm run typecheck
npm run lint
npm test
npm run build
```
