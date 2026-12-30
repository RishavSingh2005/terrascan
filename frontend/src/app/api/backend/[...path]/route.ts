import { NextRequest, NextResponse } from "next/server";

const allowedRoots = new Set([
  "health",
  "organisations",
  "assets",
  "observations",
  "vulnerabilities",
  "risk",
  "graph",
  "evidence",
  "chronicle",
]);

const demoOrganisations = [{ id: 1, name: "Acme Security Lab" }];

const demoAssets = [
  { id: 1, organisation_id: 1, type: "host", value: "api.acme.example", criticality: 5, authorised: true, notes: "Internet-facing application gateway" },
  { id: 2, organisation_id: 1, type: "host", value: "db.acme.example", criticality: 5, authorised: true, notes: "Internal customer data database" },
  { id: 3, organisation_id: 1, type: "workstation", value: "analyst-01.acme.example", criticality: 3, authorised: true, notes: "Security operations workstation" },
  { id: 4, organisation_id: 1, type: "service", value: "vpn.acme.example", criticality: 4, authorised: true, notes: "Remote access gateway" },
];

const demoVulnerabilities = [
  { cve_id: "CVE-2024-3094", vendor: "XZ Utils", product: "xz", description: "Supply-chain compromise in a dependency.", kev: true, epss: 0.42, percentile: 0.94, date_added: "2024-04-01" },
  { cve_id: "CVE-2024-6387", vendor: "OpenSSH", product: "OpenSSH", description: "Signal handler race condition affecting authentication.", kev: true, epss: 0.31, percentile: 0.91, date_added: "2024-07-01" },
];

function demoResponse(path: string[]) {
  const root = path[0];

  if (root === "health") {
    return NextResponse.json({ status: "ok", version: "9.0.4", mode: "demo" });
  }
  if (root === "organisations") {
    if (path.includes("chronicle")) {
      return NextResponse.json({
        events: [
          { id: 1, timestamp: "2026-12-30T10:15:00Z", category: "observation", summary: "New internet-facing service observed", asset: "api.acme.example", confidence: 0.95 },
          { id: 2, timestamp: "2026-12-29T14:32:00Z", category: "vulnerability", summary: "KEV record correlated with application gateway", asset: "api.acme.example", confidence: 0.88 },
          { id: 3, timestamp: "2026-12-28T09:05:00Z", category: "relationship", summary: "Database relationship verified", asset: "db.acme.example", confidence: 0.82 },
        ],
      });
    }
    return NextResponse.json(demoOrganisations);
  }
  if (root === "assets") {
    return NextResponse.json(demoAssets);
  }
  if (root === "vulnerabilities") {
    return NextResponse.json(demoVulnerabilities);
  }
  if (root === "risk") {
    return NextResponse.json([
      { cve_id: "CVE-2024-6387", score: 92, band: "critical", reasons: ["Known Exploited Vulnerability", "Internet-facing asset"], kev: true, epss: 0.31, vendor: "OpenSSH", product: "OpenSSH" },
      { cve_id: "CVE-2024-3094", score: 84, band: "high", reasons: ["Known Exploited Vulnerability", "Trusted service dependency"], kev: true, epss: 0.42, vendor: "XZ Utils", product: "xz" },
    ]);
  }
  if (root === "graph") {
    return NextResponse.json({
      organisation_id: Number(path[1] ?? 1),
      nodes: demoAssets.map((asset) => ({ id: asset.id, label: asset.value, type: asset.type, criticality: asset.criticality })),
      edges: [
        { id: 1, source: 1, target: 2, type: "observed_connection", confidence: 0.92, evidence_ref: "demo-evidence-1" },
        { id: 2, source: 1, target: 4, type: "observed_connection", confidence: 0.86, evidence_ref: "demo-evidence-2" },
        { id: 3, source: 3, target: 1, type: "managed_by", confidence: 0.78, evidence_ref: "demo-evidence-3" },
      ],
    });
  }
  if (root === "evidence") {
    return NextResponse.json([
      { id: 1, asset_id: 1, evidence_type: "network_observation", source: "Demo scanner", source_uri: null, content_sha256: "d4e7e9a1", confidence: 0.95, observed_at: "2026-12-30T10:15:00Z", ingested_at: "2026-12-30T10:16:00Z" },
      { id: 2, asset_id: 2, evidence_type: "configuration_observation", source: "Demo inventory", source_uri: null, content_sha256: "b81d2c3f", confidence: 0.88, observed_at: "2026-12-29T14:32:00Z", ingested_at: "2026-12-29T14:33:00Z" },
      { id: 3, asset_id: 4, evidence_type: "relationship_verification", source: "Demo graph", source_uri: null, content_sha256: "9fc2a004", confidence: 0.82, observed_at: "2026-12-28T09:05:00Z", ingested_at: "2026-12-28T09:06:00Z" },
    ]);
  }

  return NextResponse.json({ detail: "This API route is not available through the frontend proxy." }, { status: 404 });
}

async function proxy(request: NextRequest, context: { params: Promise<{ path: string[] }> }) {
  const { path } = await context.params;
  if (!path.length || path.some((part) => part === "." || part === "..") || !allowedRoots.has(path[0])) {
    return NextResponse.json({ detail: "This API route is not available through the frontend proxy." }, { status: 404 });
  }
  const baseUrl = process.env.TERRASCAN_API_URL;
  if (!baseUrl) {
    return demoResponse(path);
  }
  const upstream = new URL(path.map(encodeURIComponent).join("/"), baseUrl.endsWith("/") ? baseUrl : `${baseUrl}/`);
  upstream.search = request.nextUrl.search;
  const headers = new Headers({ Accept: "application/json" });
  const apiKey = process.env.TERRASCAN_API_KEY;
  const organisationId = request.headers.get("x-organisation-id");
  if (apiKey) headers.set("X-API-Key", apiKey);
  if (organisationId && /^[1-9]\d*$/.test(organisationId)) {
    headers.set("X-Organisation-ID", organisationId);
  }

  try {
    const response = await fetch(upstream, {
      method: request.method,
      headers,
      cache: "no-store",
      signal: AbortSignal.timeout(15_000),
    });
    return new NextResponse(response.body, {
      status: response.status,
      headers: {
        "Content-Type": response.headers.get("content-type") || "application/json",
        "Cache-Control": "no-store",
      },
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : "Unknown network error";
    return NextResponse.json({ detail: `TERRASCAN API request failed: ${message}` }, { status: 502 });
  }
}

export const GET = proxy;
