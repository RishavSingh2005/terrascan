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
]);

async function proxy(request: NextRequest, context: { params: Promise<{ path: string[] }> }) {
  const { path } = await context.params;
  if (!path.length || path.some((part) => part === "." || part === "..") || !allowedRoots.has(path[0])) {
    return NextResponse.json({ detail: "This API route is not available through the frontend proxy." }, { status: 404 });
  }
  if (process.env.NODE_ENV === "production") {
    return NextResponse.json(
      { detail: "Production API access requires a configured OIDC session. Shared development API keys are never forwarded." },
      { status: 503 },
    );
  }
  const baseUrl = process.env.TERRASCAN_API_URL;
  if (!baseUrl) {
    return NextResponse.json({ detail: "TERRASCAN_API_URL is not configured on the server." }, { status: 503 });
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
