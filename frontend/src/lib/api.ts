export type Organisation = { id: number; name: string };
export type Asset = {
  id: number;
  organisation_id: number;
  type: string;
  value: string;
  criticality: number;
  authorised: boolean;
  notes: string | null;
};
export type Vulnerability = {
  cve_id: string;
  vendor: string | null;
  product: string | null;
  description: string | null;
  kev: boolean;
  epss: number | null;
  percentile: number | null;
  date_added: string | null;
};
export type RiskFinding = {
  cve_id: string;
  score: number;
  band: string;
  reasons?: string[];
  kev?: boolean;
  epss?: number;
  vendor?: string | null;
  product?: string | null;
};
export type Evidence = {
  id: number;
  asset_id: number | null;
  evidence_type: string;
  source: string;
  source_uri: string | null;
  content_sha256: string;
  confidence: number;
  observed_at: string;
  ingested_at: string;
};
export type GraphData = {
  organisation_id: number;
  nodes: Array<{ id: number; label: string; type: string; criticality: number }>;
  edges: Array<{
    id: number;
    source: number;
    target: number;
    type: string;
    confidence: number;
    evidence_ref?: string | null;
  }>;
};
export type ChronicleEvent = {
  id?: number | string;
  timestamp?: string;
  category?: string;
  summary?: string;
  type?: string;
  event_type?: string;
  asset_id?: number;
  asset?: string;
  observed_at?: string;
  details?: string;
  source?: string;
  confidence?: number;
};
export type Chronicle = {
  events?: ChronicleEvent[];
  timeline?: ChronicleEvent[];
  [key: string]: unknown;
};

export class ApiError extends Error {
  constructor(
    message: string,
    public readonly status: number,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

export async function api<T>(
  path: string,
  options: { organisationId?: number; signal?: AbortSignal } = {},
): Promise<T> {
  const headers = new Headers();
  if (options.organisationId) {
    headers.set("X-Organisation-ID", String(options.organisationId));
  }
  const response = await fetch(`/api/backend${path}`, {
    headers,
    signal: options.signal,
    cache: "no-store",
  });
  if (!response.ok) {
    const detail = await response.json().catch(() => null) as { detail?: string } | null;
    const messages: Record<number, string> = {
      400: "The request was not accepted.",
      401: "Authentication is required. Check the server-side API credentials.",
      403: "This organisation is not available to the current identity.",
      404: "The requested resource is not available.",
      429: "The API rate limit was reached. Try again shortly.",
      500: "The TERRASCAN API encountered an error.",
      502: "The TERRASCAN API could not be reached.",
      503: "The API connection is not configured.",
    };
    throw new ApiError(detail?.detail || messages[response.status] || `API request failed (${response.status}).`, response.status);
  }
  return response.json() as Promise<T>;
}

export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "An unexpected API error occurred.";
}

export function formatDate(value: string | null | undefined): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat("en", {
    dateStyle: "medium",
    timeStyle: "short",
    timeZone: "UTC",
  }).format(date) + " UTC";
}
