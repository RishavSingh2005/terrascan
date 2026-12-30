"use client";

import dynamic from "next/dynamic";
import {
  Activity, AlertTriangle, ArrowRight, Boxes,
  ChevronDown, ChevronsUpDown, CircleHelp, Command, Compass, FileSearch,
  Gauge, History, Layers3, Menu, Network, Search, Settings2,
  ShieldAlert, ShieldCheck, SlidersHorizontal, Sparkles, X,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  api, Asset, Chronicle, Evidence, errorMessage, formatDate, GraphData,
  Organisation, RiskFinding, Vulnerability,
} from "@/lib/api";

const GraphPanel = dynamic(() => import("@/components/GraphPanel"), {
  ssr: false,
  loading: () => <div className="graph-loading">Loading TerraGraph…</div>,
});

type Section = "Overview" | "Assets" | "TerraGraph" | "Chronicle" | "Threats" | "Risks" | "Evidence" | "Remediation" | "TerraAgent" | "Reports" | "Administration";

const navGroups: { title?: string; items: { label: Section; icon: typeof Gauge }[] }[] = [
  { items: [{ label: "Overview", icon: Gauge }, { label: "Assets", icon: Boxes }, { label: "TerraGraph", icon: Network }, { label: "Chronicle", icon: History }] },
  { title: "INTELLIGENCE", items: [{ label: "Threats", icon: ShieldAlert }, { label: "Risks", icon: Activity }, { label: "Evidence", icon: FileSearch }, { label: "Remediation", icon: ShieldCheck }] },
  { title: "WORKSPACE", items: [{ label: "TerraAgent", icon: Sparkles }, { label: "Reports", icon: Layers3 }, { label: "Administration", icon: Settings2 }] },
];

type Preferences = { theme: "dark" | "light"; compact: boolean; organisationId?: number };
const preferenceKey = "terrascan.preferences";
const preferenceEvent = "terrascan-preferences";
const defaultPreferences: Preferences = { theme: "dark", compact: false };

function subscribePreferences(callback: () => void) {
  window.addEventListener("storage", callback);
  window.addEventListener(preferenceEvent, callback);
  return () => {
    window.removeEventListener("storage", callback);
    window.removeEventListener(preferenceEvent, callback);
  };
}

function getPreferenceSnapshot() {
  return window.localStorage.getItem(preferenceKey) ?? "";
}

function getServerPreferenceSnapshot() {
  return "";
}

function parsePreferences(value: string): Preferences {
  if (!value) return defaultPreferences;
  try {
    const parsed: unknown = JSON.parse(value);
    if (typeof parsed !== "object" || parsed === null) return defaultPreferences;
    const saved = parsed as Record<string, unknown>;
    return {
      theme: saved.theme === "light" ? "light" : "dark",
      compact: saved.compact === true,
      organisationId: typeof saved.organisationId === "number" && Number.isSafeInteger(saved.organisationId) && saved.organisationId > 0
        ? saved.organisationId
        : undefined,
    };
  } catch {
    return defaultPreferences;
  }
}

export default function Home() {
  const [section, setSection] = useState<Section>("Overview");
  const [searchText, setSearchText] = useState("");
  const [commandQuery, setCommandQuery] = useState("");
  const [commandOpen, setCommandOpen] = useState(false);
  const [organisationMenuOpen, setOrganisationMenuOpen] = useState(false);
  const [mobileNav, setMobileNav] = useState(false);
  const queryClient = useQueryClient();
  const previousOrganisation = useRef<number | undefined>(undefined);
  const preferenceSnapshot = useSyncExternalStore(subscribePreferences, getPreferenceSnapshot, getServerPreferenceSnapshot);
  const preferences = useMemo(() => parsePreferences(preferenceSnapshot), [preferenceSnapshot]);
  const compact = preferences.compact;
  const theme = preferences.theme;
  const updatePreferences = (update: Partial<Preferences>) => {
    window.localStorage.setItem(preferenceKey, JSON.stringify({ ...preferences, ...update }));
    window.dispatchEvent(new Event(preferenceEvent));
  };
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
  }, [theme]);

  useEffect(() => {
    const listener = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setCommandQuery("");
        setCommandOpen((value) => !value);
      }
      if (event.key === "Escape") {
        setCommandOpen(false);
        setOrganisationMenuOpen(false);
      }
    };
    window.addEventListener("keydown", listener);
    return () => window.removeEventListener("keydown", listener);
  }, []);

  const organisations = useQuery({
    queryKey: ["organisations"],
    queryFn: ({ signal }) => api<Organisation[]>("/organisations", { signal }),
  });

  const activeOrganisationId = organisations.data?.some((org) => org.id === preferences.organisationId)
    ? preferences.organisationId
    : organisations.data?.[0]?.id;

  useEffect(() => {
    const previous = previousOrganisation.current;
    if (previous !== undefined && previous !== activeOrganisationId) {
      const tenantKeys = ["assets", "graph", "evidence", "chronicle"];
      void queryClient.cancelQueries({
        predicate: (query) => tenantKeys.includes(String(query.queryKey[0])) && query.queryKey[1] === previous,
      });
      for (const key of tenantKeys) queryClient.removeQueries({ queryKey: [key, previous] });
    }
    previousOrganisation.current = activeOrganisationId;
  }, [activeOrganisationId, queryClient]);

  const assets = useQuery({
    queryKey: ["assets", activeOrganisationId],
    queryFn: ({ signal }) => api<Asset[]>(`/assets${activeOrganisationId ? `?organisation_id=${activeOrganisationId}` : ""}`, { organisationId: activeOrganisationId, signal }),
    enabled: activeOrganisationId !== undefined,
  });
  const vulnerabilities = useQuery({
    queryKey: ["vulnerabilities"],
    queryFn: ({ signal }) => api<Vulnerability[]>("/vulnerabilities?limit=100", { signal }),
  });
  const risks = useQuery({
    queryKey: ["risk"],
    queryFn: ({ signal }) => api<RiskFinding[]>("/risk", { signal }),
  });
  const graph = useQuery({
    queryKey: ["graph", activeOrganisationId],
    queryFn: ({ signal }) => api<GraphData>(`/graph/${activeOrganisationId}`, { organisationId: activeOrganisationId, signal }),
    enabled: activeOrganisationId !== undefined,
  });
  const evidence = useQuery({
    queryKey: ["evidence", activeOrganisationId],
    queryFn: ({ signal }) => api<Evidence[]>(`/evidence?organisation_id=${activeOrganisationId}`, { organisationId: activeOrganisationId, signal }),
    enabled: activeOrganisationId !== undefined,
  });
  const chronicle = useQuery({
    queryKey: ["chronicle", activeOrganisationId],
    queryFn: ({ signal }) => api<Chronicle>(`/organisations/${activeOrganisationId}/chronicle`, { organisationId: activeOrganisationId, signal }),
    enabled: activeOrganisationId !== undefined,
  });
  const selectedOrg = organisations.data?.find((org) => org.id === activeOrganisationId);
  const apiError = [organisations, assets, vulnerabilities, risks, graph, evidence, chronicle].find((query) => query.isError)?.error;

  const filteredAssets = useMemo(() => {
    const needle = searchText.trim().toLowerCase();
    if (!needle) return assets.data ?? [];
    return (assets.data ?? []).filter((asset) => `${asset.id} ${asset.value} ${asset.type} ${asset.notes ?? ""}`.toLowerCase().includes(needle));
  }, [assets.data, searchText]);
  const commandPages = navGroups.flatMap((group) => group.items);
  const matchingPages = commandPages.filter(({ label }) => label.toLowerCase().includes(commandQuery.trim().toLowerCase()));
  const matchingCommandAssets = (assets.data ?? []).filter((asset) => `${asset.id} ${asset.value} ${asset.type}`.toLowerCase().includes(commandQuery.trim().toLowerCase())).slice(0, 5);

  const refresh = () => {
    void organisations.refetch();
    void assets.refetch();
    void vulnerabilities.refetch();
    void risks.refetch();
    void graph.refetch();
    void evidence.refetch();
    void chronicle.refetch();
  };
  const openCommand = () => {
    setCommandQuery("");
    setCommandOpen(true);
  };

  return (
    <main className="app-shell">
      <aside
        className={`sidebar ${compact ? "sidebar-compact" : ""} ${mobileNav ? "sidebar-mobile-open" : ""}`}
        style={mobileNav ? { left: 0 } : { left: -236 }}
      >
        <div className="brand-row">
          <div className="brand-mark"><span /><span /><span /></div>
          {!compact && <div className="brand-name">TERRA<span>SCAN</span><small>EXPOSURE INTELLIGENCE</small></div>}
          <button className="icon-button sidebar-toggle" aria-label="Collapse navigation" onClick={() => updatePreferences({ compact: !compact })}><Menu size={16} /></button>
          <button className="icon-button mobile-close" aria-label="Close navigation" onClick={() => setMobileNav(false)}><X size={18} /></button>
        </div>
        <div className="org-switch-wrap">
          <button className="org-switch" onClick={() => setOrganisationMenuOpen((open) => !open)} aria-expanded={organisationMenuOpen} aria-haspopup="menu" aria-label={`Selected organisation: ${selectedOrg?.name ?? "Choose organisation"}`}>
            <span className="org-symbol">{selectedOrg?.name?.slice(0, 1).toUpperCase() ?? "—"}</span>
            {!compact && <span className="org-text"><b>{selectedOrg?.name ?? (organisations.isLoading ? "Loading workspace" : "No organisation")}</b><small>{selectedOrg ? `Workspace ${selectedOrg.id}` : "Select a workspace"}</small></span>}
            {!compact && <ChevronsUpDown size={15} className="org-switch-icon" />}
          </button>
          {organisationMenuOpen && <div className="org-menu" role="menu" aria-label="Select organisation">
            {organisations.data?.length ? organisations.data.map((org) => <button key={org.id} role="menuitemradio" aria-checked={org.id === activeOrganisationId} className={org.id === activeOrganisationId ? "selected" : ""} onClick={() => {
              updatePreferences({ organisationId: org.id });
              setSearchText("");
              setOrganisationMenuOpen(false);
            }}><span className="org-menu-mark">{org.name.slice(0, 1).toUpperCase()}</span><span>{org.name}<small>Workspace {org.id}</small></span></button>) : <span className="org-menu-empty">{organisations.isLoading ? "Loading organisations…" : "No organisations available"}</span>}
          </div>}
        </div>
        <button className="search-trigger" onClick={openCommand}><Search size={15} />{!compact && <><span>Search workspace</span><kbd>⌘ K</kbd></>}</button>
        <nav className="primary-nav" aria-label="Main navigation">
          {navGroups.map((group, index) => <div className="nav-group" key={index}>
            {group.title && !compact && <div className="nav-heading">{group.title}</div>}
            {group.items.map(({ label, icon: Icon }) => <button key={label} className={`nav-item ${section === label ? "active" : ""}`} onClick={() => { setSection(label); setMobileNav(false); }} aria-current={section === label ? "page" : undefined} title={compact ? label : undefined}>
              <Icon size={17} strokeWidth={1.7} /><span>{label}</span>{label === "TerraGraph" && graph.data?.nodes?.length ? <small>{graph.data.nodes.length}</small> : null}
            </button>)}
          </div>)}
        </nav>
        <div className="sidebar-bottom">
          <div className="analyst-card"><div className="avatar">TS</div>{!compact && <span><b>Analyst workspace</b><small>Local development</small></span>}<button className="icon-button" aria-label="Workspace information"><CircleHelp size={16} /></button></div>
        </div>
      </aside>

      <section className="workspace">
        <header className="topbar">
          <div className="topbar-left"><button className="icon-button mobile-menu" aria-label="Open navigation" onClick={() => setMobileNav(true)}><Menu size={18} /></button><div className="breadcrumb"><span>Workspace</span><ArrowRight size={13} /><b>{section}</b></div></div>
          <div className="topbar-right">
            <div className={`connection ${apiError ? "connection-error" : organisations.isLoading ? "connection-wait" : "connection-ok"}`}><span />{apiError ? "API unavailable" : organisations.isLoading ? "Connecting" : "API connected"}</div>
            <div className="separator" />
            <button className="text-button refresh-button" onClick={refresh}><Activity size={15} /><span>Refresh</span></button>
            <button className="icon-button" aria-label="Toggle theme" onClick={() => updatePreferences({ theme: theme === "dark" ? "light" : "dark" })}><Compass size={17} /></button>
          </div>
        </header>
        <div className="content">
          {apiError && <div className="notice notice-error" role="alert"><AlertTriangle size={17} /><div><b>Could not load TERRASCAN data</b><span>{errorMessage(apiError)} Check the API server configuration.</span></div><button className="icon-button" aria-label="Retry API connection" onClick={refresh}><Activity size={15} /></button></div>}
          {section === "Overview" && <Overview
            assets={assets.data ?? []} vulnerabilities={vulnerabilities.data ?? []} risks={risks.data ?? []}
            graph={graph.data} evidence={evidence.data ?? []} chronicle={chronicle.data}
            loading={assets.isLoading || vulnerabilities.isLoading || risks.isLoading || graph.isLoading}
            error={apiError ? errorMessage(apiError) : undefined}
            onNavigate={setSection} onSelectAsset={(id) => { setSection("Assets"); setSearchText(String(id)); }}
          />}
          {section === "Assets" && <AssetsView assets={filteredAssets} loading={assets.isLoading} search={searchText} onSearch={setSearchText} onNavigate={setSection} />}
          {section === "TerraGraph" && <GraphView data={graph.data} loading={graph.isLoading} error={graph.error ? errorMessage(graph.error) : undefined} />}
          {section === "Chronicle" && <ChronicleView data={chronicle.data} loading={chronicle.isLoading} error={chronicle.error ? errorMessage(chronicle.error) : undefined} />}
          {section === "Threats" && <ThreatsView data={vulnerabilities.data ?? []} loading={vulnerabilities.isLoading} search={searchText} onSearch={setSearchText} />}
          {section === "Risks" && <RisksView data={risks.data ?? []} loading={risks.isLoading} />}
          {section === "Evidence" && <EvidenceView data={evidence.data ?? []} loading={evidence.isLoading} />}
          {!["Overview", "Assets", "TerraGraph", "Chronicle", "Threats", "Risks", "Evidence"].includes(section) && <UnavailableView section={section} />}
        </div>
        <footer className="statusbar"><span><span className={`status-dot ${apiError ? "bad" : ""}`} />{apiError ? "API connection issue" : "Connected to TERRASCAN API"}</span><span>Intelligence freshness <b>Not reported by API</b></span><span>v9.0.4 <span className="status-divider">·</span> Research / pilot</span></footer>
      </section>
      {mobileNav && <button className="mobile-scrim" aria-label="Close menu" onClick={() => setMobileNav(false)} />}
      {commandOpen && <div className="command-scrim" role="presentation" onMouseDown={(event) => event.target === event.currentTarget && setCommandOpen(false)}><section className="command-dialog" role="dialog" aria-modal="true" aria-label="Command palette">
        <div className="command-input"><Command size={17} /><input autoFocus aria-label="Search pages and assets" placeholder="Search pages and assets…" value={commandQuery} onChange={(event) => setCommandQuery(event.target.value)} onKeyDown={(event) => {
          if (event.key === "Enter") {
            if (matchingPages[0]) setSection(matchingPages[0].label);
            else if (matchingCommandAssets[0]) {
              setSection("Assets");
              setSearchText(String(matchingCommandAssets[0].id));
            }
            setCommandOpen(false);
          }
        }} /><kbd>ESC</kbd></div>
        <div className="command-label">NAVIGATION</div>
        {matchingPages.map(({ label, icon: Icon }) => <button className="command-result" key={label} onClick={() => { setSection(label); setCommandOpen(false); }}><Icon size={16} /><span>{label}</span><ArrowRight size={14} /></button>)}
        {matchingCommandAssets.map((asset) => <button className="command-result" key={`asset-${asset.id}`} onClick={() => { setSection("Assets"); setSearchText(String(asset.id)); setCommandOpen(false); }}><Boxes size={16} /><span>{asset.value}<small>{asset.type} · ID {asset.id}</small></span><ArrowRight size={14} /></button>)}
        {!matchingPages.length && !matchingCommandAssets.length && <div className="command-empty">No pages or assets match this query.</div>}
      </section></div>}
    </main>
  );
}

function PageHeader({ eyebrow, title, description, action }: { eyebrow: string; title: string; description: string; action?: React.ReactNode }) {
  return <div className="page-header"><div><div className="eyebrow">{eyebrow}</div><h1>{title}</h1><p>{description}</p></div>{action}</div>;
}

function Overview({ assets, vulnerabilities, risks, graph, evidence, chronicle, loading, error, onNavigate, onSelectAsset }: {
  assets: Asset[]; vulnerabilities: Vulnerability[]; risks: RiskFinding[]; graph?: GraphData; evidence: Evidence[]; chronicle?: Chronicle; loading: boolean; error?: string;
  onNavigate: (section: Section) => void; onSelectAsset: (id: number) => void;
}) {
  const events = chronicle?.events ?? chronicle?.timeline ?? [];
  const criticalAssets = assets.filter((item) => item.criticality >= 4).length;
  const kevCount = vulnerabilities.filter((item) => item.kev).length;
  const sortedRisks = [...risks].sort((a, b) => b.score - a.score).slice(0, 5);
  return <div className="page">
    <PageHeader eyebrow="EXPOSURE INTELLIGENCE / OVERVIEW" title="Exposure overview" description="Evidence-backed view of authorised infrastructure and current threat context." action={<div className="range-control"><span>Current inventory</span><ChevronDown size={14} /></div>} />
    {!error && !loading && !assets.length && <div className="empty-banner"><Compass size={18} /><span>No assets have been registered for this organisation.</span><button onClick={() => onNavigate("Assets")}>Open inventory <ArrowRight size={14} /></button></div>}
    <div className="metric-strip">
      <Metric label="Observed assets" value={loading ? "—" : assets.length} detail={assets.length ? `${new Set(assets.map((asset) => asset.type)).size} recorded asset types` : "No inventory records"} icon={<Boxes size={16} />} />
      <Metric label="Criticality ≥ 4" value={loading ? "—" : criticalAssets} detail="Based on asset criticality field" icon={<AlertTriangle size={16} />} tone="warning" />
      <Metric label="KEV catalogue" value={loading ? "—" : kevCount} detail={vulnerabilities.length ? `${vulnerabilities.length} vulnerability records` : "No intelligence records"} icon={<ShieldAlert size={16} />} tone="critical" />
      <Metric label="Evidence records" value={loading ? "—" : evidence.length} detail="Provenance metadata available" icon={<FileSearch size={16} />} tone="info" />
    </div>
    <div className="posture-strip" aria-label="Exposure posture summary">
      <div className="posture-primary">
        <span className="posture-label">Exposure posture</span>
        <div className="posture-state"><span className={criticalAssets ? "posture-dot elevated" : "posture-dot"} /><strong>{loading ? "Checking" : criticalAssets ? "Elevated" : assets.length ? "Monitored" : "No data"}</strong></div>
        <p>{loading ? "Reading the selected workspace." : criticalAssets ? `${criticalAssets} assets have criticality 4 or 5.` : assets.length ? "No assets in the loaded inventory meet the criticality threshold." : "Register authorised assets to establish a posture."}</p>
      </div>
      <div className="posture-facts">
        <span><small>Relationship coverage</small><b>{graph ? `${graph.edges.length} ${graph.edges.length === 1 ? "link" : "links"}` : "Unavailable"}</b></span>
        <span><small>Recent change events</small><b>{events.length} {events.length === 1 ? "event" : "events"}</b></span>
        <span><small>Evidence records</small><b>{evidence.length} {evidence.length === 1 ? "record" : "records"}</b></span>
      </div>
    </div>
    <div className="overview-grid">
      <section className="panel landscape-panel">
        <div className="panel-heading"><div><h2>Exposure landscape</h2><p>Authorised assets and observed relationships</p></div><button className="text-button" onClick={() => onNavigate("TerraGraph")}>Explore graph <ArrowRight size={14} /></button></div>
        <div className="landscape-graph">{graph?.nodes.length ? <GraphPanel data={graph} compact /> : <div className="graph-empty"><Network size={21} /><span>{loading ? "Loading infrastructure graph…" : "No authorised relationships to visualise."}</span>{!loading && <small>Register assets and evidence-backed relationships to populate TerraGraph.</small>}</div>}</div>
        <div className="landscape-legend"><span><i className="legend-node" /> Asset</span><span><i className="legend-edge" /> Observed relationship</span><span className="mono">{graph?.edges.length ?? 0} links / {graph?.nodes.length ?? 0} entities</span></div>
      </section>
      <section className="panel priority-panel">
        <div className="panel-heading"><div><h2>Priority signals</h2><p>Highest heuristic risk scores from API</p></div><button className="icon-button" aria-label="Open risks" onClick={() => onNavigate("Risks")}><ArrowRight size={16} /></button></div>
        {sortedRisks.length ? <div className="signal-list">{sortedRisks.map((risk) => <button className="signal-row" key={risk.cve_id} onClick={() => onNavigate("Risks")}><span className={`severity-mark ${risk.band.toLowerCase()}`} /><span className="signal-name"><b className="mono">{risk.cve_id}</b><small>{risk.vendor || "Vendor unavailable"} {risk.product || ""}</small></span><span className="signal-score">{risk.score}<small>score</small></span></button>)}</div> : <EmptyInline loading={loading} text="No risk records returned by the API." />}
        <button className="panel-link" onClick={() => onNavigate("Risks")}>View risk analysis <ArrowRight size={14} /></button>
      </section>
      <section className="panel changes-panel">
        <div className="panel-heading"><div><h2>Recent observations</h2><p>Events reported by TerraChronicle</p></div><button className="text-button" onClick={() => onNavigate("Chronicle")}>Timeline <ArrowRight size={14} /></button></div>
        {events.length ? <div className="timeline-list">{events.slice(0, 5).map((event, index) => <div className="timeline-row" key={event.id ?? index}><span className="timeline-pin" /><span><b>{event.category ?? event.type ?? event.event_type ?? "Observation"}</b><small>{event.summary ?? event.asset ?? (event.asset_id ? `Asset ${event.asset_id}` : "Infrastructure event")}</small></span><time>{formatDate(event.timestamp ?? event.observed_at)}</time></div>)}</div> : <EmptyInline loading={loading} text="No dated infrastructure changes are available." />}
      </section>
      <section className="panel inventory-panel">
        <div className="panel-heading"><div><h2>Inventory sample</h2><p>Latest assets from the selected organisation</p></div><button className="text-button" onClick={() => onNavigate("Assets")}>All assets <ArrowRight size={14} /></button></div>
        {assets.length ? <div className="compact-table"><div className="table-head"><span>ASSET</span><span>TYPE</span><span>CRITICALITY</span></div>{assets.slice(0, 5).map((asset) => <button className="table-row" key={asset.id} onClick={() => onSelectAsset(asset.id)}><span className="asset-name"><span className="asset-dot" />{asset.value}</span><span>{asset.type}</span><span className="criticality">{asset.criticality}<span>/ 5</span></span></button>)}</div> : <EmptyInline loading={loading} text="Asset inventory is empty." />}
      </section>
    </div>
  </div>;
}

function Metric({ label, value, detail, icon, tone = "default" }: { label: string; value: React.ReactNode; detail: string; icon: React.ReactNode; tone?: string }) {
  return <section className={`metric metric-${tone}`}><div className="metric-top"><span>{label}</span><span className="metric-icon">{icon}</span></div><div className="metric-value">{value}</div><div className="metric-detail">{detail}</div></section>;
}

function EmptyInline({ loading, text }: { loading: boolean; text: string }) {
  return <div className="empty-inline">{loading ? "Loading API data…" : text}</div>;
}

function AssetsView({ assets, loading, search, onSearch, onNavigate }: { assets: Asset[]; loading: boolean; search: string; onSearch: (value: string) => void; onNavigate: (section: Section) => void }) {
  const [sort, setSort] = useState<"value" | "criticality">("criticality");
  const ordered = [...assets].sort((a, b) => sort === "value" ? a.value.localeCompare(b.value) : b.criticality - a.criticality);
  return <div className="page"><PageHeader eyebrow="ASSET INTELLIGENCE" title="Asset inventory" description="Authorised infrastructure records returned by the TERRASCAN API." action={<button className="outline-button" onClick={() => onNavigate("TerraGraph")}><Network size={15} /> Explore graph</button>} />
    <section className="panel data-panel"><div className="table-toolbar"><label className="table-search"><Search size={15} /><input aria-label="Search assets" placeholder="Search assets, types or notes…" value={search} onChange={(event) => onSearch(event.target.value)} /><kbd>/</kbd></label><button className="outline-button" onClick={() => setSort((value) => value === "value" ? "criticality" : "value")}><SlidersHorizontal size={15} /> Sort: {sort === "value" ? "Name" : "Criticality"}</button></div>
      <div className="table-scroll"><table><thead><tr><th>Asset</th><th>Type</th><th>Criticality</th><th>Authorisation</th><th>Notes</th></tr></thead><tbody>{ordered.map((asset) => <tr key={asset.id}><td><span className="asset-cell"><span className="asset-dot" /><span><b>{asset.value}</b><small className="mono">ID {asset.id}</small></span></span></td><td>{asset.type}</td><td><span className="criticality">{asset.criticality}<span>/ 5</span></span></td><td><span className={`auth-state ${asset.authorised ? "authorised" : "unauthorised"}`}>{asset.authorised ? "Authorised" : "Not authorised"}</span></td><td className="notes-cell">{asset.notes || "—"}</td></tr>)}</tbody></table></div>
      {!loading && !ordered.length && <div className="table-empty">{search ? "No assets match this search." : "No assets have been registered for this organisation."}</div>}
      {loading && <div className="table-empty">Loading authorised asset inventory…</div>}
      <div className="table-footer"><span>{ordered.length} assets {search && "matching search"}</span><span>Data provided by TERRASCAN API</span></div>
    </section>
  </div>;
}

function GraphView({ data, loading, error }: { data?: GraphData; loading: boolean; error?: string }) {
  return <div className="page graph-page"><PageHeader eyebrow="TERRAGRAPH / RELATIONSHIPS" title="Infrastructure graph" description="Observed, evidence-backed relationships between authorised assets. Certificate association is not proof of ownership." action={<span className="graph-count">{data?.nodes.length ?? 0} entities <i /> {data?.edges.length ?? 0} relationships</span>} />
    <section className="panel graph-workspace">{loading ? <div className="graph-empty">Loading graph data…</div> : error ? <div className="graph-empty graph-error"><AlertTriangle size={18} />{error}</div> : data?.nodes.length ? <GraphPanel data={data} /> : <div className="graph-empty"><Network size={24} /><b>No graph data for this organisation</b><span>Add authorised assets and relationships through the existing API.</span></div>}</section>
    <div className="graph-note"><span className="legend-edge" /> Solid edges represent API-returned relationships. {data?.edges.some((edge) => edge.evidence_ref) ? "Evidence references are available on selected edges." : "The current graph response does not expose evidence content."}</div>
  </div>;
}

function ChronicleView({ data, loading, error }: { data?: Chronicle; loading: boolean; error?: string }) {
  const events = data?.events ?? data?.timeline ?? [];
  return <div className="page"><PageHeader eyebrow="TERRACHRONICLE / TEMPORAL INTELLIGENCE" title="Infrastructure history" description="Historical observations reported by the organisation Chronicle endpoint." action={<span className="graph-count">{events.length} events</span>} />
    <section className="panel chronicle-panel">{loading ? <div className="table-empty">Loading chronology…</div> : error ? <div className="table-empty error-text">{error}</div> : events.length ? <div className="chronicle-list">{events.map((event, index) => <article className="chronicle-event" key={event.id ?? index}><div className="chronicle-rail"><span /></div><div className="chronicle-body"><div className="chronicle-title"><b>{event.category ?? event.type ?? event.event_type ?? "Observation"}</b><time>{formatDate(event.timestamp ?? event.observed_at)}</time></div><p>{event.summary || event.details || event.asset || (event.asset_id ? `Asset ${event.asset_id}` : "No event detail in API response.")}</p><div className="chronicle-meta"><span>Source: {event.source || "not reported"}</span>{typeof event.confidence === "number" && <span>Confidence {Math.round(event.confidence * 100)}%</span>}</div></div></article>)}</div> : <div className="table-empty">No timeline events are available for the selected organisation.</div>}</section>
    <div className="notice"><CircleHelp size={16} /><span>Absence of a recent observation is not proof that an asset or relationship was removed.</span></div>
  </div>;
}

function ThreatsView({ data, loading, search, onSearch }: { data: Vulnerability[]; loading: boolean; search: string; onSearch: (value: string) => void }) {
  const filtered = data.filter((item) => `${item.cve_id} ${item.vendor ?? ""} ${item.product ?? ""} ${item.description ?? ""}`.toLowerCase().includes(search.toLowerCase()));
  return <div className="page"><PageHeader eyebrow="TERRASIGNAL / THREAT INTELLIGENCE" title="Vulnerability catalogue" description="CVE, KEV and EPSS fields as returned by the configured intelligence feed." /><section className="panel data-panel"><div className="table-toolbar"><label className="table-search"><Search size={15} /><input aria-label="Search vulnerabilities" placeholder="Search CVE, vendor or product…" value={search} onChange={(event) => onSearch(event.target.value)} /></label><span className="graph-count">{filtered.length} records</span></div>
    <div className="table-scroll"><table><thead><tr><th>Identifier</th><th>Vendor / product</th><th>KEV</th><th>EPSS</th><th>Added</th></tr></thead><tbody>{filtered.map((item) => <tr key={item.cve_id}><td className="mono cve-cell">{item.cve_id}<small>{item.description || "Description not supplied by API"}</small></td><td>{[item.vendor, item.product].filter(Boolean).join(" / ") || "—"}</td><td>{item.kev ? <span className="auth-state unauthorised">CISA KEV</span> : "—"}</td><td className="mono">{typeof item.epss === "number" ? `${(item.epss * 100).toFixed(2)}%` : "—"}</td><td>{item.date_added || "—"}</td></tr>)}</tbody></table></div>{loading && <div className="table-empty">Loading vulnerability catalogue…</div>}{!loading && !filtered.length && <div className="table-empty">No vulnerability records match this search.</div>}</section></div>;
}

function RisksView({ data, loading }: { data: RiskFinding[]; loading: boolean }) {
  const items = [...data].sort((a, b) => b.score - a.score);
  return <div className="page"><PageHeader eyebrow="TERRAPREDICT / PRIORITISATION" title="Risk prioritisation" description="API-calculated heuristic scores; these are not calibrated probabilities or confirmed exploitability." /><section className="panel data-panel"><div className="table-toolbar"><span className="table-caption">Risk score and severity are calculated by the existing backend.</span><span className="graph-count">{items.length} findings</span></div><div className="table-scroll"><table><thead><tr><th>CVE</th><th>Severity band</th><th>Score</th><th>KEV</th><th>Vendor / product</th></tr></thead><tbody>{items.map((item) => <tr key={item.cve_id}><td className="mono cve-cell">{item.cve_id}</td><td><span className={`severity-label ${(item.band || "unknown").toLowerCase()}`}>{item.band || "Unspecified"}</span></td><td className="mono">{item.score}</td><td>{item.kev ? "Listed" : "Not listed"}</td><td>{[item.vendor, item.product].filter(Boolean).join(" / ") || "—"}</td></tr>)}</tbody></table></div>{loading && <div className="table-empty">Loading risk analysis…</div>}{!loading && !items.length && <div className="table-empty">No risk findings have been returned by the API.</div>}</section></div>;
}

function EvidenceView({ data, loading }: { data: Evidence[]; loading: boolean }) {
  return <div className="page"><PageHeader eyebrow="TERRAEXPLAIN / PROVENANCE" title="Evidence register" description="Evidence metadata and content fingerprints. Raw evidence content is not returned by the list endpoint." /><section className="panel data-panel"><div className="table-scroll"><table><thead><tr><th>Evidence</th><th>Asset</th><th>Source</th><th>Confidence</th><th>Observed</th><th>SHA-256</th></tr></thead><tbody>{data.map((item) => <tr key={item.id}><td><b>{item.evidence_type}</b><small className="subline">Record {item.id}</small></td><td>{item.asset_id ?? "Organisation"}</td><td>{item.source_uri ? <a href={item.source_uri} target="_blank" rel="noreferrer">{item.source}</a> : item.source}</td><td>{Math.round(item.confidence * 100)}%</td><td>{formatDate(item.observed_at)}</td><td className="mono hash-cell">{item.content_sha256}</td></tr>)}</tbody></table></div>{loading && <div className="table-empty">Loading evidence records…</div>}{!loading && !data.length && <div className="table-empty">No evidence records are available for this organisation.</div>}</section></div>;
}

function UnavailableView({ section }: { section: Section }) {
  const copy: Record<string, string> = {
    Remediation: "The API does not currently provide remediation ownership, workflow status, or verification endpoints. No remediation actions are simulated.",
    TerraAgent: "No assistant endpoint is defined in the current API schema. Evidence-backed assistant responses are unavailable.",
    Reports: "Report generation and export endpoints are not defined in the current API schema.",
    Administration: "User, membership, role, and organisation administration endpoints are not available in the current frontend integration.",
  };
  return <div className="page"><PageHeader eyebrow="WORKSPACE / CAPABILITY STATUS" title={section} description="This workspace is reserved for a supported backend capability." /><section className="unavailable-card"><div className="unavailable-icon"><CircleHelp size={20} /></div><div><h2>Feature unavailable</h2><p>{copy[section]}</p><span>Nothing is simulated or written by this interface.</span></div></section></div>;
}
