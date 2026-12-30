import os
import pandas as pd
import requests
import streamlit as st
import plotly.express as px
import plotly.graph_objects as go

st.set_page_config(page_title="TERRASCAN", page_icon="🛡️", layout="wide")
API = os.getenv("TERRASCAN_API_URL", "http://127.0.0.1:8000")

st.title("🛡️ TERRASCAN")
st.caption("Adaptive Cyber Exposure Intelligence · TERRASCAN 9.0.4 development build (heuristic triage; not production-certified)")

def auth_headers():
    key = st.session_state.get("api_key", "").strip()
    return {"X-API-Key": key} if key else {}

def _format_http_error(exc: Exception) -> str:
    response = getattr(exc, "response", None)
    if response is not None:
        try:
            payload = response.json()
        except ValueError:
            payload = None
        if isinstance(payload, dict) and payload.get("detail"):
            return f"HTTP {response.status_code}: {payload['detail']}"
        return f"HTTP {response.status_code}: {response.reason}"
    return str(exc)

def check_health():
    try:
        r = requests.get(API + "/health", timeout=4)
        r.raise_for_status()
        return r.json(), None
    except Exception as exc:
        return None, str(exc)

def probe_auth():
    try:
        r = requests.get(API + "/organisations", headers=auth_headers(), timeout=5)
        return r.status_code, r.text
    except Exception as exc:
        return None, str(exc)

def get(path, default=None):
    try:
        r = requests.get(API + path, headers=auth_headers(), timeout=8)
        r.raise_for_status()
        return r.json()
    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else None
        if status == 401:
            st.warning("Authentication required (HTTP 401). Enter your `TERRASCAN_API_KEY` from `.env` in the left sidebar.")
        else:
            st.error(f"API error on `{path}`: {_format_http_error(exc)}")
        return [] if default is None else default
    except Exception as exc:
        st.error(f"API unavailable on `{path}`: {exc}")
        return [] if default is None else default

def post(path, payload=None):
    r = requests.post(API + path, json=payload or {}, headers=auth_headers(), timeout=60)
    r.raise_for_status()
    return r.json()

health_data, health_err = check_health()

with st.sidebar:
    st.header("Connection")
    if health_data:
        st.success(f"API online · v{health_data.get('version', '?')}")
    else:
        st.error(f"API unreachable ({health_err})")
    st.text_input("API key (X-API-Key)", type="password", key="api_key",
                  help="Must match TERRASCAN_API_KEY in your .env file.")
    st.caption(f"API: {API}")
    st.caption("Generate a key with `.\\scripts\\generate-api-key.ps1`, save it as `TERRASCAN_API_KEY` in `.env`, restart the API, then paste it above.")
    st.divider()
    st.markdown("**Scope**")
    st.info("Use only assets your organisation owns or is explicitly authorised to assess.")

if not health_data:
    st.error(
        "The TERRASCAN API is not reachable right now. Start it in Terminal 1 with:\n\n"
        "`$env:PYTHONPATH = \"$PWD\\src\"; uvicorn terrascan.api:app --reload`"
    )
    st.stop()

auth_status, _ = probe_auth()
if auth_status == 401:
    st.warning(
        "**API is running, waiting for authentication (`401 Unauthorized`).**\n\n"
        "This is expected security behaviour — protected endpoints reject requests without a matching `X-API-Key`.\n\n"
        "1. Open your `.env` file (or generate a strong key using `.\\scripts\\generate-api-key.ps1`).\n"
        "2. Copy the value of `TERRASCAN_API_KEY` (without quotes).\n"
        "3. Paste it into **API key (X-API-Key)** in the left sidebar."
    )
    st.stop()
elif auth_status is None or auth_status >= 400:
    st.error(f"Unable to verify API session (status={auth_status}). Check the API terminal logs.")
    st.stop()

tabs = st.tabs(["Overview", "Vulnerability intelligence", "Asset inventory", "Observations", "TerraGraph", "TerraChronicle", "Evidence ledger", "Applicability & Priority"])

with tabs[0]:
    vulns = get("/risk")
    assets = get("/assets")
    obs = get("/observations")
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Tracked assets", len(assets))
    c2.metric("KEV records", len(vulns))
    c3.metric("Observations", len(obs))
    c4.metric("High / critical risks", sum(x["band"] in ("high", "critical") for x in vulns))
    if vulns:
        df = pd.DataFrame(vulns)
        st.subheader("Highest-priority vulnerability intelligence")
        st.dataframe(df[["cve_id", "vendor", "product", "kev", "epss", "score", "band"]],
                     use_container_width=True, hide_index=True)
        st.plotly_chart(px.histogram(df, x="band", title="Risk band distribution"),
                        use_container_width=True)
    else:
        st.info("No vulnerability intelligence loaded. Use the sync action in the Vulnerability tab.")

with tabs[1]:
    st.subheader("Public vulnerability intelligence")
    st.write("Synchronise CISA KEV entries and matching FIRST EPSS scores.")
    if st.button("Synchronise CISA KEV + FIRST EPSS", type="primary"):
        try:
            result = post("/intelligence/sync")
            st.success(f"Sync complete: {result}")
            st.rerun()
        except Exception as exc:
            st.error(f"Sync failed: {exc}")
    rows = get("/vulnerabilities?limit=500")
    if rows:
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
    else:
        st.caption("No records yet.")

with tabs[2]:
    st.subheader("Authorised asset inventory")
    orgs = get("/organisations")
    with st.form("org_form"):
        st.markdown("**Create organisation**")
        org_name = st.text_input("Organisation name")
        org_submit = st.form_submit_button("Create organisation")
    if org_submit:
        try:
            st.success(post("/organisations", {"name": org_name}))
            st.rerun()
        except Exception as exc:
            st.error(str(exc))
    if orgs:
        org_options = {f'{x["name"]} (#{x["id"]})': x["id"] for x in orgs}
        with st.form("asset_form"):
            st.markdown("**Register an authorised asset**")
            selected = st.selectbox("Organisation", list(org_options))
            asset_type = st.selectbox("Asset type", ["domain", "subdomain", "ip", "service", "application"])
            value = st.text_input("Asset identifier")
            criticality = st.slider("Business criticality", 1, 5, 3)
            notes = st.text_area("Notes")
            authorised = st.checkbox("I confirm this asset is owned by or authorised for this organisation.")
            submit = st.form_submit_button("Register asset")
        if submit:
            try:
                result = post("/assets", {"organisation_id": org_options[selected],
                    "asset_type": asset_type, "value": value, "criticality": criticality,
                    "notes": notes, "authorised": authorised})
                st.success(result); st.rerun()
            except Exception as exc:
                st.error(str(exc))
    current = get("/assets")
    if current:
        st.dataframe(pd.DataFrame(current), use_container_width=True, hide_index=True)

with tabs[3]:
    st.subheader("Historical observations")
    current = get("/assets")
    if current:
        labels = {f'{a["value"]} (#{a["id"]})': a["id"] for a in current}
        with st.form("obs_form"):
            asset_label = st.selectbox("Asset", list(labels))
            source = st.text_input("Source", "analyst")
            event_type = st.selectbox("Event type", ["asset_seen", "configuration_change",
                "certificate_observed", "service_inventory_updated", "analyst_note"])
            details = st.text_area("Evidence / details")
            confidence = st.slider("Evidence confidence", 0.0, 1.0, 0.8)
            submit_obs = st.form_submit_button("Record observation")
        if submit_obs:
            try:
                result = post("/observations", {"asset_id": labels[asset_label],
                    "source": source, "event_type": event_type,
                    "details": details, "confidence": confidence})
                st.success(result); st.rerun()
            except Exception as exc:
                st.error(str(exc))
    observations = get("/observations")
    if observations:
        st.dataframe(pd.DataFrame(observations), use_container_width=True, hide_index=True)


with tabs[4]:
    st.subheader("TerraGraph — Temporal asset relationship graph")
    orgs = get("/organisations")
    if orgs:
        chosen = st.selectbox("Organisation for graph", orgs, format_func=lambda x: f'{x["name"]} (#{x["id"]})', key="graph_org")
        snap = get(f'/graph/{chosen["id"]}/terragraph')
        if isinstance(snap, dict):
            nodes, edges = snap.get("nodes", []), snap.get("edges", [])
            counts = snap.get("assertion_counts", {})
            c1, c2, c3, c4 = st.columns(4)
            c1.metric("Authorised nodes", snap.get("node_count", 0))
            c2.metric("Active relationships", snap.get("active_edge_count", 0))
            c3.metric("Observed facts", counts.get("observed_fact", 0))
            c4.metric("Evidence completeness", f'{snap.get("evidence_completeness", 0.0):.0%}')
            for warning in snap.get("warnings", []):
                st.warning(warning)
            if nodes:
                node_pos = {n["id"]: (n["x"], n["y"]) for n in nodes}
                node_labels = {n["id"]: n["label"] for n in nodes}
                xs = [n["x"] for n in nodes]
                ys = [n["y"] for n in nodes]
                span_x = max(max(xs) - min(xs), 1.2)
                span_y = max(max(ys) - min(ys), 1.0)
                pad_x = span_x * 0.28
                pad_y = span_y * 0.35

                fig = go.Figure()
                edge_colors = {
                    "observed_fact": "#4caf50",
                    "inferred_relationship": "#ffb300",
                    "unverified_possibility": "#ef5350",
                }
                for cls_name, color in edge_colors.items():
                    ex, ey, mid_x, mid_y, mid_text = [], [], [], [], []
                    for e in edges:
                        if e.get("assertion_class") != cls_name:
                            continue
                        if e["source"] in node_pos and e["target"] in node_pos:
                            x0, y0 = node_pos[e["source"]]
                            x1, y1 = node_pos[e["target"]]
                            ex.extend([x0, x1, None])
                            ey.extend([y0, y1, None])
                            mid_x.append((x0 + x1) / 2)
                            mid_y.append((y0 + y1) / 2)
                            mid_text.append(
                                f'{node_labels.get(e["source"], e["source"])} → '
                                f'{node_labels.get(e["target"], e["target"])}<br>'
                                f'type: {e.get("type")} | conf: {e.get("confidence")}<br>'
                                f'evidence: {e.get("evidence_ref") or "none"}'
                            )
                    if ex:
                        fig.add_trace(go.Scatter(
                            x=ex, y=ey, mode="lines",
                            line=dict(width=3, color=color),
                            name=cls_name.replace("_", " "),
                            hoverinfo="none",
                        ))
                        fig.add_trace(go.Scatter(
                            x=mid_x, y=mid_y, mode="markers",
                            marker=dict(size=9, color=color, symbol="diamond"),
                            hovertext=mid_text,
                            hoverinfo="text",
                            showlegend=False,
                        ))
                fig.add_trace(go.Scatter(
                    x=xs,
                    y=ys,
                    mode="markers+text",
                    text=[n["label"] for n in nodes],
                    textposition="top center",
                    textfont=dict(size=12),
                    cliponaxis=False,
                    marker=dict(
                        size=[18 + n["criticality"] * 4 for n in nodes],
                        color=[n["temporal_exposure_score"] for n in nodes],
                        colorscale="YlOrRd",
                        cmin=0,
                        cmax=100,
                        line=dict(width=2, color="rgba(255,255,255,0.85)"),
                        showscale=True,
                        colorbar=dict(title=dict(text="Exposure"), x=1.03, len=0.82),
                    ),
                    hovertext=[
                        f'{n["label"]} ({n["type"]})<br>criticality: {n["criticality"]}/5<br>temporal exposure: {n["temporal_exposure_score"]}'
                        for n in nodes
                    ],
                    hoverinfo="text",
                    name="Authorised assets",
                ))
                fig.update_layout(
                    height=480,
                    showlegend=True,
                    legend=dict(
                        orientation="h",
                        yanchor="bottom",
                        y=1.06,
                        xanchor="left",
                        x=0.0,
                    ),
                    xaxis=dict(visible=False, range=[min(xs) - pad_x, max(xs) + pad_x]),
                    yaxis=dict(visible=False, range=[min(ys) - pad_y, max(ys) + pad_y]),
                    margin=dict(l=24, r=100, t=58, b=24),
                )
                st.plotly_chart(fig, use_container_width=True)
            if edges:
                st.markdown("**Relationship provenance & epistemic classification**")
                st.dataframe(pd.DataFrame(edges), use_container_width=True, hide_index=True)
                st.markdown("**Node exposure & structural centrality**")
                st.dataframe(pd.DataFrame(nodes)[["id", "label", "type", "criticality", "degree_centrality", "betweenness_centrality", "temporal_exposure_score"]],
                             use_container_width=True, hide_index=True)
            else:
                st.info("No relationships recorded yet. Add relationships through POST /relationships in the API docs.")
    else:
        st.info("Create an organisation and register authorised assets first.")

with tabs[5]:
    st.subheader("TerraChronicle — Historical infrastructure intelligence")
    st.caption("Tracks how your authorised exposure surface evolved and highlights transient changes missed by a single point-in-time snapshot.")
    orgs = get("/organisations")
    if orgs:
        chosen = st.selectbox("Organisation for chronicle", orgs, format_func=lambda x: f'{x["name"]} (#{x["id"]})', key="chronicle_org")
        stale_days = st.slider("Stale asset threshold (days without observation)", 7, 180, 30)
        report = get(f'/organisations/{chosen["id"]}/chronicle?stale_after_days={stale_days}')
        if isinstance(report, dict):
            svt = report.get("static_vs_temporal", {})
            c1, c2, c3, c4 = st.columns(4)
            c1.metric("Timeline events", report.get("event_count", 0))
            c2.metric("Transient relationships", svt.get("transient_relationship_count", 0))
            c3.metric("Never-observed assets", len(report.get("never_observed_assets", [])))
            c4.metric("Stale assets", len(report.get("stale_assets", [])))
            for spot in svt.get("static_snapshot_blind_spots", []):
                st.info(spot)
            events = report.get("events", [])
            if events:
                ev_df = pd.DataFrame(events)
                st.plotly_chart(px.histogram(ev_df, x="category", title="Recorded historical events by category"),
                                use_container_width=True)
                st.dataframe(ev_df, use_container_width=True, hide_index=True)
            else:
                st.info("No historical events recorded in the selected window yet.")
    else:
        st.info("Create an organisation first.")

with tabs[6]:
    st.subheader("Evidence provenance ledger")
    orgs = get("/organisations")
    if orgs:
        chosen = st.selectbox("Organisation for evidence", orgs, format_func=lambda x: f'{x["name"]} (#{x["id"]})', key="evidence_org")
        evidence = get(f'/evidence?organisation_id={chosen["id"]}')
        if evidence:
            st.dataframe(pd.DataFrame(evidence), use_container_width=True, hide_index=True)
        else:
            st.info("No evidence records yet. Add evidence through POST /evidence in the API docs.")
    else:
        st.info("Create an organisation first.")


with tabs[7]:
    st.subheader("Verified vulnerability applicability & relationship-aware prioritisation")
    st.caption("Register observed CPE 2.3 software and add affected-CPE criteria (with optional version bounds) backed by vendor or trusted-source evidence. A match is triage evidence, not proof of exploitability.")
    orgs = get("/organisations")
    assets = get("/assets")
    if orgs:
        chosen = st.selectbox("Organisation for applicability", orgs, format_func=lambda x: f'{x["name"]} (#{x["id"]})', key="app_org")
        authorised = [a for a in assets if a["organisation_id"] == chosen["id"] and a["authorised"]]
        if authorised:
            asset_options = {f'{a["value"]} (#{a["id"]})': a["id"] for a in authorised}
            with st.form("software_cpe_form"):
                st.markdown("**Register observed software**")
                asset_label = st.selectbox("Authorised asset", list(asset_options))
                cpe = st.text_input("CPE 2.3", placeholder="cpe:2.3:a:vendor:product:1.2.3:*:*:*:*:*:*:*")
                source = st.text_input("Inventory source", "analyst")
                evidence_ref = st.text_input("Evidence reference")
                confidence = st.slider("Observation confidence", 0.0, 1.0, 0.8)
                save = st.form_submit_button("Register software CPE")
            if save:
                try:
                    result = post(f'/assets/{asset_options[asset_label]}/software', {"asset_id": asset_options[asset_label], "cpe23": cpe, "source": source, "evidence_ref": evidence_ref, "confidence": confidence})
                    st.success(result); st.rerun()
                except Exception as exc:
                    st.error(str(exc))
        else:
            st.info("Register an explicitly authorised asset first.")
        report = get(f'/organisations/{chosen["id"]}/applicability')
        if isinstance(report, dict):
            st.metric("Software components considered", report.get("software_components_considered", 0))
            matches = report.get("matches", [])
            if matches:
                st.dataframe(pd.DataFrame(matches), use_container_width=True, hide_index=True)
            else:
                st.info("No possible matches yet. Add software CPEs and sourced CVE criteria through the API documentation.")
            with st.expander("Matching limitations"):
                for limitation in report.get("limitations", []):
                    st.write(f"• {limitation}")
        prio = get(f'/organisations/{chosen["id"]}/prioritisation')
        if isinstance(prio, dict) and prio.get("items"):
            st.subheader("Baseline vs TerraGraph relationship-aware prioritisation")
            st.caption(prio.get("methodology", ""))
            st.dataframe(pd.DataFrame(prio["items"])[["asset", "cve_id", "match_status", "match_basis", "baseline_score", "contextual_score", "score_delta", "contextual_band", "relationship_exposure"]],
                         use_container_width=True, hide_index=True)
    else:
        st.info("Create an organisation first.")
