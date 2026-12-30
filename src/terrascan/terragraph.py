"""TerraGraph — temporal, relationship-aware, evidence-backed asset graph engine.

Maintains explicit distinction between:
- ``observed_fact``: high-confidence relationship backed by an evidence reference.
- ``inferred_relationship``: moderate-confidence or analyst/heuristic inference.
- ``unverified_possibility``: low-confidence or uncorroborated association.

Certificate-derived associations never imply organisation ownership.
"""
from __future__ import annotations

from datetime import datetime, timezone
from math import isfinite
from typing import Any

import networkx as nx

from .graph_intelligence import analyse_graph
from .temporal_exposure import _dt, analyse_temporal_exposure

CERTIFICATE_RELATION_KEYWORDS = ("cert", "tls_san", "san_match", "issuer")
INFERRED_RELATION_TYPES = {
    "shares_ip",
    "co_hosted",
    "same_asn",
    "inferred_dependency",
    "likely_calls",
}


def _normalise_moment(value: datetime | str | None) -> datetime:
    return _dt(value) or datetime.now(timezone.utc)


def _is_active_at(edge: dict[str, Any], moment: datetime) -> bool:
    start = _dt(edge.get("valid_from"))
    end = _dt(edge.get("valid_until"))
    if start is not None and start > moment:
        return False
    if end is not None and end <= moment:
        return False
    return True


def is_certificate_relationship(relation_type: str) -> bool:
    rel = str(relation_type or "").strip().lower()
    return any(keyword in rel for keyword in CERTIFICATE_RELATION_KEYWORDS)


def classify_relationship(edge: dict[str, Any]) -> dict[str, Any]:
    """Classify relationship epistemic status and ownership implications."""
    rel_type = str(edge.get("type") or edge.get("relation_type") or "unknown").strip().lower()
    try:
        confidence = float(edge.get("confidence", 0.0))
    except (TypeError, ValueError):
        confidence = 0.0
    if not isfinite(confidence):
        confidence = 0.0
    confidence = min(max(confidence, 0.0), 1.0)
    evidence_ref = str(edge.get("evidence_ref") or "").strip()
    source = str(edge.get("source_system") or edge.get("provenance_source") or "unknown").strip()
    cert_related = is_certificate_relationship(rel_type)

    if cert_related:
        ownership_implied = False
        ownership_note = "Certificate association does not prove organisation ownership."
    elif rel_type in INFERRED_RELATION_TYPES:
        ownership_implied = False
        ownership_note = "Inferred infrastructure association does not confirm shared ownership."
    else:
        ownership_implied = None
        ownership_note = "Relationship describes technical linkage within explicitly authorised assets."

    if confidence >= 0.8 and evidence_ref and rel_type not in INFERRED_RELATION_TYPES and not cert_related:
        assertion_class = "observed_fact"
        epistemic_note = "Supported by high confidence and an explicit evidence reference."
    elif confidence >= 0.5 and (evidence_ref or cert_related or rel_type in INFERRED_RELATION_TYPES):
        assertion_class = "inferred_relationship"
        epistemic_note = (
            "Certificate-based linkage requires independent ownership verification."
            if cert_related
            else "Contextual or inferred link; verify directly before high-impact action."
        )
    else:
        assertion_class = "unverified_possibility"
        epistemic_note = "Low confidence or missing evidence reference; treat as a lead only."

    return {
        "assertion_class": assertion_class,
        "ownership_implied": ownership_implied,
        "ownership_note": ownership_note,
        "epistemic_note": epistemic_note,
        "has_evidence_ref": bool(evidence_ref),
        "certificate_related": cert_related,
        "provenance_source": source,
        "confidence": round(confidence, 4),
    }


def _enrich_edge(edge: dict[str, Any]) -> dict[str, Any]:
    classification = classify_relationship(edge)
    start = _dt(edge.get("valid_from"))
    end = _dt(edge.get("valid_until"))
    return {
        "id": edge.get("id"),
        "source": int(edge["source"]),
        "target": int(edge["target"]),
        "type": str(edge.get("type") or edge.get("relation_type") or "unknown"),
        "confidence": classification["confidence"],
        "evidence_ref": str(edge.get("evidence_ref") or ""),
        "provenance_source": classification["provenance_source"],
        "valid_from": start.isoformat() if start else None,
        "valid_until": end.isoformat() if end else None,
        "assertion_class": classification["assertion_class"],
        "ownership_implied": classification["ownership_implied"],
        "ownership_note": classification["ownership_note"],
        "epistemic_note": classification["epistemic_note"],
        "has_evidence_ref": classification["has_evidence_ref"],
        "certificate_related": classification["certificate_related"],
    }


def _compute_layout(nodes: list[dict[str, Any]], edges: list[dict[str, Any]]) -> dict[int, tuple[float, float]]:
    if not nodes:
        return {}
    graph = nx.Graph()
    for node in nodes:
        graph.add_node(int(node["id"]))
    for edge in edges:
        src, dst = int(edge["source"]), int(edge["target"])
        if src in graph and dst in graph:
            graph.add_edge(src, dst)
    if len(nodes) == 1:
        return {int(nodes[0]["id"]): (0.0, 0.0)}
    if len(nodes) == 2:
        ids = sorted(graph.nodes())
        return {ids[0]: (-0.8, 0.0), ids[1]: (0.8, 0.0)}

    # Lay out each connected component independently so isolated nodes never
    # squash connected clusters into a tiny corner.
    components = sorted(nx.connected_components(graph), key=lambda comp: (-len(comp), min(comp)))
    coords: dict[int, tuple[float, float]] = {}
    x_offset = 0.0
    for comp in components:
        sub = graph.subgraph(comp)
        if len(comp) == 1:
            only_id = next(iter(comp))
            coords[only_id] = (round(x_offset, 4), 0.0)
            x_offset += 1.6
            continue
        if len(comp) == 2:
            a, b = sorted(comp)
            coords[a] = (round(x_offset, 4), 0.45)
            coords[b] = (round(x_offset + 1.4, 4), -0.45)
            x_offset += 2.8
            continue
        sub_pos = nx.spring_layout(sub, seed=42, scale=1.0)
        xs = [float(p[0]) for p in sub_pos.values()]
        min_x, max_x = min(xs), max(xs)
        width = max(max_x - min_x, 0.8)
        for nid, p in sub_pos.items():
            coords[int(nid)] = (round(x_offset + (float(p[0]) - min_x), 4), round(float(p[1]), 4))
        x_offset += width + 1.2
    return coords


def build_terragraph_snapshot(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    *,
    as_of: datetime | str | None = None,
    min_confidence: float = 0.0,
) -> dict[str, Any]:
    """Build a temporal, provenance-enriched TerraGraph snapshot with layout coordinates."""
    if not 0 <= min_confidence <= 1:
        raise ValueError("min_confidence must be between 0 and 1")
    moment = _normalise_moment(as_of)
    valid_ids = {int(n["id"]) for n in nodes}
    active_edges: list[dict[str, Any]] = []
    out_of_period = 0
    below_threshold = 0

    for edge in edges:
        src, dst = int(edge["source"]), int(edge["target"])
        if src not in valid_ids or dst not in valid_ids:
            continue
        if not _is_active_at(edge, moment):
            out_of_period += 1
            continue
        enriched = _enrich_edge(edge)
        if enriched["confidence"] < min_confidence:
            below_threshold += 1
            continue
        active_edges.append(enriched)

    structural = analyse_graph(nodes, active_edges)
    temporal = analyse_temporal_exposure(
        nodes,
        edges,
        as_of=moment,
        min_confidence=max(min_confidence, 0.5),
    )
    layout = _compute_layout(nodes, active_edges)
    structural_by_id = {row["asset_id"]: row for row in structural["nodes"]}
    temporal_by_id = {row["asset_id"]: row for row in temporal["nodes"]}

    enriched_nodes = []
    for node in nodes:
        nid = int(node["id"])
        x, y = layout.get(nid, (0.0, 0.0))
        s_info = structural_by_id.get(nid, {})
        t_info = temporal_by_id.get(nid, {})
        enriched_nodes.append({
            "id": nid,
            "label": str(node.get("label", nid)),
            "type": str(node.get("type", "unknown")),
            "criticality": int(node.get("criticality", 3)),
            "authorised": bool(node.get("authorised", True)),
            "degree_centrality": s_info.get("degree_centrality", 0.0),
            "betweenness_centrality": s_info.get("betweenness_centrality", 0.0),
            "temporal_exposure_score": t_info.get("score", 0.0),
            "temporal_path_asset_ids": t_info.get("path_asset_ids", []),
            "x": x,
            "y": y,
        })

    assertion_counts = {
        "observed_fact": sum(1 for e in active_edges if e["assertion_class"] == "observed_fact"),
        "inferred_relationship": sum(1 for e in active_edges if e["assertion_class"] == "inferred_relationship"),
        "unverified_possibility": sum(1 for e in active_edges if e["assertion_class"] == "unverified_possibility"),
    }
    cert_count = sum(1 for e in active_edges if e["certificate_related"])
    evidence_backed = sum(1 for e in active_edges if e["has_evidence_ref"])
    completeness = round(evidence_backed / len(active_edges), 3) if active_edges else 0.0

    warnings = [
        "Relationships represent structural context within explicitly authorised assets; they do not prove exploitability.",
    ]
    if cert_count:
        warnings.append(
            f"{cert_count} certificate-related relationship(s) included; certificate association never establishes ownership."
        )
    if assertion_counts["unverified_possibility"]:
        warnings.append(
            f"{assertion_counts['unverified_possibility']} edge(s) are classified as unverified_possibility and require analyst verification."
        )

    return {
        "as_of": moment.isoformat(),
        "node_count": len(enriched_nodes),
        "active_edge_count": len(active_edges),
        "out_of_period_edge_count": out_of_period,
        "below_confidence_edge_count": below_threshold,
        "components": structural["components"],
        "assertion_counts": assertion_counts,
        "certificate_edge_count": cert_count,
        "evidence_completeness": completeness,
        "nodes": enriched_nodes,
        "edges": active_edges,
        "warnings": warnings,
        "methodology": (
            "TerraGraph temporal snapshot combining NetworkX structural centrality, "
            "epistemic relationship classification, provenance completeness, and time-valid exposure paths."
        ),
    }


def query_terragraph(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    *,
    root_asset_id: int,
    as_of: datetime | str | None = None,
    min_confidence: float = 0.5,
    max_hops: int = 3,
    relation_types: list[str] | None = None,
    direction: str = "both",
) -> dict[str, Any]:
    """Traverse active TerraGraph relationships from a root asset with evidence paths."""
    if not 0 <= min_confidence <= 1:
        raise ValueError("min_confidence must be between 0 and 1")
    if not 1 <= max_hops <= 10:
        raise ValueError("max_hops must be between 1 and 10")
    if direction not in {"both", "outbound", "inbound"}:
        raise ValueError("direction must be 'both', 'outbound', or 'inbound'")

    nodes_by_id = {int(n["id"]): n for n in nodes}
    if root_asset_id not in nodes_by_id:
        raise KeyError(f"Root asset {root_asset_id} not found in graph")

    moment = _normalise_moment(as_of)
    allowed_types = {t.strip().lower() for t in relation_types if t.strip()} if relation_types else None

    graph = nx.DiGraph()
    for nid, node in nodes_by_id.items():
        graph.add_node(nid, **node)

    active_edges: list[dict[str, Any]] = []
    for edge in edges:
        src, dst = int(edge["source"]), int(edge["target"])
        if src not in nodes_by_id or dst not in nodes_by_id:
            continue
        if not _is_active_at(edge, moment):
            continue
        enriched = _enrich_edge(edge)
        if enriched["confidence"] < min_confidence:
            continue
        if allowed_types and enriched["type"].lower() not in allowed_types:
            continue
        graph.add_edge(src, dst, **enriched)
        active_edges.append(enriched)

    traversal = graph.to_undirected(as_view=True) if direction == "both" else (
        graph if direction == "outbound" else graph.reverse(copy=False)
    )
    lengths = nx.single_source_shortest_path_length(traversal, root_asset_id, cutoff=max_hops)
    paths = nx.single_source_shortest_path(traversal, root_asset_id, cutoff=max_hops)

    reachable = []
    for asset_id, distance in sorted(lengths.items(), key=lambda item: (item[1], item[0])):
        if asset_id == root_asset_id:
            continue
        path = paths[asset_id]
        path_edges = []
        path_confidence = 1.0
        for u, v in zip(path, path[1:]):
            edge_data = graph.get_edge_data(u, v) or graph.get_edge_data(v, u)
            if edge_data:
                path_edges.append({
                    "source": edge_data["source"],
                    "target": edge_data["target"],
                    "type": edge_data["type"],
                    "confidence": edge_data["confidence"],
                    "assertion_class": edge_data["assertion_class"],
                    "evidence_ref": edge_data["evidence_ref"],
                    "ownership_implied": edge_data["ownership_implied"],
                })
                path_confidence *= edge_data["confidence"]
        node = nodes_by_id[asset_id]
        reachable.append({
            "asset_id": asset_id,
            "label": str(node.get("label", asset_id)),
            "type": str(node.get("type", "unknown")),
            "criticality": int(node.get("criticality", 3)),
            "hops": distance,
            "path_asset_ids": path,
            "path_confidence": round(path_confidence, 4),
            "edges": path_edges,
        })

    subgraph_ids = set(lengths.keys())
    subgraph_edges = [e for e in active_edges if e["source"] in subgraph_ids and e["target"] in subgraph_ids]

    return {
        "root_asset_id": root_asset_id,
        "root_label": str(nodes_by_id[root_asset_id].get("label", root_asset_id)),
        "as_of": moment.isoformat(),
        "direction": direction,
        "min_confidence": min_confidence,
        "max_hops": max_hops,
        "reachable_count": len(reachable),
        "reachable": reachable,
        "subgraph_edge_count": len(subgraph_edges),
        "interpretation": "Graph query results reflect authorised, time-valid relationships only — not proof of exploitability or ownership.",
    }


def diff_terragraph_snapshots(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    *,
    before: datetime | str,
    after: datetime | str,
    min_confidence: float = 0.0,
) -> dict[str, Any]:
    """Compare active TerraGraph edges between two timestamps."""
    t_before = _normalise_moment(before)
    t_after = _normalise_moment(after)
    if t_before > t_after:
        raise ValueError("before timestamp must be earlier than or equal to after timestamp")
    if not 0 <= min_confidence <= 1:
        raise ValueError("min_confidence must be between 0 and 1")

    valid_ids = {int(n["id"]) for n in nodes}

    def _edge_map(moment: datetime) -> dict[tuple[int, int, str], dict[str, Any]]:
        result: dict[tuple[int, int, str], dict[str, Any]] = {}
        for edge in edges:
            src, dst = int(edge["source"]), int(edge["target"])
            if src not in valid_ids or dst not in valid_ids:
                continue
            if not _is_active_at(edge, moment):
                continue
            enriched = _enrich_edge(edge)
            if enriched["confidence"] < min_confidence:
                continue
            key = (src, dst, enriched["type"])
            # Keep the highest-confidence record if historical duplicates exist for the same key.
            if key not in result or enriched["confidence"] > result[key]["confidence"]:
                result[key] = enriched
        return result

    map_before = _edge_map(t_before)
    map_after = _edge_map(t_after)
    keys_before = set(map_before)
    keys_after = set(map_after)

    added = [map_after[k] for k in sorted(keys_after - keys_before)]
    removed = [map_before[k] for k in sorted(keys_before - keys_after)]
    changed = []
    persisting = 0
    for k in sorted(keys_before & keys_after):
        old_e, new_e = map_before[k], map_after[k]
        if round(old_e["confidence"], 4) != round(new_e["confidence"], 4) or old_e["evidence_ref"] != new_e["evidence_ref"]:
            changed.append({
                "source": k[0],
                "target": k[1],
                "type": k[2],
                "before_confidence": old_e["confidence"],
                "after_confidence": new_e["confidence"],
                "before_assertion_class": old_e["assertion_class"],
                "after_assertion_class": new_e["assertion_class"],
                "evidence_ref": new_e["evidence_ref"],
            })
        else:
            persisting += 1

    return {
        "before": t_before.isoformat(),
        "after": t_after.isoformat(),
        "before_edge_count": len(map_before),
        "after_edge_count": len(map_after),
        "added_edges": added,
        "removed_edges": removed,
        "changed_edges": changed,
        "persisting_edge_count": persisting,
        "summary": (
            f"{len(added)} relationship(s) added, {len(removed)} removed, "
            f"{len(changed)} modified, {persisting} persisting between snapshots."
        ),
    }
