"""Time-aware, confidence-weighted exposure propagation over authorised asset graphs.

This is a prioritisation signal, not a claim that an asset is exploitable or compromised.
"""
from __future__ import annotations
from datetime import datetime, timezone
from math import isfinite
from typing import Any


def _dt(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        parsed = value
    else:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def analyse_temporal_exposure(
    nodes: list[dict], edges: list[dict], *, as_of: datetime | None = None,
    min_confidence: float = 0.5, max_hops: int = 5, hop_decay: float = 0.7,
) -> dict:
    """Propagate business-criticality context along currently valid directed edges.

    For each reachable node, retain the strongest path score:
    source criticality/5 * product(edge confidence) * hop_decay**(hops-1) * 100.
    Relationships are active when valid_from <= as_of and valid_until is absent or
    valid_until > as_of. The path is an analyst-facing contextual signal only.
    """
    if not 0 <= min_confidence <= 1 or not 0 <= hop_decay <= 1:
        raise ValueError("confidence and decay must be between 0 and 1")
    if not 1 <= max_hops <= 20:
        raise ValueError("max_hops must be between 1 and 20")
    moment = _dt(as_of) or datetime.now(timezone.utc)
    by_id = {int(n["id"]): n for n in nodes}
    adjacency: dict[int, list[tuple[int, float, str]]] = {i: [] for i in by_id}
    active_edges = 0
    ignored_low_confidence = 0
    ignored_out_of_period = 0
    for edge in edges:
        source, target = int(edge["source"]), int(edge["target"])
        if source not in by_id or target not in by_id:
            continue
        confidence = float(edge.get("confidence", 0.0))
        if not isfinite(confidence) or not 0 <= confidence <= 1:
            continue
        start, end = _dt(edge.get("valid_from")), _dt(edge.get("valid_until"))
        if (start and start > moment) or (end and end <= moment):
            ignored_out_of_period += 1
            continue
        if confidence < min_confidence:
            ignored_low_confidence += 1
            continue
        adjacency[source].append((target, confidence, str(edge.get("type", "unknown"))))
        active_edges += 1

    best: dict[int, dict] = {}
    # Dynamic programming by source and hop count avoids enumerating every simple path.
    # For each source/hop/node, retain only the strongest confidence product.
    for origin, origin_node in by_id.items():
        source_criticality = min(max(int(origin_node.get("criticality", 3)), 1), 5) / 5.0
        frontier: dict[int, tuple[float, list[int], list[str]]] = {origin: (1.0, [origin], [])}
        for hops in range(1, max_hops + 1):
            next_frontier: dict[int, tuple[float, list[int], list[str]]] = {}
            for current, (product, path, relation_path) in frontier.items():
                for target, confidence, relation in adjacency[current]:
                    if target in path:
                        continue
                    next_product = product * confidence
                    candidate_path = path + [target]
                    candidate_relations = relation_path + [relation]
                    previous = next_frontier.get(target)
                    if previous is None or next_product > previous[0]:
                        next_frontier[target] = (next_product, candidate_path, candidate_relations)
                    score = source_criticality * next_product * (hop_decay ** (hops - 1)) * 100
                    old = best.get(target)
                    if old is None or score > old["score"]:
                        best[target] = {"asset_id": target, "score": round(score, 2),
                            "source_asset_id": origin, "path_asset_ids": candidate_path,
                            "relationship_path": candidate_relations, "hops": hops,
                            "path_confidence": round(next_product, 4)}
            frontier = next_frontier
            if not frontier:
                break

    rows = []
    for asset_id, node in by_id.items():
        item = best.get(asset_id, {"asset_id": asset_id, "score": 0.0,
            "source_asset_id": None, "path_asset_ids": [], "relationship_path": [],
            "hops": 0, "path_confidence": 0.0})
        rows.append({**item, "asset": node.get("label", str(asset_id)),
                     "criticality": int(node.get("criticality", 3)),
                     "interpretation": "relationship context only; not proof of vulnerability or compromise"})
    rows.sort(key=lambda r: r["score"], reverse=True)
    return {"as_of": moment.isoformat(), "node_count": len(by_id), "active_edge_count": active_edges,
        "ignored_low_confidence_edges": ignored_low_confidence,
        "ignored_out_of_period_edges": ignored_out_of_period,
        "parameters": {"min_confidence": min_confidence, "max_hops": max_hops, "hop_decay": hop_decay},
        "nodes": rows,
        "methodology": "Maximum confidence-weighted criticality path with hop decay over time-valid directed relationships. Contextual prioritisation only; not exploitability or compromise probability."}
