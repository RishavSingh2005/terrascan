"""Deterministic, explainable graph analytics for authorised asset inventories."""
from __future__ import annotations
import networkx as nx


def analyse_graph(nodes: list[dict], edges: list[dict]) -> dict:
    graph = nx.DiGraph()
    for node in nodes:
        graph.add_node(str(node["id"]), **node)
    accepted = 0
    for edge in edges:
        confidence = float(edge.get("confidence", 0.0))
        if edge["source"] in {int(n) for n in graph.nodes} and edge["target"] in {int(n) for n in graph.nodes} and confidence >= 0.5:
            graph.add_edge(str(edge["source"]), str(edge["target"]), confidence=confidence,
                           relation_type=edge.get("type", "unknown"))
            accepted += 1
    if not graph:
        return {"node_count": 0, "edge_count": 0, "components": 0, "nodes": [],
                "methodology": "Directed graph; edges below 0.5 confidence excluded."}
    undirected = graph.to_undirected()
    degree = nx.degree_centrality(graph)
    betweenness = nx.betweenness_centrality(graph, normalized=True)
    rows = []
    for node_id, data in graph.nodes(data=True):
        rows.append({"asset_id": int(node_id), "asset": data.get("label", node_id),
                     "degree_centrality": round(degree[node_id], 4),
                     "betweenness_centrality": round(betweenness[node_id], 4),
                     "criticality": data.get("criticality", 3),
                     "incoming_relationships": graph.in_degree(node_id),
                     "outgoing_relationships": graph.out_degree(node_id)})
    rows.sort(key=lambda x: (x["betweenness_centrality"], x["degree_centrality"]), reverse=True)
    return {"node_count": graph.number_of_nodes(), "edge_count": accepted,
            "components": nx.number_connected_components(undirected), "nodes": rows,
            "methodology": "NetworkX degree and betweenness centrality; only edges with confidence >= 0.5 are included. Centrality is structural context, not exploitability."}
