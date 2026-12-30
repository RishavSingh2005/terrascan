from terrascan.scoring import calculate_risk

def test_kev_increases_score():
    assert calculate_risk(True, 0.2, 3)["score"] > calculate_risk(False, 0.2, 3)["score"]

def test_score_is_bounded():
    result = calculate_risk(True, 5, 99, 4)
    assert 0 <= result["score"] <= 100
    assert result["band"] == "critical"

def test_explanation_exists():
    assert calculate_risk(False, 0.01, 1)["reasons"]

def test_unknown_epss_is_reported_as_unknown():
    result = calculate_risk(False, None, 3, 0.8)
    assert result["epss"] is None
    assert "EPSS" in result["unknown_inputs"]
    assert any("unknown" in reason.lower() for reason in result["reasons"])


def test_relationship_exposure_is_explainable():
    result = calculate_risk(False, 0.2, 4, 0.9, 0.8)
    assert result["factors"]["relationship_points"] == 4.0
    assert result["relationship_exposure"] == 0.8


def test_graph_analysis_excludes_low_confidence_edges():
    from terrascan.graph_intelligence import analyse_graph
    nodes = [
        {"id": 1, "label": "web", "criticality": 4},
        {"id": 2, "label": "api", "criticality": 5},
        {"id": 3, "label": "db", "criticality": 5},
    ]
    edges = [
        {"source": 1, "target": 2, "confidence": 0.9, "type": "calls"},
        {"source": 2, "target": 3, "confidence": 0.3, "type": "unknown"},
    ]
    result = analyse_graph(nodes, edges)
    assert result["node_count"] == 3
    assert result["edge_count"] == 1
    assert result["components"] == 2
    assert result["nodes"][0]["asset_id"] in (1, 2)


def test_benchmark_rejects_unlabelled_or_tiny_data(tmp_path):
    import pandas as pd
    from terrascan.benchmark import run_benchmark
    path = tmp_path / "tiny.csv"
    pd.DataFrame({"kev": [0, 1], "epss": [0.1, 0.9], "criticality": [2, 5],
                  "relationship_exposure": [0.0, 1.0], "evidence_confidence": [0.8, 0.9],
                  "exploited": [0, 1]}).to_csv(path, index=False)
    try:
        run_benchmark(str(path), str(tmp_path / "out"))
    except ValueError as exc:
        assert "40 labelled rows" in str(exc)
    else:
        raise AssertionError("Expected minimum sample validation")


def test_temporal_exposure_propagates_with_confidence_and_hop_decay():
    from datetime import datetime, timezone
    from terrascan.temporal_exposure import analyse_temporal_exposure
    nodes = [
        {"id": 1, "label": "critical-core", "criticality": 5},
        {"id": 2, "label": "service", "criticality": 2},
        {"id": 3, "label": "downstream", "criticality": 1},
    ]
    edges = [
        {"source": 1, "target": 2, "confidence": 0.9, "type": "depends_on",
         "valid_from": "2025-01-01T00:00:00Z"},
        {"source": 2, "target": 3, "confidence": 0.8, "type": "calls",
         "valid_from": "2025-01-01T00:00:00Z"},
    ]
    result = analyse_temporal_exposure(nodes, edges,
        as_of=datetime(2026, 1, 1, tzinfo=timezone.utc))
    by_id = {x["asset_id"]: x for x in result["nodes"]}
    assert by_id[2]["score"] == 90.0
    assert by_id[3]["score"] == 50.4
    assert by_id[3]["path_asset_ids"] == [1, 2, 3]


def test_temporal_exposure_excludes_expired_and_future_relationships():
    from datetime import datetime, timezone
    from terrascan.temporal_exposure import analyse_temporal_exposure
    nodes = [{"id": 1, "criticality": 5}, {"id": 2, "criticality": 2}]
    edges = [
        {"source": 1, "target": 2, "confidence": 1,
         "valid_from": "2024-01-01T00:00:00Z", "valid_until": "2025-01-01T00:00:00Z"},
        {"source": 1, "target": 2, "confidence": 1,
         "valid_from": "2027-01-01T00:00:00Z"},
    ]
    result = analyse_temporal_exposure(nodes, edges,
        as_of=datetime(2026, 1, 1, tzinfo=timezone.utc))
    assert result["active_edge_count"] == 0
    assert result["ignored_out_of_period_edges"] == 2


def test_temporal_exposure_rejects_invalid_parameters():
    from terrascan.temporal_exposure import analyse_temporal_exposure
    try:
        analyse_temporal_exposure([], [], hop_decay=1.5)
    except ValueError:
        pass
    else:
        raise AssertionError("Expected invalid parameter rejection")
