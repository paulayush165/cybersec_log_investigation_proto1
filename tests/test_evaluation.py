"""Unit tests for Academic Evaluation Engine."""
from backend.evaluation.benchmark import BenchmarkEvaluator


def test_benchmark_evaluator_metrics():
    evaluator = BenchmarkEvaluator()
    
    y_true = [1, 1, 1, 1, 0, 0, 1, 0, 1, 0]
    y_pred = [1, 1, 1, 1, 0, 1, 1, 0, 0, 0]
    
    metrics = evaluator.evaluate_detections(y_true, y_pred)
    
    assert metrics["precision"] > 0.0
    assert metrics["recall"] > 0.0
    assert metrics["f1_score"] > 0.0
    assert metrics["true_positives"] == 5
    assert metrics["false_positives"] == 1
    assert metrics["false_negatives"] == 1
    assert metrics["true_negatives"] == 3


def test_benchmark_evaluator_empty_safe():
    evaluator = BenchmarkEvaluator()
    metrics = evaluator.evaluate_detections([], [])
    assert metrics["precision"] == 0.0
    assert metrics["f1_score"] == 0.0
