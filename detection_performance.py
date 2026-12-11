from validate_detections import (
    tp, fp, tn, fn, total,
    accuracy, precision, recall,
    processing_time
)

print("\n===== FALCON STRIKE-AI =====")
print("===== DETECTION PERFORMANCE REPORT =====")
print("Environment: SIMULATED")
print(f"Total Events: {total}")
print(f"Accuracy: {accuracy:.2f}%")
print(f"Precision: {precision:.2f}%")
print(f"Recall: {recall:.2f}%")
print(f"Processing Time: {processing_time:.3f} ms")
print("Validation Status: COMPLETED")
