from detection_engine import detect_security_events
from time import perf_counter

test_cases = [
    {
        "event_id": "TEST-001",
        "event_type": "FAILED_LOGIN",
        "username": "user_01",
        "failed_attempts": 8,
        "expected": True
    },
    {
        "event_id": "TEST-002",
        "event_type": "UNUSUAL_IP",
        "username": "user_02",
        "known_ip": False,
        "expected": True
    },
    {
        "event_id": "TEST-003",
        "event_type": "PRIVILEGE_ESCALATION",
        "username": "user_03",
        "new_permission": "ADMIN",
        "expected": True
    },
    {
        "event_id": "TEST-004",
        "event_type": "PUBLIC_RESOURCE_CHANGE",
        "username": "user_01",
        "public_access": True,
        "expected": True
    },
    {
        "event_id": "TEST-005",
        "event_type": "NORMAL_LOGIN",
        "username": "user_02",
        "expected": False
    },
    {
        "event_id": "TEST-006",
        "event_type": "FAILED_LOGIN",
        "username": "user_03",
        "failed_attempts": 2,
        "expected": False
    }
]

start_time = perf_counter()
alerts = detect_security_events(test_cases)
end_time = perf_counter()
processing_time = (end_time - start_time) * 1000

detected_ids = {alert["event_id"] for alert in alerts}

tp = fp = tn = fn = 0

for event in test_cases:
    expected = event["expected"]
    detected = event["event_id"] in detected_ids

    if expected and detected:
        tp += 1
    elif not expected and detected:
        fp += 1
    elif not expected and not detected:
        tn += 1
    else:
        fn += 1

total = len(test_cases)
accuracy = ((tp + tn) / total) * 100
precision = (tp / (tp + fp) * 100) if tp + fp else 0
recall = (tp / (tp + fn) * 100) if tp + fn else 0

print("\n===== FALCON STRIKE-AI =====")
print("===== DETECTION VALIDATION REPORT =====")
print("Data Type: SIMULATED")
print(f"Total Test Cases: {total}")
print(f"True Positives: {tp}")
print(f"False Positives: {fp}")
print(f"True Negatives: {tn}")
print(f"False Negatives: {fn}")
print(f"Accuracy: {accuracy:.2f}%")
print(f"Precision: {precision:.2f}%")
print(f"Recall: {recall:.2f}%")
print(f"Processing Time: {processing_time:.3f} ms")

