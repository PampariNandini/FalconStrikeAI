from attack_simulator import generate_attack_scenarios
from detection_engine import detect_security_events

def correlate_attacks_and_alerts():
    events = generate_attack_scenarios()
    alerts = detect_security_events(events)

    alert_lookup = {
        alert["event_id"]: alert
        for alert in alerts
    }

    correlations = []

    for event in events:
        event_id = event.get("event_id")
        alert = alert_lookup.get(event_id)

        if alert:
            correlations.append({
                "event_id": event_id,
                "event_type": event.get("event_type"),
                "username": event.get("username"),
                "resource": event.get("resource"),
                "alert_type": alert.get("alert_type"),
                "severity": alert.get("severity"),
                "correlation_status": "MATCHED"
            })
        else:
            correlations.append({
                "event_id": event_id,
                "event_type": event.get("event_type"),
                "username": event.get("username"),
                "resource": event.get("resource"),
                "alert_type": "NO ALERT",
                "severity": "NONE",
                "correlation_status": "NO DETECTION"
            })

    return correlations


if __name__ == "__main__":
    results = correlate_attacks_and_alerts()

    print("\n===== ATTACK-TO-ALERT CORRELATION REPORT =====")

    for item in results:
        print("-----------------------------------")
        for key, value in item.items():
            print(f"{key}: {value}")

    print("\nTotal scenarios:", len(results))
    print("Matched alerts:", sum(
        item["correlation_status"] == "MATCHED"
        for item in results
    ))
    print("Undetected scenarios:", sum(
        item["correlation_status"] == "NO DETECTION"
        for item in results
    ))
