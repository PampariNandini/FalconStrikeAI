from datetime import datetime, timezone
from typing import Dict, List


def detect_security_events(events: List[Dict]) -> List[Dict]:
    alerts = []

    for event in events:
        alert = None
        event_type = event.get("event_type")

        if event_type == "FAILED_LOGIN":
            if event.get("failed_attempts", 0) >= 5:
                alert = {
                    "alert_type": "BRUTE_FORCE_INDICATOR",
                    "severity": "HIGH",
                    "description": "Multiple failed login attempts detected."
                }

        elif event_type == "UNUSUAL_IP":
            if event.get("known_ip") is False:
                alert = {
                    "alert_type": "UNUSUAL_IP_ACCESS",
                    "severity": "HIGH",
                    "description": "Access attempted from an unrecognized IP."
                }

        elif event_type == "PRIVILEGE_ESCALATION":
            if event.get("new_permission") == "ADMIN":
                alert = {
                    "alert_type": "PRIVILEGE_ESCALATION",
                    "severity": "CRITICAL",
                    "description": "Simulated administrative privilege escalation detected."
                }

        elif event_type == "PUBLIC_RESOURCE_CHANGE":
            if event.get("public_access") is True:
                alert = {
                    "alert_type": "PUBLIC_RESOURCE_EXPOSURE",
                    "severity": "CRITICAL",
                    "description": "A simulated cloud resource was made publicly accessible."
                }

        if alert:
            alert.update({
                "username": event.get("username", "UNKNOWN"),
                "resource": event.get("resource", "UNKNOWN"),
                "event_id": event.get("event_id", "UNKNOWN"),
                "detected_at": datetime.now(timezone.utc).isoformat(),
                "data_type": "SIMULATED"
            })
            alerts.append(alert)

    return alerts


def main():
    simulated_events = [
        {
            "event_id": "EVT-001",
            "event_type": "FAILED_LOGIN",
            "username": "user_01",
            "failed_attempts": 8
        },
        {
            "event_id": "EVT-002",
            "event_type": "UNUSUAL_IP",
            "username": "user_02",
            "known_ip": False
        },
        {
            "event_id": "EVT-003",
            "event_type": "PRIVILEGE_ESCALATION",
            "username": "user_03",
            "new_permission": "ADMIN",
            "resource": "s3-production"
        },
        {
            "event_id": "EVT-004",
            "event_type": "PUBLIC_RESOURCE_CHANGE",
            "username": "user_01",
            "public_access": True,
            "resource": "ec2-production"
        },
        {
            "event_id": "EVT-005",
            "event_type": "NORMAL_LOGIN",
            "username": "user_02"
        }
    ]

    alerts = detect_security_events(simulated_events)

    print("\n===== FALCON STRIKE-AI =====")
    print("===== SECURITY DETECTION REPORT =====")
    print("Data Type: SIMULATED")
    print(f"Events Analyzed: {len(simulated_events)}")
    print(f"Alerts Generated: {len(alerts)}")

    for alert in alerts:
        print("\n-----------------------------")
        print(f"Alert: {alert['alert_type']}")
        print(f"Severity: {alert['severity']}")
        print(f"Username: {alert['username']}")
        print(f"Resource: {alert['resource']}")
        print(f"Description: {alert['description']}")
        print(f"Event ID: {alert['event_id']}")
        print(f"Detected At: {alert['detected_at']}")


if __name__ == "__main__":
    main()
