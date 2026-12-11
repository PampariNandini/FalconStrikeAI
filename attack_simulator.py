from datetime import datetime, timezone
from detection_engine import detect_security_events

def generate_attack_scenarios():
    return [
        {
            "event_id": "SIM-001",
            "event_type": "FAILED_LOGIN",
            "username": "attacker_test",
            "failed_attempts": 10,
            "resource": "s3-production"
        },
        {
            "event_id": "SIM-002",
            "event_type": "UNUSUAL_IP",
            "username": "user_02",
            "known_ip": False,
            "resource": "ec2-production"
        },
        {
            "event_id": "SIM-003",
            "event_type": "PRIVILEGE_ESCALATION",
            "username": "user_03",
            "new_permission": "ADMIN",
            "resource": "s3-production"
        },
        {
            "event_id": "SIM-004",
            "event_type": "PUBLIC_RESOURCE_CHANGE",
            "username": "user_01",
            "public_access": True,
            "resource": "ec2-production"
        },
        {
            "event_id": "SIM-005",
            "event_type": "NORMAL_LOGIN",
            "username": "user_02",
            "resource": "s3-production"
        }
    ]


def main():
    print("\n===== FALCON STRIKE-AI =====")
    print("===== SAFE ATTACK SIMULATION =====")
    print("Environment: SIMULATED")
    print("No real cloud resources accessed.")

    events = generate_attack_scenarios()

    print(f"\nScenarios Generated: {len(events)}")

    alerts = detect_security_events(events)

    print(f"Detection Alerts Generated: {len(alerts)}")

    for alert in alerts:
        print("\n-----------------------------")
        print(f"Event ID: {alert['event_id']}")
        print(f"Alert: {alert['alert_type']}")
        print(f"Severity: {alert['severity']}")
        print(f"Username: {alert['username']}")
        print(f"Resource: {alert['resource']}")

    print("\n===== SIMULATION COMPLETED =====")


if __name__ == "__main__":
    main()
