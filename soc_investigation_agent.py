from neo4j import GraphDatabase
from getpass import getpass
from datetime import datetime, timezone

URI = "bolt://172.29.48.1:7687"
USERNAME = "neo4j"
DATABASE = "neo4j"

password = getpass("Neo4j password: ")
driver = GraphDatabase.driver(URI, auth=(USERNAME, password))

REMEDIATIONS = {
    "BRUTE_FORCE_INDICATOR": (
        "Review authentication logs, enforce rate limiting or account lockout, "
        "and strengthen authentication controls."
    ),
    "UNUSUAL_IP_ACCESS": (
        "Verify the source IP, review access logs, and restrict access to "
        "approved networks where appropriate."
    ),
    "PRIVILEGE_ESCALATION": (
        "Audit IAM permission changes, remove unnecessary administrator "
        "privileges, and review affected access policies."
    ),
    "PUBLIC_RESOURCE_EXPOSURE": (
        "Review public-access settings and restrict resource access to "
        "authorized users and services."
    ),
}

def safe(value):
    return str(value if value is not None else "Unknown").replace("|", "\\|").replace("\n", " ")

def main():
    with driver.session(database=DATABASE) as session:
        result = session.run("""
            MATCH (c:AttackAlertCorrelation)
            WHERE c.severity IN ['HIGH', 'CRITICAL']
            RETURN properties(c) AS finding
            ORDER BY c.event_id
        """)
        findings = [record["finding"] for record in result]

        if not findings:
            print("No HIGH or CRITICAL correlated findings found.")
            return

        lines = []
        lines.append("# AI SOC Investigation Report")
        lines.append("")
        lines.append("**Report type:** Deterministic investigation of simulated security findings")
        lines.append("")
        lines.append(f"**Generated:** {datetime.now(timezone.utc).isoformat()}")
        lines.append("")
        lines.append("## Executive Summary")
        lines.append("")
        lines.append(
            f"This report investigates {len(findings)} simulated HIGH and CRITICAL "
            "security findings retrieved from Neo4j. Event details and severity "
            "values are preserved from the stored records. These findings are "
            "simulation results and do not establish that a real attack occurred."
        )
        lines.append("")
        lines.append("## Individual Alert Analysis")
        lines.append("")
        lines.append("| Event ID | Event Type | Username | Resource | Alert Type | Severity | Status |")
        lines.append("|---|---|---|---|---|---|---|")

        for f in findings:
            lines.append(
                "| " + " | ".join([
                    safe(f.get("event_id")),
                    safe(f.get("event_type")),
                    safe(f.get("username")),
                    safe(f.get("resource")),
                    safe(f.get("alert_type")),
                    safe(f.get("severity")),
                    "MATCHED",
                ]) + " |"
            )

        lines.append("")
        lines.append("## Investigation Priority")
        lines.append("")
        for f in findings:
            priority = "Immediate review" if f.get("severity") == "CRITICAL" else "High-priority review"
            lines.append(
                f"- **{safe(f.get('event_id'))} — {safe(f.get('severity'))}:** {priority}."
            )

        lines.append("")
        lines.append("## Defensive Remediation Recommendations")
        lines.append("")
        for f in findings:
            alert_type = f.get("alert_type", "")
            recommendation = REMEDIATIONS.get(
                alert_type,
                "Review the associated event and access logs, verify whether the activity was authorized, and apply appropriate access controls."
            )
            lines.append(
                f"- **{safe(f.get('event_id'))} — {safe(alert_type)}:** {recommendation}"
            )

        lines.append("")
        lines.append("## Overall Security Observations")
        lines.append("")
        lines.append(
            "- All findings in this report originate from simulated test scenarios."
        )
        lines.append(
            "- A matched alert indicates that the simulated detection rule generated a corresponding alert."
        )
        lines.append(
            "- Severity represents the classification stored in the test data; it does not prove real-world impact."
        )
        lines.append(
            "- No claim of actual data compromise, infrastructure disruption, or unauthorized production access is made."
        )
        lines.append("")
        lines.append("## Next Steps")
        lines.append("")
        lines.append(
            "Review the simulated findings, verify the corresponding detection rules, "
            "apply the recommended defensive controls in an authorized test environment, "
            "and repeat the validation tests."
        )

        report = "\n".join(lines)
        generated_at = datetime.now(timezone.utc).isoformat()

        session.run("""
            MERGE (s:SOCInvestigation {investigation_id: $investigation_id})
            SET s.report = $report,
                s.findings_count = $findings_count,
                s.data_type = 'SIMULATED',
                s.generated_at = $generated_at,
                s.agent_model = 'Deterministic Python report'
        """,
            investigation_id="SIMULATED-CORRELATION-REVIEW",
            report=report,
            findings_count=len(findings),
            generated_at=generated_at
        )

        print("\n===== CORRECTED SOC INVESTIGATION REPORT =====\n")
        print(report)
        print("\nCorrected report saved successfully in Neo4j.")
        print("Findings retrieved:", len(findings))

if __name__ == "__main__":
    try:
        main()
    finally:
        driver.close()
