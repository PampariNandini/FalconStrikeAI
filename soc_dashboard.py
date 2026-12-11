import plotly.graph_objects as go
import streamlit as st
import pandas as pd
import plotly.express as px
from neo4j import GraphDatabase
from getpass import getpass

# -----------------------------
# PAGE CONFIGURATION
# -----------------------------

st.set_page_config(
    page_title="Falcon Strike-AI SOC",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ FALCON STRIKE-AI")
st.subheader("AI-Powered Cloud Security Operations Dashboard")

st.caption(
    "SIMULATED IAM ENVIRONMENT | Neo4j Security Analytics"
)

# -----------------------------
# DATABASE CONNECTION
# -----------------------------

URI = "bolt://172.29.48.1:7687"
USERNAME = "neo4j"

@st.cache_resource
def get_driver(password):
    return GraphDatabase.driver(
        URI,
        auth=(USERNAME, password)
    )

neo4j_password = st.text_input(
    "Enter your Neo4j password",
    type="password"
)

if not neo4j_password:
    st.info("Enter your Neo4j password to connect to the security database.")
    st.stop()

try:
    driver = get_driver(neo4j_password)
    driver.verify_connectivity()

    with driver.session(database="neo4j") as session:

        # -----------------------------
        # FETCH IAM USERS
        # -----------------------------

        users_result = session.run("""
            MATCH (u:IAMUser)
            RETURN u.username AS username,
                   u.permission_level AS permission,
                   u.public_access AS public_access,
                   u.risk_score AS risk_score,
                   u.risk_level AS risk_level
            ORDER BY username
        """)

        users = [dict(record) for record in users_result]

        # -----------------------------
        # FETCH ACCESS PATHS
        # -----------------------------

        paths_result = session.run("""
            MATCH (u:IAMUser)-[a:HAS_ACCESS]->(r:CloudResource)
            RETURN u.username AS username,
                   a.permission AS permission,
                   r.name AS resource,
                   a.risk_score AS risk_score,
                   a.risk_level AS risk_level,
                   a.recommendation AS recommendation,
                   a.remediation_priority AS priority
            ORDER BY a.risk_score DESC
        """)

        paths = [dict(record) for record in paths_result]

        # -----------------------------
        # FETCH RESOURCES
        # -----------------------------

        resources_result = session.run("""
            MATCH (r:CloudResource)
            RETURN r.name AS resource,
                   r.resource_type AS resource_type
            ORDER BY resource
        """)

        resources = [dict(record) for record in resources_result]

    # -----------------------------
    # DATAFRAMES
    # -----------------------------

    users_df = pd.DataFrame(users)
    paths_df = pd.DataFrame(paths)
    resources_df = pd.DataFrame(resources)

    if not paths_df.empty:
        paths_df["risk_score"] = pd.to_numeric(
            paths_df["risk_score"],
            errors="coerce"
        )

    # -----------------------------
    # METRICS
    # -----------------------------

    st.markdown("---")
    st.header("Security Overview")

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("IAM Users", len(users_df))
    col2.metric("Cloud Resources", len(resources_df))
    col3.metric("Access Paths", len(paths_df))

    high_risk = (
        len(paths_df[
            paths_df["risk_level"].isin(["HIGH", "CRITICAL"])
        ])
        if not paths_df.empty else 0
    )

    col4.metric("High/Critical Paths", high_risk)

    # -----------------------------
    # RISK DISTRIBUTION
    # -----------------------------

    st.markdown("---")
    st.header("Risk Distribution")

    if not paths_df.empty:

        risk_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

        risk_counts = (
            paths_df["risk_level"]
            .value_counts()
            .reindex(risk_order, fill_value=0)
            .rename_axis("Risk Level")
            .reset_index(name="Count")
        )

        chart_col1, chart_col2 = st.columns(2)

        with chart_col1:
            fig = px.pie(
                risk_counts,
                names="Risk Level",
                values="Count",
                title="Access Path Risk Distribution",
                hole=0.4,
                color="Risk Level",
                color_discrete_map={
                    "CRITICAL": "#D62728",
                    "HIGH": "#FF7F0E",
                    "MEDIUM": "#F1C40F",
                    "LOW": "#2CA02C"
                }
            )

            st.plotly_chart(fig, use_container_width=True)

        with chart_col2:
            fig2 = px.bar(
                risk_counts,
                x="Risk Level",
                y="Count",
                title="Risk Level Comparison",
                color="Risk Level",
                color_discrete_map={
                    "CRITICAL": "#D62728",
                    "HIGH": "#FF7F0E",
                    "MEDIUM": "#F1C40F",
                    "LOW": "#2CA02C"
                }
            )

            st.plotly_chart(fig2, use_container_width=True)

    # -----------------------------
    # IAM USERS
    # -----------------------------

    st.markdown("---")
    st.header("IAM User Analysis")

    if not users_df.empty:
        st.dataframe(
            users_df,
            use_container_width=True,
            hide_index=True
        )

    # -----------------------------
    # ATTACK PATHS
    # -----------------------------

    st.markdown("---")
    st.header("Attack Path Risk Analysis")

    if not paths_df.empty:
        st.dataframe(
            paths_df,
            use_container_width=True,
            hide_index=True
        )

# -----------------------------
    # INTERACTIVE ATTACK PATH GRAPH
    # -----------------------------

    st.markdown("---")
    st.header("🕸️ IAM Attack Path Visualization")

    if not paths_df.empty:

        users_list = sorted(paths_df["username"].unique())
        resources_list = sorted(paths_df["resource"].unique())

        user_positions = {
            user: i for i, user in enumerate(users_list)
        }

        resource_positions = {
            resource: i for i, resource in enumerate(resources_list)
        }

        fig = go.Figure()

        risk_colors = {
            "CRITICAL": "#E53935",
            "HIGH": "#FB8C00",
            "MEDIUM": "#FDD835",
            "LOW": "#43A047"
        }

        # Draw access relationships
        for _, path in paths_df.iterrows():

            user_y = user_positions[path["username"]]
            resource_y = resource_positions[path["resource"]]

            risk = path["risk_level"]
            color = risk_colors.get(risk, "#808080")

            fig.add_trace(go.Scatter(
                x=[0, 1],
                y=[user_y, resource_y],
                mode="lines",
                line=dict(color=color, width=3),
                hovertemplate=(
                    f"User: {path['username']}<br>"
                    f"Permission: {path['permission']}<br>"
                    f"Resource: {path['resource']}<br>"
                    f"Risk: {risk}<br>"
                    f"Score: {path['risk_score']}/100"
                    "<extra></extra>"
                ),
                showlegend=False
            ))

        # IAM user nodes
        fig.add_trace(go.Scatter(
            x=[0] * len(users_list),
            y=list(user_positions.values()),
            mode="markers+text",
            marker=dict(size=35, color="#1976D2"),
            text=users_list,
            textposition="middle left",
            name="IAM Users",
            hovertemplate="IAM User: %{text}<extra></extra>"
        ))

        # Cloud resource nodes
        fig.add_trace(go.Scatter(
            x=[1] * len(resources_list),
            y=list(resource_positions.values()),
            mode="markers+text",
            marker=dict(size=35, color="#00897B"),
            text=resources_list,
            textposition="middle right",
            name="Cloud Resources",
            hovertemplate="Resource: %{text}<extra></extra>"
        ))

        fig.update_layout(
            title="IAM Users → Cloud Resources",
            height=500,
            template="plotly_dark",
            xaxis=dict(
                tickmode="array",
                tickvals=[0, 1],
                ticktext=["IAM USERS", "CLOUD RESOURCES"],
                showgrid=False,
                zeroline=False,
                range=[-0.5, 1.5]
            ),
            yaxis=dict(
                showticklabels=False,
                showgrid=False,
                zeroline=False,
                autorange="reversed"
            ),
            legend=dict(orientation="h"),
            margin=dict(l=40, r=40, t=70, b=40)
        )

        st.plotly_chart(fig, use_container_width=True)

        st.caption(
            "Connection colours represent risk: "
            "Red = Critical | Orange = High | "
            "Yellow = Medium | Green = Low"
        )

    else:
        st.info("No access paths available for visualization.")


        # -----------------------------
    # HIGH RISK FILTER
    # -----------------------------

    st.markdown("---")
    st.header("High-Risk Security Findings")

    if not paths_df.empty:

        high_df = paths_df[
            paths_df["risk_level"].isin(["HIGH", "CRITICAL"])
        ]

        if not high_df.empty:
            st.dataframe(
                high_df,
                use_container_width=True,
                hide_index=True
            )
        else:
            st.success("No high-risk paths detected.")

    # -----------------------------
    # REMEDIATION
    # -----------------------------

    st.markdown("---")
    st.header("Remediation Recommendations")

    if not paths_df.empty:

        remediation_df = paths_df[
            paths_df["recommendation"].notna()
        ]

        if not remediation_df.empty:
            st.dataframe(
                remediation_df[
                    [
                        "username",
                        "resource",
                        "risk_level",
                        "priority",
                        "recommendation"
                    ]
                ],
                use_container_width=True,
                hide_index=True
            )
        else:
            st.info("No remediation recommendations available.")

    st.markdown("---")

    # -----------------------------
    # MITRE ATT&CK THREAT MAPPING
    # -----------------------------
    st.markdown("---")
    st.header("MITRE ATT&CK Threat Mapping")
    st.caption("Candidate technique mappings for simulated IAM scenarios.")

    mitre_query = """
        MATCH (u:IAMUser)-[a:HAS_ACCESS]->(r:CloudResource)
        RETURN u.username AS username,
               a.permission AS permission,
               r.name AS resource,
               a.mitre_technique_id AS technique_id,
               a.mitre_technique_name AS technique,
               a.mitre_tactic AS tactic
        ORDER BY u.username, r.name
    """

    with driver.session(database="neo4j") as mitre_session:
        mitre_records = list(mitre_session.run(mitre_query))

    mitre_df = pd.DataFrame([dict(record) for record in mitre_records])

    if not mitre_df.empty:
        st.dataframe(mitre_df, use_container_width=True, hide_index=True)
    else:
        st.info("No MITRE ATT&CK mappings found.")
    # SECURITY DETECTION ALERTS
    st.header("Security Detection Alerts")

    alert_query = """
    MATCH (a:SecurityAlert)
    RETURN
        a.event_id AS Event_ID,
        a.alert_type AS Alert,
        a.severity AS Severity,
        a.username AS Username,
        a.resource AS Resource,
        a.data_type AS Data_Type,
        a.detected_at AS Detected_At
    ORDER BY a.detected_at DESC
    """

    with driver.session(database="neo4j") as alert_session:
        alert_result = alert_session.run(alert_query)
        alert_records = [record.data() for record in alert_result]

    if alert_records:
        alert_df = pd.DataFrame(alert_records)

        st.metric("Total Detection Alerts", len(alert_df))

        st.dataframe(
            alert_df,
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No security detection alerts found.")

    # DETECTION PERFORMANCE
    st.markdown("---")
    st.header("Detection Performance Evaluation")
    st.caption("Metrics from simulated detection validation tests.")

    performance_query = """
    MATCH (p:DetectionPerformance)
    RETURN p.total_events AS Total_Events,
           p.true_positives AS True_Positives,
           p.false_positives AS False_Positives,
           p.true_negatives AS True_Negatives,
           p.false_negatives AS False_Negatives,
           p.accuracy AS Accuracy,
           p.precision AS Precision,
           p.recall AS Recall,
           p.processing_time_ms AS Processing_Time_ms
    ORDER BY p.processing_time_ms DESC
    LIMIT 1
    """

    with driver.session(database="neo4j") as performance_session:
        performance_result = performance_session.run(performance_query)
        performance_record = performance_result.single()

    if performance_record:
        performance = dict(performance_record)

        col1, col2, col3, col4 = st.columns(4)
        col1.metric("Accuracy", f"{performance['Accuracy']:.2f}%")
        col2.metric("Precision", f"{performance['Precision']:.2f}%")
        col3.metric("Recall", f"{performance['Recall']:.2f}%")
        col4.metric("Processing Time", f"{performance['Processing_Time_ms']:.3f} ms")

        st.dataframe(
            pd.DataFrame([performance]),
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No detection performance records found.")

    # SAFE ATTACK SIMULATION RESULTS
    st.header("Safe Attack Simulation Results")
    st.caption("Synthetic attack scenarios generated in an isolated educational simulation.")

    simulation_query = """
        MATCH (a:SecurityAlert)
        WHERE a.source = 'ATTACK_SIMULATOR'
        RETURN a.event_id AS Event_ID,
               a.alert_type AS Detection,
               a.severity AS Severity,
               a.username AS Username,
               a.resource AS Resource,
               a.detected_at AS Detected_At
        ORDER BY a.event_id
    """

    with driver.session(database="neo4j") as simulation_session:
        simulation_records = [
            record.data()
            for record in simulation_session.run(simulation_query)
        ]

    if simulation_records:
        simulation_df = pd.DataFrame(simulation_records)

        col1, col2, col3 = st.columns(3)
        col1.metric("Simulated Alerts", len(simulation_df))
        col2.metric(
            "High Alerts",
            int((simulation_df["Severity"] == "HIGH").sum())
        )
        col3.metric(
            "Critical Alerts",
            int((simulation_df["Severity"] == "CRITICAL").sum())
        )

        st.dataframe(
            simulation_df,
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No safe attack simulation results found.")

    # ATTACK-TO-ALERT CORRELATION
    st.header("Attack-to-Alert Correlation")
    st.caption("Correlation results from synthetic security scenarios.")

    correlation_query = """
        MATCH (c:AttackAlertCorrelation)
        RETURN c.event_id AS Event_ID,
               c.event_type AS Attack_Event,
               c.username AS Username,
               c.resource AS Resource,
               c.alert_type AS Detection_Alert,
               c.severity AS Severity,
               c.correlation_status AS Status
        ORDER BY c.event_id
    """

    with driver.session(database="neo4j") as correlation_session:
        correlation_records = [
            record.data()
            for record in correlation_session.run(correlation_query)
        ]

    if correlation_records:
        correlation_df = pd.DataFrame(correlation_records)

        col1, col2, col3 = st.columns(3)
        col1.metric("Total Scenarios", len(correlation_df))
        col2.metric(
            "Matched Alerts",
            int((correlation_df["Status"] == "MATCHED").sum())
        )
        col3.metric(
            "Undetected / Normal",
            int((correlation_df["Status"] == "NO DETECTION").sum())
        )

        st.dataframe(
            correlation_df,
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No correlation records found.")

    # AI SOC INVESTIGATION REPORT
    st.header("AI SOC Investigation Report")
    st.caption("AI-generated analysis of simulated security findings.")

    with driver.session(database="neo4j") as investigation_session:
        investigation = investigation_session.run("""
            MATCH (i:SOCInvestigation)
            RETURN i.report AS report,
                   i.findings_count AS findings_count,
                   i.generated_at AS generated_at,
                   i.agent_model AS agent_model
            ORDER BY i.generated_at DESC
            LIMIT 1
        """).single()

    if investigation:
        st.metric("Investigated Findings", investigation["findings_count"])
        st.caption(
            f"Model: {investigation['agent_model']} | "
            f"Generated: {investigation['generated_at']}"
        )
        st.markdown(investigation["report"])
    else:
        st.info("No AI investigation report found.")

    
    # ---------------- INCIDENT TRIAGE AND RESPONSE PLAYBOOKS ----------------

    st.header("Incident Triage and Response Playbooks")
    st.caption("Rule-based prioritization and defensive response recommendations for simulated findings.")

    with driver.session(database="neo4j") as triage_session:
        triage_result = triage_session.run("""
            MATCH (t:IncidentTriage)
            RETURN t.event_id AS Event_ID,
                   t.alert_type AS Alert_Type,
                   t.severity AS Severity,
                   t.priority AS Priority,
                   t.triage_score AS Triage_Score,
                   t.username AS Username,
                   t.resource AS Resource,
                   t.status AS Status,
                   t.recommended_actions AS Recommended_Actions,
                   t.generated_at AS Generated_At
            ORDER BY t.triage_score DESC
        """)
        triage_records = [record.data() for record in triage_result]

    if triage_records:
        p1_count = sum(1 for r in triage_records if r["Priority"] == "P1")
        p2_count = sum(1 for r in triage_records if r["Priority"] == "P2")
        open_count = sum(1 for r in triage_records if r["Status"] == "OPEN")

        col1, col2, col3, col4 = st.columns(4)
        col1.metric("Triaged Incidents", len(triage_records))
        col2.metric("P1 Critical Priority", p1_count)
        col3.metric("P2 High Priority", p2_count)
        col4.metric("Open Incidents", open_count)

        st.subheader("Incident Triage Overview")
        st.dataframe(
            [
                {
                    "Event ID": r["Event_ID"],
                    "Alert Type": r["Alert_Type"],
                    "Severity": r["Severity"],
                    "Priority": r["Priority"],
                    "Triage Score": r["Triage_Score"],
                    "Username": r["Username"],
                    "Resource": r["Resource"],
                    "Status": r["Status"]
                }
                for r in triage_records
            ],
            use_container_width=True
        )

        st.subheader("Defensive Response Playbooks")
        for record in triage_records:
            with st.expander(
                f'{record["Event_ID"]} | {record["Priority"]} | {record["Alert_Type"]}'
            ):
                st.write("**Severity:**", record["Severity"])
                st.write("**Triage Score:**", str(record["Triage_Score"]) + "/100")
                st.write("**Affected user:**", record["Username"])
                st.write("**Resource:**", record["Resource"])
                st.write("**Status:**", record["Status"])
                st.write("Recommended defensive actions:")
                actions = record.get("Recommended_Actions") or []

                if isinstance(actions, str):
                    actions = [actions]

                if actions:
                    for index, action in enumerate(actions, start=1):
                        st.write(f"{index}. {action}")
                else:
                    st.warning("No recommended actions are stored for this incident.")

        st.info("Playbooks provide recommendations only. No response actions are automatically executed.")
    else:
        st.warning("No incident triage records found. Run incident_triage.py first.")

    # -------------------------------------------------------------------------

    st.success("Connected to Neo4j. Security data loaded successfully.")

    st.caption(
        "Falcon Strike-AI | Educational Cybersecurity Prototype"
    )

except Exception as error:
    st.error("Unable to load the security dashboard.")
    st.exception(error)

