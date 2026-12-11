# Falcon Strike-AI
### Offensive Security & Autonomous Red Teaming Platform

**Falcon Strike-AI** is an educational cybersecurity prototype that demonstrates cloud IAM security analysis, attack-path identification, risk assessment, simulated security detection, incident correlation, and SOC investigation.

## Project Objectives

- Analyze simulated cloud IAM identities and permissions.
- Identify potentially risky access paths.
- Calculate risk scores and recommend remediation.
- Map candidate techniques to MITRE ATT&CK.
- Detect simulated security events.
- Correlate security events with generated alerts.
- Prioritize incidents and generate defensive playbooks.
- Display security findings through a SOC dashboard.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core development |
| Neo4j | Graph database |
| Cypher | Graph queries |
| Streamlit | SOC dashboard |
| Ollama | Local LLM runtime |
| Strands Agents | Agent framework |
| Llama 3.2 1B | Local language model |
| Pandas and Plotly | Data analysis and visualization |
| MITRE ATT&CK | Threat behavior reference |

## Key Features

### 1. IAM Security Analysis
- Simulated IAM users and cloud resources.
- Access permission relationship modelling.
- Analysis of ADMIN, WRITE, and READ permissions.

### 2. Attack Path Analysis
- Graph-based access path identification.
- Risk scoring and classification.
- High-risk path identification.
- Remediation recommendations.

### 3. MITRE ATT&CK Mapping
- Candidate technique mapping for simulated scenarios.
- Threat mapping displayed in the dashboard.
- Mappings require behavior-based validation.

### 4. Security Detection Engine
- Brute-force indicators.
- Unusual IP access.
- Privilege escalation indicators.
- Public resource exposure.

### 5. Safe Attack Simulation
- Generates synthetic security events.
- Tests detection rules.
- Identifies normal activity that should not generate alerts.
- Does not access real cloud resources.

### 6. Attack-to-Alert Correlation
- Matches simulated events with generated alerts.
- Identifies matched and undetected scenarios.

### 7. SOC Investigation
- Generates structured investigation reports.
- Displays findings, severity, and remediation guidance.
- Current investigation reports use deterministic Python-generated logic.

### 8. Incident Triage and Defensive Playbooks
- Assigns incident priorities.
- Calculates prototype triage scores.
- Provides defensive response recommendations.
- Does not automatically execute response actions.

### 9. SOC Dashboard
- Security overview and risk distribution.
- IAM user and attack-path analysis.
- Remediation recommendations.
- MITRE ATT&CK mapping.
- Security alerts and performance metrics.
- Simulation results and correlations.
- Investigation reports and defensive playbooks.

## System Architecture

The prototype follows this workflow:

1. Simulated IAM data is created.
2. IAM identities and cloud resources are modelled in Neo4j.
3. Attack paths are identified and assessed.
4. Risk scores and remediation recommendations are generated.
5. Synthetic security events are sent to the detection engine.
6. Generated alerts are correlated with simulated events.
7. SOC investigation and incident triage are performed.
8. Defensive playbooks are displayed in the Streamlit dashboard.

## Project Setup

### Prerequisites
- Python 3
- Neo4j
- Ollama
- Git

### Clone the repository

Replace the placeholders with your actual repository URL and folder name.

    git clone https://github.com/PampariNandini/FalconStrikeAI.git
    cd FalconStrikeAI

### Create a virtual environment

    python3 -m venv .venv
    source .venv/bin/activate

### Install dependencies

    pip install neo4j streamlit pandas plotly "strands-agents[ollama]"

### Start the required services

1. Start the Neo4j database.
2. Configure the Neo4j connection details securely.
3. Start Ollama and ensure the model is available.

    ollama pull llama3.2:1b

### Run the dashboard

    streamlit run soc_dashboard.py

Open the local URL shown in the terminal, usually:

    http://localhost:8501

Enter the Neo4j password in the dashboard if prompted.

## Validation Results

The current simulated implementation has been tested with:

| Component | Verified records |
|---|---:|
| IAM Users | 3 |
| Cloud Resources | 2 |
| Security Alerts | 8 |
| Attack Correlations | 5 |
| Incident Triage | 4 |
| SOC Investigations | 1 |
| Detection Performance | 1 |

### Detection Evaluation

Evaluation on six controlled synthetic test cases:

- Accuracy: 100%
- Precision: 100%
- Recall: 100%

These results apply only to the small controlled test dataset. They do not represent production detection performance.

## Safety and Limitations

- This is an educational cybersecurity prototype.
- IAM identities, resources, and security events are simulated.
- No real AWS resources have been accessed.
- AWS sandbox integration is pending authorized access.
- MITRE ATT&CK mappings are candidates, not confirmed attack observations.
- Detection metrics are based on controlled synthetic tests.
- Defensive playbooks provide recommendations only.
- No automated attack execution or defensive response is enabled.

Any future cloud integration or security testing must use explicitly authorized environments and appropriate safeguards.

## Future Enhancements

- Authorized AWS sandbox integration.
- Cloud IAM data ingestion.
- Behavior-based MITRE ATT&CK validation.
- Expanded detection test datasets.
- Improved SOC investigation and reporting.
- Additional dashboard analytics.
- Controlled and auditable response automation.

## Project Status

Core prototype modules, simulated security workflows, dashboard implementation, and Neo4j database integration have been implemented and tested.

Final documentation, packaging, and authorized cloud integration remain pending.

---

**Falcon Strike-AI | Educational Cybersecurity Prototype**
