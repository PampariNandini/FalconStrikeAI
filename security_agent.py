from strands import Agent
from strands.models import OllamaModel

def calculate_path_risk(permission, resource):
    permission_scores = {"ADMIN": 50, "WRITE": 30, "READ": 10}
    resource_scores = {"s3-production": 30, "ec2-production": 25}

    score = min(
        permission_scores.get(permission.upper(), 0)
        + resource_scores.get(resource, 0),
        100
    )

    if score >= 80:
        level = "CRITICAL"
    elif score >= 60:
        level = "HIGH"
    elif score >= 40:
        level = "MEDIUM"
    else:
        level = "LOW"

    return score, level

def generate_remediation(permission, risk_level):
    if permission.upper() == "ADMIN":
        recommendation = "Replace unnecessary ADMIN access with minimum required permissions."
    elif permission.upper() == "WRITE":
        recommendation = "Restrict WRITE access to approved operations."
    else:
        recommendation = "Review whether READ access is still required."

    if risk_level == "CRITICAL":
        priority = "URGENT"
    elif risk_level == "HIGH":
        priority = "HIGH"
    else:
        priority = "NORMAL"

    return priority, recommendation

def main():
    username = "user_01"
    permission = "ADMIN"
    resource = "s3-production"

    score, level = calculate_path_risk(permission, resource)
    priority, recommendation = generate_remediation(permission, level)

    model = OllamaModel(
        host="http://localhost:11434",
        model_id="llama3.2:1b"
    )

    agent = Agent(model=model)

    prompt = (
        f"Explain this simulated IAM security finding in simple terms. "
        f"User: {username}. Permission: {permission}. "
        f"Resource: {resource}. Risk score: {score}/100. "
        f"Risk level: {level}. Remediation priority: {priority}. "
        f"Recommendation: {recommendation}. "
        f"Do not change any supplied values. "
        f"Do not invent additional findings."
    )

    explanation = agent(prompt)

    print("\n===== FALCON STRIKE-AI =====")
    print("===== AI SECURITY ANALYSIS REPORT =====")
    print("Data Type: SIMULATED")
    print(f"Username: {username}")
    print(f"Permission: {permission}")
    print(f"Resource: {resource}")
    print(f"Risk Score: {score}/100")
    print(f"Risk Level: {level}")
    print(f"Remediation Priority: {priority}")
    print(f"Recommendation: {recommendation}")
    print("\n===== AI EXPLANATION =====")
    print(explanation)

if __name__ == "__main__":
    main()
