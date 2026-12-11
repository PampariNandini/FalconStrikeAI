
# Falcon Strike-AI
# IAM Security Analysis Engine

def calculate_iam_risk(user):
    """Calculate the risk score of an IAM user."""

    score = 20

    permission = user["permission_level"].lower()

    if permission == "admin":
        score += 60
    elif permission == "write":
        score += 30
    elif permission == "read":
        score += 10

    if user["public_access"]:
        score += 20

    score = min(score, 100)

    if score >= 80:
        risk_level = "CRITICAL"
    elif score >= 60:
        risk_level = "HIGH"
    elif score >= 40:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return {
        "username": user["username"],
        "risk_score": score,
        "risk_level": risk_level
    }


def analyse_iam_users(users):
    """Analyse multiple IAM users."""

    reports = []

    for user in users:
        report = calculate_iam_risk(user)
        reports.append(report)

    return reports


def identify_high_risk_users(reports):
    """Identify users with HIGH or CRITICAL risk."""

    high_risk_users = []

    for report in reports:
        if report["risk_level"] in ["HIGH", "CRITICAL"]:
            high_risk_users.append(report)

    return high_risk_users


def generate_recommendation(user, report):
    """Generate security recommendations based on IAM risk."""

    recommendations = []

    permission = user["permission_level"].lower()
    public_access = user["public_access"]
    risk_level = report["risk_level"]

    if permission == "admin":
        recommendations.append(
            "Review administrator permissions and apply least privilege."
        )

    if public_access:
        recommendations.append(
            "Review public exposure and restrict unnecessary access."
        )

    if risk_level == "CRITICAL":
        recommendations.append(
            "Prioritise immediate security review."
        )

    elif risk_level == "HIGH":
        recommendations.append(
            "Schedule a priority security review."
        )

    elif risk_level == "MEDIUM":
        recommendations.append(
            "Monitor permissions and review access regularly."
        )

    else:
        recommendations.append(
            "Continue routine security monitoring."
        )

    return recommendations

if __name__ == "__main__":

    simulated_users = [
        {
            "username": "user_01",
            "permission_level": "admin",
            "public_access": True
        },
        {
            "username": "user_02",
            "permission_level": "read",
            "public_access": False
        },
        {
            "username": "user_03",
            "permission_level": "write",
            "public_access": True
        }
    ]

    results = analyse_iam_users(simulated_users)

    print("\n===== FALCON STRIKE-AI =====")
    print("===== IAM SECURITY REPORT =====\n")

    for result in results:
        print("Username:", result["username"])
        print("Risk Score:", str(result["risk_score"]) + "/100")
        print("Risk Level:", result["risk_level"])
        print("-----------------------------")

    high_risk = identify_high_risk_users(results)

    print("\n===== HIGH RISK USERS =====\n")

    for user in high_risk:
        print(
            user["username"],
            "-",
            str(user["risk_score"]) + "/100",
            "-",
            user["risk_level"]
        )

    print("\nTotal risky users:", len(high_risk))
print("\n===== SECURITY RECOMMENDATIONS =====\n")

for user in simulated_users:
    report = calculate_iam_risk(user)

    recommendations = generate_recommendation(user, report)

    print("User:", user["username"])
    for recommendation in recommendations:
        print("-", recommendation)

    print("-----------------------------")
