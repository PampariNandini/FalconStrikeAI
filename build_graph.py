
from neo4j import GraphDatabase
from getpass import getpass

URI = "bolt://172.29.48.1:7687"
USERNAME = "neo4j"
PASSWORD = getpass("Enter your Neo4j password: ")

driver = GraphDatabase.driver(
    URI,
    auth=(USERNAME, PASSWORD)
)

# Simulated cloud resources and IAM access
access_data = [
    {
        "username": "user_01",
        "resource": "s3-production",
        "resource_type": "S3Bucket",
        "permission": "ADMIN"
    },
    {
        "username": "user_01",
        "resource": "ec2-production",
        "resource_type": "EC2Instance",
        "permission": "ADMIN"
    },
    {
        "username": "user_02",
        "resource": "s3-production",
        "resource_type": "S3Bucket",
        "permission": "READ"
    },
    {
        "username": "user_03",
        "resource": "s3-production",
        "resource_type": "S3Bucket",
        "permission": "WRITE"
    },
    {
        "username": "user_03",
        "resource": "ec2-production",
        "resource_type": "EC2Instance",
        "permission": "WRITE"
    }
]

try:
    driver.verify_connectivity()

    with driver.session(database="neo4j") as session:

        for item in access_data:
            session.run(
                """
                MATCH (u:IAMUser {username: $username})
                MERGE (r:CloudResource {name: $resource})
                SET r.resource_type = $resource_type,
                    r.simulated = true
                MERGE (u)-[a:HAS_ACCESS]->(r)
                SET a.permission = $permission,
                    a.simulated = true
                """,
                **item
            )

        print("\nGraph relationships created successfully!")

        result = session.run(
            """
            MATCH (u:IAMUser)-[a:HAS_ACCESS]->(r:CloudResource)
            RETURN u.username AS username,
                   a.permission AS permission,
                   r.name AS resource
            ORDER BY username, resource
            """
        )

        print("\n===== IAM ACCESS GRAPH =====")

        for record in result:
            print(
                record["username"],
                "--",
                record["permission"],
                "-->",
                record["resource"]
            )

finally:
    driver.close()

