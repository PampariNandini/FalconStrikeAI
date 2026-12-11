from neo4j import GraphDatabase
from getpass import getpass
from mitre_mapping import map_mitre_technique

URI = "bolt://172.29.48.1:7687"
USERNAME = "neo4j"
PASSWORD = getpass("Enter your Neo4j password: ")

driver = GraphDatabase.driver(
    URI,
    auth=(USERNAME, PASSWORD)
)

def save_mappings(tx):
    result = tx.run("""
        MATCH (u:IAMUser)-[a:HAS_ACCESS]->(r:CloudResource)
        RETURN u.username AS username,
               a.permission AS permission,
               r.name AS resource
    """)

    paths = list(result)

    for path in paths:
        mapping = map_mitre_technique(path["permission"])

        tx.run("""
            MATCH (u:IAMUser {username: $username})
                  -[a:HAS_ACCESS]->
                  (r:CloudResource {name: $resource})
            WHERE a.permission = $permission
            SET a.mitre_technique_id = $technique_id,
                a.mitre_technique_name = $technique_name,
                a.mitre_tactic = $tactic,
                a.mitre_description = $description
        """,
        username=path["username"],
        permission=path["permission"],
        resource=path["resource"],
        technique_id=mapping["technique_id"],
        technique_name=mapping["technique_name"],
        tactic=mapping["tactic"],
        description=mapping["description"])

        print(
            f"{path['username']} | {path['permission']} | "
            f"{path['resource']} | {mapping['technique_id']} | "
            f"{mapping['technique_name']}"
        )

    return len(paths)

try:
    with driver.session(database="neo4j") as session:
        count = session.execute_write(save_mappings)

    print(f"\nSuccessfully mapped {count} simulated access paths.")

finally:
    driver.close()
