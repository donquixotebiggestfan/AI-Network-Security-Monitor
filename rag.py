import chromadb
import ollama

#----------------------------------
# Create a local ChromaDB database
chroma_client = chromadb.PersistentClient(path="./chroma_db")

# Create a collection where our cybersecurity knowledge be stored.
security_collection = chroma_client.get_or_create_collection(
    name="security_knowledge"
)
#----------------------------------


#----------------------------------
# Cybersecurity knowledge that will be stored in our RAG database.
security_knowledge = {
    "mitre-t1046": """
MITRE ATT&CK T1046 - Network Service Discovery.

Network Service Discovery involves searching systems for available network services.

Attackers may scan multiple ports to discover which services are running before attempting further attacks.

Defenders should investigate the source of the scan, determine whether it was authorized, and review the target system for related suspicious activity.
""",

    "mitre-t1110": """
MITRE ATT&CK T1110 - Brute Force.

Brute Force involves repeatedly attempting authentication or access until the attacker succeeds.

A large number of repeated connection or login attempts against the same service may indicate brute-force activity.

Defenders should investigate the source, review authentication logs, check for failed login attempts, and determine whether an account was compromised.
""",

    "normal-web-traffic": """
Normal HTTPS Web Traffic.

Normal web browsing commonly creates connections to destination port 443.

Multiple HTTPS connections alone do not necessarily indicate malicious activity because browsers and applications regularly contact many web servers.

Defenders should consider the surrounding behavior before treating ordinary HTTPS traffic as suspicious.
"""
}
#----------------------------------


#----------------------------------
# Go through every piece of security knowledge and store it in ChromaDB.
for knowledge_id in security_knowledge:

    knowledge_text = security_knowledge[knowledge_id]

    # Turn this piece of cybersecurity knowledge into an embedding.
    embedding_response = ollama.embed(
        model="nomic-embed-text:latest",
        input=knowledge_text
    )

    knowledge_embedding = embedding_response["embeddings"][0]

    # Store the text and its embedding inside ChromaDB.
    security_collection.upsert(
        ids=[knowledge_id],
        documents=[knowledge_text],
        embeddings=[knowledge_embedding]
    )

print("Security knowledge added to ChromaDB.")
#----------------------------------


#----------------------------------
# Search our security knowledge base for information related to a threat.
def search_security_knowledge(query):

    # Turn off the search question into an embedding.
    query_reponse = ollama.embed(
        model = "nomic-embed-text:latest",
        input = query
    )

    query_embedding = query_reponse["embeddings"][0]

    # Search ChromaDB for the most simila piece of security knowledge.
    results = security_collection.query(
        query_embeddings=[query_embedding],
        n_results=1
    )

    # Return the matching security information
    return results["documents"][0][0]
#----------------------------------


#----------------------------------
# Test the search system.
if __name__ == "__main__":

    test_query = "A computer made several normal secure web connections on port 443."

    result = search_security_knowledge(test_query)

    print("")
    print("=== RAG SEARCH RESULT ===")
    print(result)
#----------------------------------