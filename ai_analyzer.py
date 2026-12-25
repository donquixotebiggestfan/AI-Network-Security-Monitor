import ollama
import rag # Import our RAG system so the AI can retrieve cybersecurity knowledge.

def analyze_threat(threat):
    # Create a search query from the detected threat.
    search_query = f"""
    Threat Type: {threat['type']}
    Source IP: {threat['source_ip']}
    Destination IP: {threat['destination_ip']}
    Ports: {threat['ports']}
    """

    # Search ChromaDB for cybersecurity information related to this threat.
    retrieved_knowledge = rag.search_security_knowledge(search_query)

    prompt = f"""
Relevant cybersecurity reference information:

{retrieved_knowledge}

Use the reference information above when analyzing the threat.
Do not claim the activity is definitely malicious unless the evidence supports that conclusion.

You are a cybersecurity assistant.

Analyze this detected network threat:

Threat Type: {threat['type']}
Severity: {threat['severity']}
Source IP: {threat['source_ip']}
Destination IP: {threat['destination_ip']}
Ports: {threat['ports']}

Explain in simple language:
1. What happened?
2. Why could it be suspicous?
3. What should the user investigate next?

Keep the answer short and easy to understand?
"""

    response = ollama.chat(
        model = "llama3.2:latest",
        messages=[
            {
                "role": "user",
                "content": prompt
            }
        ]
    )

    return response["message"]["content"]

if __name__ == "__main__":

    test_threat = {
        "type": "Port Scan",
        "severity": "HIGH",
        "source_ip": "192.168.1.50",
        "destination_ip": "192.168.1.31",
        "ports": {21, 22, 23, 80, 443}
    }

    analysis = analyze_threat(test_threat)

    print("=== AI SECURITY ANALYSIS ===")
    print(analysis)