# AI Network Security Monitor

A network security project using Python, Suricata, Streamlit, and local AI.

The program monitors network traffic, looks for suspicious activity, and displays the results on a dashboard. When a threat is detected, a local Llama model can explain what happened and suggest what to investigate next.

## Features

- Monitors network traffic with Suricata
- Reads Suricata `eve.json` logs with Python
- Detects port scans and repeated connection attempts
- Assigns LOW, MEDIUM, or HIGH severity levels
- Displays activity and threats on a Streamlit dashboard
- Maps threats to MITRE ATT&CK techniques
- Uses Llama 3.2 locally through Ollama to explain threats
- Uses ChromaDB and RAG to provide relevant security information
- Includes a Demo Mode for safe testing

## How It Works

```text
Network Traffic
      ↓
   Suricata
      ↓
   eve.json
      ↓
Python Detector
      ↓
MITRE ATT&CK
      ↓
ChromaDB / RAG
      ↓
Llama 3.2
      ↓
Streamlit Dashboard
```

Suricata collects network data and Python checks it for suspicious patterns.

When suspicious activity is detected, the program retrieves related cybersecurity information and gives it to Llama. Llama then explains the alert in simple language and suggests what to investigate next.

## Example

A computer contacting many different ports in a short period can be detected as a possible **Port Scan**.

The detection can be mapped to:

**MITRE ATT&CK T1046 — Network Service Discovery**

The **Analyze with AI** button then generates a simple explanation and recommended next steps.

## Technologies

- Python
- Suricata
- Streamlit
- Ollama / Llama 3.2
- ChromaDB
- RAG
- MITRE ATT&CK

## Running It

Install the Python packages:

```powershell
py -m pip install -r requirements.txt
```

Also required:

- Suricata
- Npcap
- Ollama
- `llama3.2`
- `nomic-embed-text`

Start the dashboard with:

```powershell
py -m streamlit run dashboard.py
```

`start_monitor.bat` can also start Suricata and the dashboard together.

> **Note:** The batch file currently contains a machine-specific Npcap network adapter ID and may need to be changed on another computer.

## Demo Mode

Demo Mode creates a safe fake port-scan alert.

This allows the threat detection, MITRE ATT&CK mapping, RAG, and AI analysis to be demonstrated without generating an actual attack.

## Limitations

This is a student/portfolio project, not a production security tool.

Detection rules may need additional tuning, the RAG knowledge base is small, and some setup is Windows/machine-specific. AI analysis is intended to help investigate alerts, not prove that activity is malicious.

## Project Goal

Combine traditional network monitoring with local AI-assisted security analysis:

**Suricata monitors → Python detects → MITRE/RAG adds context → Llama explains → Streamlit displays.**
