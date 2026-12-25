import streamlit as st # Import Streamlit so we can build the dashboard webpage.
import detector # Import our detector.py so the dashboard can use detected network threats.
import ai_analyzer # Import our AI analyzer so Llama can explain detected threats.
import mitre_mapping # Import our MITRE ATT&CK mappings.

# Command to run streamlit
#py -m streamlit run dashboard.py

#----------------------------------
# Run the network detector and grab the information it found.
detected_threats, ports_by_ip, ports_by_connection = detector.run_detector()
#----------------------------------


#----------------------------------
# Create a Demo Mode checkbox so we can safely test the dashboard with a fake threat.
demo_mode = st.checkbox("Demo Mode")

# If Demo Mode is turned on, add a fake port scan for testing.
if demo_mode:
    demo_threat = {
        "type": "Port Scan",
        "severity": "HIGH",
        "source_ip": "192.168.1.50",
        "destination_ip": "192.168.1.31",
        "ports": {21, 22, 23, 80, 443},
        "unique_ports": 5,
        "window_start": "Demo",
        "time_window": 10
    }

    detected_threats.append(demo_threat)
#----------------------------------


#----------------------------------
# Start counters for each threat severity level.
low_count = 0
medium_count = 0
high_count = 0

# Go through every detected threat and add it to the correct severity counter.
for threat in detected_threats:
    if threat["severity"] == "LOW":
        low_count += 1
    elif threat["severity"] == "MEDIUM":
        medium_count += 1
    elif threat["severity"] == "HIGH":
        high_count += 1
#----------------------------------


#----------------------------------
# Display the main dashboard title and description.
st.title("AI Network Security Monitor")
st.write("Network Monitoring Dashboard")
#----------------------------------


#----------------------------------
# Create four columns so the threat counters appear next to each other.
column1, column2, column3, column4 = st.columns(4)

# Display the total of threats and how many are LOW, MEDIUM, or HIGH.
column1.metric("Total Threats", len(detected_threats))
column2.metric("Low", low_count)
column3.metric("Medium", medium_count)
column4.metric("High", high_count)
#----------------------------------


#----------------------------------
# Start the Network Activity section of the dashboard.
st.subheader("Network Activity")

# Create the two columns for the network activity counters.
network_column1, network_column2 = st.columns(2)

# Show how many different hosts and connections the detector saw.
network_column1.metric("Hosts Observed", len(ports_by_ip))
network_column2.metric("Connections Observed", len(ports_by_connection))
#----------------------------------


#----------------------------------
# Create an empty list that will hold the network connection for the table.
network_data = []

# Go through every source IP -> destination IP connection the detector found.
for connection in ports_by_connection:
    source_ip = connection[0]
    destination_ip = connection[1]
    ports = ports_by_connection[connection]

    # Add this connection's information to our network.
    network_data.append({
        "Source IP": source_ip,
        "Destination IP": destination_ip,
        "Ports": str(ports)
    })
# Display all the network connection information as a table.
st.dataframe(network_data)
#----------------------------------


#----------------------------------
# Start the recent Recent Threats section.
st.subheader("Recent Threats")

# If the detector found nothing suspicous, show a green message.
if len(detected_threats) == 0:
    st.success("No Threats Detected.")
#----------------------------------

#----------------------------------
# Go through every threat the detector found and display its information.
for threat in detected_threats:
    st.write("---")
    st.write(f"Threat Type: {threat['type']}") # Show what kind of threat was detected.
    st.write(f"Severity: {threat['severity']}") # Show how seruous the threat is.
    st.write(f"Source IP: {threat['source_ip']}") # Show where the suspicous traffic came from.
    st.write(f"Destination IP: {threat['destination_ip']}") # Show where the suspicous traffic was going.
    st.write(f"Ports: {threat['ports']}") # Show which ports were involved.

    # Look up the MITRE ATT&CK technique that matches this threat.
    mitre_info = mitre_mapping.get_mitre_info(threat["type"])

    # Display the MITRE information if a matching technique was found.
    if mitre_info is not None:
        st.write(f"MITRE ATT&CK: {mitre_info['technique_id']} - {mitre_info['technique_name']}")
        st.write(f"MITRE Description: {mitre_info['description']}")

    # Create a separate AI analysis button for this specific threat.
    if st.button("Analyze with AI", key=f"{threat['type']}-{threat['source_ip']}-{threat['window_start']}"):

        # Show a loading message while the local Llama model analyzes the threat.
        with st.spinner("Llama is analyzing this threat..."):
            ai_analysis = ai_analyzer.analyze_threat(threat)
        
        # Display LLama's security explanation and reccomended next steps.
        st.subheader("AI Security Analysis")
        st.write(ai_analysis)
#----------------------------------
