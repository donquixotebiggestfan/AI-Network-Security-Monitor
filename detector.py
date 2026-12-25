import json
from datetime import datetime

logs = []
with open(r"C:\Program Files\Suricata\log\eve.json", "r") as file:
    for line in file:
        log = json.loads(line)
        logs.append(log)

#----------------
# Current Features:
# Tracks network activity by source IP and destination IP.
# Tracks unique ports and individual connection events.
# Uses a sliding time window to analyze suspicious activity.
# Detects possible port scans.
# Detects repeated connection attempts to the same port.
# Assigns LOW, MEDIUM, or HIGH severity levels.
# Stores detected threats for later use by the dashboard.

#Detection Settings
PORT_SCAN_THRESHOLD = 3 # Number of unique ports needed to trigger a possible port scan.
TIME_WINDOW_SECONDS = 10 # Number of seconds used for the sliding time window.

MEDIUM_SEVERITY_THRESHOLD = 5 # Number of unique ports needed for MEDIUM severity.
HIGH_SEVERITY_THRESHOLD = 10 # Number of unique ports needed for HIGH severity.

REPEATED_ATTEMPT_THRESHOLD = 5 # Number of repeated connection attempts to become suspicous.
REPEATED_MEDIUM_THRESHOLD = 10 # Number of repeated attempts needed for MEDIUM severity.
REPEATED_HIGH_THRESHOLD = 20 # Number of repeated attempts for HIGH severity
IGNORE_REPEATED_PORTS = {53, 80, 443, 5353}

TRAFFIC_SPIKE_THRESHOLD = 50 # Number of network events from one source IP within the time window.
TRAFFIC_SPIKE_MEDIUM_THRESHOLD = 100 # Number of events needed for MEDIUM severity.
TRAFFIC_SPIKE_HIGH_THRESHOLD = 200 # Number of events needed for HIGH severity.

def run_detector():
    #Dictionaries
    ports_by_ip = {} # Stores each computer/IP and its set of unique ports.
    times_by_ip = {} # Stores each computer/IP and its list of timestamps.
    ports_by_connection = {} # Stores ports separately for each source IP and destination IP pair.
    times_by_connection = {} # Stores timestamps separately for each source IP and destination IP pair.
    events_by_connection = {} # Stores the actual network events for each source -> destination connection.

    #Detected Threats
    detected_threats = [] # Stores every threat the detector finds.

    #------------------------------------
    for log in logs: # Loop through each network log one at a time.
        # Only analyze completed network flows so the same connection is not counted multiple times.
        if log.get("event_type") != "flow":
            continue
        # Skip suricata events that do not contain normal network connection information.
        if "src_ip" not in log or "dest_ip" not in log or "dest_port" not in log:
            continue

        source_ip = log["src_ip"] # Grab the computer that sent the traffic.
        destination_ip = log["dest_ip"] # Grab the computer that recieved the traffic.
        port = log["dest_port"] # Grab the destination port that was accessed.

        timestamp = log["timestamp"] # Grab when this network event happened.
        timestamp = datetime.fromisoformat(timestamp) # Convert the timestamp text into actual Python time.
        connection = (source_ip, destination_ip) # Combine sender + receiver into one connection label.

        event = {
            "port": port,
            "timestamp": timestamp
        }

        if source_ip not in ports_by_ip: # Does this computer already have a port bucket?
            ports_by_ip[source_ip] = set() # Make an empty set/bucket for it.

        if source_ip not in times_by_ip: # Does this computer already have a time bucket?
            times_by_ip[source_ip] = [] # Make an empty time list/bucket for this computer.

        if connection not in ports_by_connection: # Does this connection already have a port bucket?
            ports_by_connection[connection] = set() # Make an empty port bucket for this connection.

        if connection not in times_by_connection: # Does this connection already have a time bucket?
            times_by_connection[connection] = [] # Make an empty time list/bucket for this connection.

        if connection not in events_by_connection: # Does this connection already have an event bucket?
            events_by_connection[connection] = [] # Make an empty event list/bucket for this connection.

        ports_by_ip[source_ip].add(port) # Put the current port into that computer's bucket.
        times_by_ip[source_ip].append(timestamp) # Put the current timestamp into that computer's bucket.

        ports_by_connection[connection].add(port) # Put this port into this connection's bucket.
        times_by_connection[connection].append(timestamp) # Put this timestamp into connection's time bucket.
        events_by_connection[connection].append(event) # Put the whole event into this connection's event bucket.

    #------------------------------------

    #------------------------------------
    # Go through each computer and display a summary of its port activity and timing.
    for source_ip in ports_by_ip: # Go through each computer/IP one at a time.
        ports = ports_by_ip[source_ip] # Grab THIS computer's bucket of ports.
        times = times_by_ip[source_ip] # Grab THIS computer's bucket of timestamps.
        first_time = min(times) # Grab the first timestamp from this computer's activity.
        last_time = max(times) # Grab the last timestamp from this computer's activity.
        time_difference = last_time - first_time # Calculate the time difference between the first and last timestamp.
        time_in_seconds = time_difference.total_seconds() # Change the time difference into basic seconds format.
        number_of_ports = len(ports) # Count how many unique ports THIS computer accessed.
    #------------------------------------

    #------------------------------------
    for connection in ports_by_connection: # Go through each source IP -> destination IP connection one at a time.
        ports = ports_by_connection[connection] # Grab THIS connection's bucket of unique ports.
        times = times_by_connection[connection] # Grab THIS connection's bucket of timestamps.
        events = events_by_connection[connection] # Grab all events belonging to THIS connection.
        port_scan_reported = False # Remember whether we already reported a port scan for THIS connection.
        repeated_attempts_reported = False # Remember whether we already reported repeated attempts for THIS connection.

        # Give every event a turn being the START of a time window.
        for starting_event in events:
            window_start = starting_event["timestamp"] # Use this event's time as the start of the window.
            ports_in_window = set() # Make an empty bucket for unique ports inside THIS window.
            attempts_by_port = {} # Stores how many times each port was attempted inside THIS time window.

            # Go through all the events to see which ones fall inside this window.
            for event in events:
                event_port = event["port"] # Grab this event's port.
                event_time = event["timestamp"] # Grab when this event happened.

                # Calculate how many seconds after the window started this event.
                time_from_start = event_time - window_start 
                time_from_start_seconds = time_from_start.total_seconds()

                # Only count events that happened only inside the chosen time window.
                if time_from_start_seconds >= 0 and time_from_start_seconds <= TIME_WINDOW_SECONDS:
                    ports_in_window.add(event_port) # Add this port to the unique port bucket.

                    if event_port not in attempts_by_port: # Is this the first attempt we've seen for this port?
                        attempts_by_port[event_port] = 0 # Start this port's counter at 0.

                    attempts_by_port[event_port] += 1 # Add 1 attempt to THIS specific port.

            # Count how many unique ports were found inside this specific time window.

            ports_in_window_count = len(ports_in_window) # Count how many unique ports are inside THIS window.
            if ports_in_window_count >= PORT_SCAN_THRESHOLD and port_scan_reported == False: # Check if THIS window reached the port-scan threshold, and wasn't reported already.
                if ports_in_window_count >= HIGH_SEVERITY_THRESHOLD:
                    severity = "HIGH"
                elif ports_in_window_count >= MEDIUM_SEVERITY_THRESHOLD:
                    severity = "MEDIUM"
                else:
                    severity = "LOW" 

                threat = {
                    "type": "Port Scan", # Store what kind of threat was deteced.
                    "severity": severity, # Store how serious the threat is: LOW, MEDIUM, or HIGH.
                    "source_ip": connection[0], # Store the computer that SENT the suspicous traffic.
                    "destination_ip": connection[1], # Store the computer that RECIEVED the suspicous traffic.
                    "ports": ports_in_window, # Store the unique ports accessed during the suspicous time window.
                    "unique_ports": ports_in_window_count, # Store how many unique ports were accessed.
                    "window_start": window_start, # Store when the suspicous time window started.
                    "time_window": TIME_WINDOW_SECONDS # Store how long the detection window was in seconds.
                }
                detected_threats.append(threat) # Put the finished threat card into the detected threats list.
                port_scan_reported = True # Remember that we already reported a port scan for THIS connection

            # Check each port to see if the same port was attempted too many times.
            for repeated_port in attempts_by_port:
                attempts = attempts_by_port[repeated_port]

                if repeated_port not in IGNORE_REPEATED_PORTS and attempts >= REPEATED_ATTEMPT_THRESHOLD and repeated_attempts_reported == False:
                    if attempts >= REPEATED_HIGH_THRESHOLD:
                        repeated_severity = "HIGH"
                    elif attempts >= REPEATED_MEDIUM_THRESHOLD:
                        repeated_severity = "MEDIUM"
                    else:
                        repeated_severity = "LOW"

                    repeated_threat = {
                        "type": "Repeated Connection Attempts",
                        "severity": repeated_severity,
                        "source_ip": connection[0],
                        "destination_ip": connection[1],
                        "ports": {repeated_port},
                        "unique_ports": 1,
                        "attempts": attempts,
                        "window_start": window_start,
                        "time_window": TIME_WINDOW_SECONDS
                    }

                    detected_threats.append(repeated_threat) # Put the repeated-attempt threat card into the detected threats list.
                    repeated_attempts_reported = True # Remember that we already reported repeated attempts for THIS connection.

    return detected_threats, ports_by_ip, ports_by_connection


if __name__ == "__main__":
    detected_threats, ports_by_ip, ports_by_connection = run_detector()

    print("=== Threat Summary ===")
    if len(detected_threats) == 0:
        print("No threats detected.")

    for threat in detected_threats:
        print(f"Threat Type: {threat['type']}")
        print(f"Severity: {threat['severity']}")
        print(f"Source IP: {threat['source_ip']}")
        print(f"Destination IP: {threat['destination_ip']}")
        print(f"Ports: {threat['ports']}")
        print(f"Unique Ports: {threat['unique_ports']}")

        if threat["type"] == "Repeated Connection Attempts":
            print(f"Attempts: {threat['attempts']}")

        print(f"Window Start: {threat['window_start']}")
        print(f"Time Window: {threat['time_window']} Seconds")
        print("")
