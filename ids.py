from scapy.all import *
from collections import defaultdict
import time
import datetime

# Port scan tracking
port_scan_tracker = defaultdict(list)
last_alert_time_portscan = defaultdict(float)

# Ping flood tracking
ping_tracker = defaultdict(list)
last_alert_time_ping = defaultdict(float)

# NEW - SYN flood tracking
syn_tracker = defaultdict(list)
last_alert_time_syn = defaultdict(float)

THRESHOLD = 15
TIME_WINDOW = 2
ALERT_COOLDOWN = 10

PING_THRESHOLD = 20
PING_TIME_WINDOW = 2

# NEW - SYN flood settings
SYN_THRESHOLD = 25       # more than 25 SYN packets...
SYN_TIME_WINDOW = 2      # ...within 2 seconds = suspicious

def log_alert(alert_type, src_ip, details):
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log_line = f"{timestamp} | {alert_type} | {src_ip} | {details}"
    print(f"🚨 ALERT! {log_line}")
    with open("alerts.log", "a") as f:
        f.write(log_line + "\n")

def detect_port_scan(packet):
    if IP in packet and TCP in packet:
        src_ip = packet[IP].src
        dst_port = packet[TCP].dport
        current_time = time.time()

        port_scan_tracker[src_ip].append((dst_port, current_time))
        port_scan_tracker[src_ip] = [
            (port, t) for (port, t) in port_scan_tracker[src_ip]
            if current_time - t <= TIME_WINDOW
        ]

        recent_ports = set(port for (port, t) in port_scan_tracker[src_ip])
        port_count = len(recent_ports)

        if port_count > THRESHOLD:
            if current_time - last_alert_time_portscan[src_ip] > ALERT_COOLDOWN:
                log_alert("PORT_SCAN", src_ip, f"{port_count} ports in {TIME_WINDOW}s")
                last_alert_time_portscan[src_ip] = current_time

def detect_ping_flood(packet):
    if IP in packet and ICMP in packet:
        src_ip = packet[IP].src
        current_time = time.time()

        ping_tracker[src_ip].append(current_time)
        ping_tracker[src_ip] = [
            t for t in ping_tracker[src_ip]
            if current_time - t <= PING_TIME_WINDOW
        ]

        ping_count = len(ping_tracker[src_ip])

        if ping_count > PING_THRESHOLD:
            if current_time - last_alert_time_ping[src_ip] > ALERT_COOLDOWN:
                log_alert("PING_FLOOD", src_ip, f"{ping_count} pings in {PING_TIME_WINDOW}s")
                last_alert_time_ping[src_ip] = current_time

# NEW FUNCTION - SYN Flood Detection
def detect_syn_flood(packet):
    if IP in packet and TCP in packet:
        # Check if this packet has ONLY the SYN flag set (flags value 'S')
        if packet[TCP].flags == "S":
            src_ip = packet[IP].src
            current_time = time.time()

            syn_tracker[src_ip].append(current_time)
            syn_tracker[src_ip] = [
                t for t in syn_tracker[src_ip]
                if current_time - t <= SYN_TIME_WINDOW
            ]

            syn_count = len(syn_tracker[src_ip])

            if syn_count > SYN_THRESHOLD:
                if current_time - last_alert_time_syn[src_ip] > ALERT_COOLDOWN:
                    log_alert("SYN_FLOOD", src_ip, f"{syn_count} SYN packets in {SYN_TIME_WINDOW}s")
                    last_alert_time_syn[src_ip] = current_time

def analyze_packet(packet):
    detect_port_scan(packet)
    detect_ping_flood(packet)
    detect_syn_flood(packet)  # NEW

print("🛡️ IDS Started (Port Scan + Ping Flood + SYN Flood Detection)...")
sniff(prn=analyze_packet, iface="lo", store=0)
