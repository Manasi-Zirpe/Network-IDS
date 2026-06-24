# 🛡️ Network Intrusion Detection System (IDS)

A lightweight, Python-based Network Intrusion Detection System that monitors live network traffic in real-time and detects suspicious activity such as port scans, ping floods, and SYN floods.

## 📋 Features

- **Port Scan Detection** — Identifies when a single IP attempts to connect to multiple ports rapidly (reconnaissance behavior)
- **Ping Flood Detection** — Detects abnormally high volumes of ICMP (ping) traffic, indicative of Denial-of-Service attempts
- **SYN Flood Detection** — Detects incomplete TCP handshake attempts used to exhaust server resources
- **Time-Window Based Analysis** — Only flags activity occurring within a short, suspicious time frame, reducing false positives from normal background traffic
- **Alert Cooldown System** — Prevents alert spam/fatigue by limiting repeated alerts for the same IP within a cooldown period
- **Centralized Logging** — All alerts are saved with timestamps to a single `alerts.log` file, labeled by type for easy filtering
- **Real-Time Web Dashboard** — Live, auto-refreshing dashboard built with Flask to visualize alerts as they happen

## 🛠️ Tech Stack

- **Language:** Python 3
- **Core Library:** Scapy (packet capture and analysis)
- **Dashboard:** Flask
- **Environment:** WSL (Windows Subsystem for Linux) / Ubuntu
- **Testing Tools:** Nmap (port scan/SYN scan simulation), ping (ICMP flood simulation)

## ⚙️ How It Works

1. The script uses Scapy's `sniff()` function to capture live packets on the network interface
2. Each packet is analyzed for three patterns:
   - **TCP packets** → tracked per source IP to detect rapid multi-port connection attempts (port scan)
   - **ICMP packets** → tracked per source IP to detect rapid ping bursts (ping flood)
   - **TCP SYN flags** → tracked per source IP to detect incomplete handshake floods (SYN flood)
3. A sliding time window (default: 2 seconds) ensures only *recent* activity is counted, filtering out unrelated background noise
4. If suspicious activity crosses a defined threshold, an alert is logged — but only once per cooldown period (default: 10 seconds) to avoid alert spam
5. A Flask-based dashboard reads the alert log and displays live statistics and recent alerts, auto-refreshing every 3 seconds

## 🚀 Installation & Setup

```bash
git clone https://github.com/yourusername/Network-IDS.git
cd Network-IDS

python3 -m venv myenv
source myenv/bin/activate

pip install scapy flask
```

## ▶️ Usage

Run the IDS (requires sudo for packet capture):
```bash
sudo myenv/bin/python3 ids.py
```

Run the dashboard (in a separate terminal):
```bash
python3 dashboard.py
```
Then visit `http://localhost:5000` in your browser.

To test detection, simulate attacks in another terminal:
```bash
nmap -p 1-50 localhost                  # Port scan
sudo nmap -sS -p 1-50 localhost         # SYN flood
ping -c 50 -i 0.01 localhost            # Ping flood
```

## 🧩 Challenges & Key Learnings

While testing, I discovered that simply counting total ports/pings per IP caused **false positives** — the detector was picking up normal background network activity alongside actual scan traffic, since both originated from the same local IP.

To solve this, I implemented:
- A **time-window filter**, so only rapid, recent activity counts toward detection
- An **alert cooldown mechanism**, to prevent the same threat from triggering dozens of duplicate alerts (a real issue known as "alert fatigue" in production security systems)

This taught me a core lesson in intrusion detection: **distinguishing genuine threats from normal background noise is one of the hardest and most important parts of building reliable security tools.**

## 🔮 Future Improvements

- Email/Slack notifications for critical alerts
- Integrate with threat intelligence feeds (known malicious IP lists)
- Persistent database storage instead of flat log file
- Containerize with Docker for easier deployment

## 👩‍💻 Author

**Manasi Zirpe**  
BCA Final Year | Incoming MSc Cybersecurity Student, MIT Alandi
