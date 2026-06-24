from flask import Flask, render_template_string
import os

app = Flask(__name__)

HTML_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
    <title>Network IDS Dashboard</title>
    <meta http-equiv="refresh" content="3">
    <style>
        body {
            background-color: #0d1117;
            color: #c9d1d9;
            font-family: 'Courier New', monospace;
            padding: 20px;
        }
        h1 {
            color: #58a6ff;
            border-bottom: 2px solid #58a6ff;
            padding-bottom: 10px;
        }
        .stats {
            display: flex;
            gap: 20px;
            margin: 20px 0;
        }
        .stat-box {
            background-color: #161b22;
            border: 1px solid #30363d;
            border-radius: 8px;
            padding: 15px 25px;
            text-align: center;
        }
        .stat-number {
            font-size: 28px;
            font-weight: bold;
            color: #f85149;
        }
        .stat-label {
            font-size: 13px;
            color: #8b949e;
        }
        table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 20px;
        }
        th, td {
            text-align: left;
            padding: 10px;
            border-bottom: 1px solid #30363d;
        }
        th {
            background-color: #161b22;
            color: #58a6ff;
        }
        .PORT_SCAN { color: #d29922; }
        .PING_FLOOD { color: #f85149; }
        .SYN_FLOOD { color: #ff7b72; }
        .status {
            color: #3fb950;
            font-size: 14px;
        }
    </style>
</head>
<body>
    <h1>🛡️ Network IDS Dashboard</h1>
    <p class="status">● Live — Auto-refreshing every 3 seconds</p>
    
    <div class="stats">
        <div class="stat-box">
            <div class="stat-number">{{ total }}</div>
            <div class="stat-label">TOTAL ALERTS</div>
        </div>
        <div class="stat-box">
            <div class="stat-number">{{ port_scan_count }}</div>
            <div class="stat-label">PORT SCANS</div>
        </div>
        <div class="stat-box">
            <div class="stat-number">{{ ping_flood_count }}</div>
            <div class="stat-label">PING FLOODS</div>
        </div>
        <div class="stat-box">
            <div class="stat-number">{{ syn_flood_count }}</div>
            <div class="stat-label">SYN FLOODS</div>
        </div>
    </div>

    <table>
        <tr>
            <th>Timestamp</th>
            <th>Alert Type</th>
            <th>Source IP</th>
            <th>Details</th>
        </tr>
        {% for alert in alerts %}
        <tr>
            <td>{{ alert[0] }}</td>
            <td class="{{ alert[1] }}">{{ alert[1] }}</td>
            <td>{{ alert[2] }}</td>
            <td>{{ alert[3] }}</td>
        </tr>
        {% endfor %}
    </table>
</body>
</html>
"""

@app.route('/')
def dashboard():
    alerts = []
    if os.path.exists("alerts.log"):
        with open("alerts.log", "r") as f:
            lines = f.readlines()
            for line in reversed(lines):  # newest first
                parts = line.strip().split(" | ")
                if len(parts) == 4:
                    alerts.append(parts)

    total = len(alerts)
    port_scan_count = sum(1 for a in alerts if a[1] == "PORT_SCAN")
    ping_flood_count = sum(1 for a in alerts if a[1] == "PING_FLOOD")
    syn_flood_count = sum(1 for a in alerts if a[1] == "SYN_FLOOD")

    return render_template_string(HTML_TEMPLATE,
                                   alerts=alerts,
                                   total=total,
                                   port_scan_count=port_scan_count,
                                   ping_flood_count=ping_flood_count,
                                   syn_flood_count=syn_flood_count)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
