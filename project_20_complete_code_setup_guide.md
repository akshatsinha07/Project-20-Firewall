# Project 20: Firewall Configuration, Network Security Controls and Attack Analysis
**Semester III · Cybersecurity Skill Lab · BMS College of Engineering**

> **Disclaimer:** Run these scripts and commands **only** inside your isolated Kali Linux practice lab. Never run port scans or firewall changes on real campus or production networks.

---

## 1. Prerequisites & Network Zone Setup (Kali Terminal)
Install the required packages, start the system logger, and create the three virtual network zones (`10.10.10.1` Internal LAN, `10.10.20.1` DMZ, `10.10.30.1` External) on the loopback interface:

```bash
# 1. Install tools and start rsyslog
sudo apt update && sudo apt install -y ufw iptables rsyslog nmap curl tcpdump
sudo systemctl enable --now rsyslog

# 2. Create project directory
mkdir -p ~/project20-firewall && cd ~/project20-firewall

# 3. Assign 3 Zone IP Subnets
sudo ip addr add 10.10.10.1/24 dev lo label lo:lan 2>/dev/null || true
sudo ip addr add 10.10.20.1/24 dev lo label lo:dmz 2>/dev/null || true
sudo ip addr add 10.10.30.1/24 dev lo label lo:ext 2>/dev/null || true

# Verify zone IP addresses
ip -4 addr show lo | grep 10.10
```

---

## 2. Firewall Control Script (`firewall.sh`)
Save this file as `~/project20-firewall/firewall.sh` and make it executable (`chmod +x firewall.sh`). It supports two modes:
* `sudo bash firewall.sh baseline` — Removes filtering rules to demonstrate an unprotected baseline.
* `sudo bash firewall.sh enforce` — Enforces zone-based `iptables` rules with packet logging.

```bash
#!/bin/bash
set -e

ACTION=${1:-enforce}

# Clean previous Project 20 rules
iptables -D INPUT -j PROJECT20_FW 2>/dev/null || true
iptables -F PROJECT20_FW 2>/dev/null || true
iptables -X PROJECT20_FW 2>/dev/null || true

if [ "$ACTION" = "baseline" ]; then
  echo "[*] Baseline Mode: Project 20 firewall rules removed (unfiltered traffic)."
  exit 0
fi

# Create dedicated Project 20 Firewall Chain
iptables -N PROJECT20_FW

# 1. Allow established/related sessions
iptables -A PROJECT20_FW -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# 2. Communication Matrix Rule 1: External (10.10.30.1) -> DMZ Web (10.10.20.1:8080) = ALLOW
iptables -A PROJECT20_FW -s 10.10.30.1 -d 10.10.20.1 -p tcp --dport 8080 -j ACCEPT

# 3. Communication Matrix Rule 2: Internal LAN (10.10.10.1) -> DMZ Web (10.10.20.1:8080) = ALLOW
iptables -A PROJECT20_FW -s 10.10.10.1 -d 10.10.20.1 -p tcp --dport 8080 -j ACCEPT

# 4. Communication Matrix Rule 3: External (10.10.30.1) -> Internal LAN (10.10.10.1:9090) = LOG & DROP
iptables -A PROJECT20_FW -s 10.10.30.1 -d 10.10.10.1 -p tcp --dport 9090 -j LOG --log-prefix "P20-FW-BLOCK-LAN9090: " --log-level 4
iptables -A PROJECT20_FW -s 10.10.30.1 -d 10.10.10.1 -p tcp --dport 9090 -j DROP

# 5. Communication Matrix Rule 4: External (10.10.30.1) -> Internal LAN SSH (10.10.10.1:22) = LOG & DROP
iptables -A PROJECT20_FW -s 10.10.30.1 -d 10.10.10.1 -p tcp --dport 22 -j LOG --log-prefix "P20-FW-BLOCK-SSH22: " --log-level 4
iptables -A PROJECT20_FW -s 10.10.30.1 -d 10.10.10.1 -p tcp --dport 22 -j DROP

# 6. Default Deny for any other traffic targeting Internal LAN (10.10.10.1)
iptables -A PROJECT20_FW -d 10.10.10.1 -j LOG --log-prefix "P20-FW-BLOCK-DEFAULT: " --log-level 4
iptables -A PROJECT20_FW -d 10.10.10.1 -j DROP

# Attach chain to INPUT
iptables -I INPUT 1 -j PROJECT20_FW
echo "[+] Enforce Mode: Project 20 zone firewall policies are now ACTIVE."
```

---

## 3. Live Firewall Dashboard & Backend (`app.py`)
Save this file as `~/project20-firewall/app.py`. It serves an interactive dashboard on port `8080` showing live `iptables` status, blocked packet logs, the communication matrix, baseline validation, STRIDE threat model, and hardening roadmap.

```python
from http.server import HTTPServer, BaseHTTPRequestHandler
import subprocess, json

HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0"/>
  <title>Project 20 · Firewall Configuration & Attack Analysis</title>
  <style>
    * { box-sizing: border-box; }
    body { font-family: system-ui, -apple-system, sans-serif; background: #0b1120; color: #f1f5f9; margin: 0; padding: 20px; }
    .container { max-width: 1120px; margin: auto; }
    header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; border-bottom: 1px solid #1e293b; padding-bottom: 16px; margin-bottom: 20px; }
    h1 { margin: 0; font-size: 1.45rem; color: #f8fafc; }
    .sub { color: #94a3b8; font-size: 0.88rem; margin-top: 4px; }
    .badge { padding: 8px 16px; border-radius: 999px; font-weight: 700; font-size: 0.85rem; letter-spacing: 0.4px; }
    .active { background: #15803d; color: #dcfce7; border: 1px solid #22c55e; }
    .inactive { background: #b91c1c; color: #fee2e2; border: 1px solid #ef4444; }
    .tabs { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 20px; }
    .tab-btn { background: #1e293b; color: #cbd5e1; border: 1px solid #334155; padding: 9px 15px; border-radius: 8px; cursor: pointer; font-weight: 600; font-size: 0.88rem; }
    .tab-btn.selected { background: #0284c7; color: #fff; border-color: #38bdf8; }
    .tab-panel { display: none; }
    .tab-panel.visible { display: block; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 18px; margin-bottom: 18px; }
    .card { background: #111827; border: 1px solid #1f2937; border-radius: 10px; padding: 18px; margin-bottom: 18px; }
    .card h2 { margin-top: 0; font-size: 1.05rem; color: #38bdf8; border-bottom: 1px solid #1f2937; padding-bottom: 8px; }
    pre { background: #030712; border: 1px solid #1f2937; padding: 12px; border-radius: 8px; overflow-x: auto; font-size: 0.82rem; color: #e2e8f0; max-height: 260px; white-space: pre-wrap; }
    table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
    th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #1f2937; }
    th { background: #1e293b; color: #7dd3fc; }
    .pill-allow { background: #14532d; color: #4ade80; padding: 3px 9px; border-radius: 6px; font-weight: 700; font-size: 0.78rem; }
    .pill-deny { background: #7f1d1d; color: #fca5a5; padding: 3px 9px; border-radius: 6px; font-weight: 700; font-size: 0.78rem; }
    .pill-high { background: #7f1d1d; color: #fecaca; padding: 3px 8px; border-radius: 6px; font-weight: 700; }
    .pill-med { background: #78350f; color: #fde68a; padding: 3px 8px; border-radius: 6px; font-weight: 700; }
    .zone-box { border-left: 4px solid #38bdf8; padding-left: 12px; margin-bottom: 12px; }
    footer { text-align: center; color: #64748b; font-size: 0.8rem; margin-top: 24px; }
  </style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>Project 20: Firewall Configuration, Network Security Controls & Attack Analysis</h1>
      <div class="sub">Semester III Cybersecurity Skill Lab · Zones, Policy Enforcement, Baseline, Threat Model & Hardening</div>
    </div>
    <span id="fw-badge" class="badge inactive">CHECKING FIREWALL...</span>
  </header>

  <div class="tabs">
    <button class="tab-btn selected" onclick="showTab('live', this)">1. Live Firewall & Attack Logs</button>
    <button class="tab-btn" onclick="showTab('zones', this)">2. Zones & Communication Matrix</button>
    <button class="tab-btn" onclick="showTab('baseline', this)">3. Traffic Baseline & Validation</button>
    <button class="tab-btn" onclick="showTab('threats', this)">4. Threat Model & Risk (STRIDE)</button>
    <button class="tab-btn" onclick="showTab('hardening', this)">5. Hardening Roadmap</button>
  </div>

  <!-- TAB 1: LIVE MONITOR -->
  <div id="tab-live" class="tab-panel visible">
    <div class="grid">
      <div class="card">
        <h2>Zone Endpoint Status (Live)</h2>
        <table>
          <thead><tr><th>Zone / IP</th><th>Service & Port</th><th>Policy</th></tr></thead>
          <tbody>
            <tr><td>DMZ (<code>10.10.20.1</code>)</td><td>Web Dashboard (TCP/8080)</td><td><span class="pill-allow">ALLOW</span></td></tr>
            <tr><td>Internal LAN (<code>10.10.10.1</code>)</td><td>Restricted App/DB (TCP/9090)</td><td><span id="st-9090" class="pill-deny">BLOCK</span></td></tr>
            <tr><td>Internal LAN (<code>10.10.10.1</code>)</td><td>Admin SSH (TCP/22)</td><td><span id="st-22" class="pill-deny">BLOCK</span></td></tr>
            <tr><td>All Zones</td><td>Default Incoming Policy</td><td><span class="pill-deny">DEFAULT DENY</span></td></tr>
          </tbody>
        </table>
      </div>

      <div class="card">
        <h2>Active Zone Firewall Rules (iptables / UFW)</h2>
        <pre id="rules-box">Loading active firewall rules...</pre>
      </div>
    </div>

    <div class="card">
      <h2>Detective Control: Live Blocked Packet Logs (Attack Analysis)</h2>
      <pre id="logs-box">Waiting for blocked traffic logs...</pre>
    </div>
  </div>

  <!-- TAB 2: ZONES & COMMUNICATION MATRIX -->
  <div id="tab-zones" class="tab-panel">
    <div class="grid">
      <div class="card">
        <h2>Firewall Laboratory Architecture & Network Zones</h2>
        <div class="zone-box"><strong>External Zone (10.10.30.0/24 — Untrusted)</strong><br/>Simulated Internet / Kali Attacker (<code>10.10.30.1</code>). Zero implicit trust.</div>
        <div class="zone-box" style="border-color:#22c55e;"><strong>DMZ Zone (10.10.20.0/24 — Semi-Trusted)</strong><br/>Public-facing Web Server (<code>10.10.20.1:8080</code>). Isolated from Internal LAN.</div>
        <div class="zone-box" style="border-color:#f59e0b;"><strong>Internal LAN Zone (10.10.10.0/24 — Trusted)</strong><br/>Private Admin & Internal Services (<code>10.10.10.1:9090</code>, SSH <code>22</code>). Blocked from External.</div>
      </div>

      <div class="card">
        <h2>Documented Communication Matrix</h2>
        <table>
          <thead><tr><th>Source Zone</th><th>Destination Zone</th><th>Protocol / Port</th><th>Action</th><th>Justification</th></tr></thead>
          <tbody>
            <tr><td>External (<code>10.10.30.1</code>)</td><td>DMZ (<code>10.10.20.1</code>)</td><td>TCP / 8080</td><td><span class="pill-allow">ALLOW</span></td><td>Public web access</td></tr>
            <tr><td>External (<code>10.10.30.1</code>)</td><td>Internal LAN (<code>10.10.10.1</code>)</td><td>TCP / 9090</td><td><span class="pill-deny">DENY + LOG</span></td><td>Protect internal app</td></tr>
            <tr><td>External (<code>10.10.30.1</code>)</td><td>Internal LAN (<code>10.10.10.1</code>)</td><td>TCP / 22</td><td><span class="pill-deny">DENY + LOG</span></td><td>Prevent brute-force SSH</td></tr>
            <tr><td>Internal LAN (<code>10.10.10.1</code>)</td><td>DMZ (<code>10.10.20.1</code>)</td><td>TCP / 8080</td><td><span class="pill-allow">ALLOW</span></td><td>Admin monitoring</td></tr>
            <tr><td>Any Zone</td><td>Any Zone</td><td>All Other Ports</td><td><span class="pill-deny">DENY + LOG</span></td><td>Least-privilege baseline</td></tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>

  <!-- TAB 3: BASELINE & VALIDATION -->
  <div id="tab-baseline" class="tab-panel">
    <div class="card">
      <h2>Traffic Baseline & Rule-Validation Methodology</h2>
      <table>
        <thead><tr><th>Phase</th><th>Test Command Executed</th><th>Expected Baseline (No Firewall)</th><th>Validated Result (Firewall Active)</th></tr></thead>
        <tbody>
          <tr><td>1. Baseline Capture</td><td><code>tcpdump -i lo -n port 8080 or port 9090</code></td><td>All SYN/ACK packets succeed without filtering</td><td>Only authorized DMZ flows complete handshake</td></tr>
          <tr><td>2. DMZ Reachability</td><td><code>curl --interface 10.10.30.1 -I http://10.10.20.1:8080</code></td><td>HTTP 200 OK</td><td>HTTP 200 OK (Legitimate traffic preserved)</td></tr>
          <tr><td>3. Unauthorized Access</td><td><code>curl --interface 10.10.30.1 --connect-timeout 3 http://10.10.10.1:9090</code></td><td>HTTP 200 OK (Exposed!)</td><td>Connection Timed Out + <code>[P20-FW-BLOCK]</code> logged</td></tr>
          <tr><td>4. Port Scan Analysis</td><td><code>nmap -S 10.10.30.1 -e lo -Pn -p 22,8080,9090 10.10.10.1</code></td><td>Ports 8080 & 9090 Open</td><td>8080 Open; 22 & 9090 Filtered</td></tr>
        </tbody>
      </table>
    </div>
  </div>

  <!-- TAB 4: THREAT MODEL & RISK -->
  <div id="tab-threats" class="tab-panel">
    <div class="card">
      <h2>STRIDE Threat Modeling & Risk Assessment</h2>
      <table>
        <thead><tr><th>STRIDE Category</th><th>Threat Scenario</th><th>Target Zone</th><th>Risk</th><th>Preventive & Detective Control</th></tr></thead>
        <tbody>
          <tr><td><strong>S</strong>poofing</td><td>Attacker spoofs Internal LAN IP from External</td><td>Internal LAN</td><td><span class="pill-high">HIGH</span></td><td>Strict source-IP & interface zone binding</td></tr>
          <tr><td><strong>T</strong>ampering</td><td>Unauthorized modification of internal service data</td><td>Internal (9090)</td><td><span class="pill-high">HIGH</span></td><td>Block External → LAN TCP/9090 + file integrity checks</td></tr>
          <tr><td><strong>R</strong>epudiation</td><td>Attacker probes ports without leaving audit trail</td><td>All Zones</td><td><span class="pill-med">MEDIUM</span></td><td>Mandatory packet prefix logging (<code>P20-FW-BLOCK</code>)</td></tr>
          <tr><td><strong>I</strong>nfo Disclosure</td><td>Banner grabbing & port enumeration via Nmap</td><td>DMZ & LAN</td><td><span class="pill-high">HIGH</span></td><td>Default-deny policy + drop stealth scans</td></tr>
          <tr><td><strong>D</strong>enial of Service</td><td>SYN flood or rapid connection exhaustion</td><td>DMZ (8080)</td><td><span class="pill-med">MEDIUM</span></td><td>Connection rate-limiting (<code>limit 25/min</code>)</td></tr>
          <tr><td><strong>E</strong>levation of Privilege</td><td>Brute-force login on exposed SSH port 22</td><td>Internal (22)</td><td><span class="pill-high">HIGH</span></td><td>Deny External SSH + key-only auth / fail2ban</td></tr>
        </tbody>
      </table>
    </div>
  </div>

  <!-- TAB 5: HARDENING ROADMAP -->
  <div id="tab-hardening" class="tab-panel">
    <div class="card">
      <h2>Progressive Hardening Roadmap (Semester III → Long-Term)</h2>
      <table>
        <thead><tr><th>Stage</th><th>Security Control / Improvement</th><th>Verification Step</th></tr></thead>
        <tbody>
          <tr><td><strong>Stage 1 (Current)</strong></td><td>Zone segmentation (External/DMZ/LAN), default-deny policy, explicit port allowlist, packet drop logging</td><td>Nmap & curl validation + log inspection</td></tr>
          <tr><td><strong>Stage 2 (Rate Limiting)</strong></td><td>Add SYN/HTTP rate limits on DMZ port 8080 to mitigate DoS floods</td><td>Test burst requests with <code>hping3</code> / <code>curl</code> loop</td></tr>
          <tr><td><strong>Stage 3 (IDS/IPS Integration)</strong></td><td>Deploy Snort/Suricata signatures + <code>fail2ban</code> automated IP containment</td><td>Trigger test signature and verify auto-ban</td></tr>
          <tr><td><strong>Stage 4 (TLS & Admin Bastion)</strong></td><td>Enforce HTTPS (443) on DMZ and restrict SSH (22) strictly to an Admin Bastion IP</td><td>Verify cleartext HTTP redirect & SSH key login</td></tr>
        </tbody>
      </table>
    </div>
  </div>

  <footer>Auto-refreshing live firewall telemetry every 2 seconds · Project 20 Controlled Security Lab</footer>
</div>

<script>
  function showTab(name, btn) {
    document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('visible'));
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('selected'));
    document.getElementById('tab-' + name).classList.add('visible');
    btn.classList.add('selected');
  }

  async function refreshStatus() {
    try {
      const res = await fetch('/api/status');
      const data = await res.json();
      const badge = document.getElementById('fw-badge');
      if (data.active) {
        badge.textContent = 'FIREWALL ACTIVE · ZONES ENFORCED';
        badge.className = 'badge active';
      } else {
        badge.textContent = 'FIREWALL INACTIVE · BASELINE MODE';
        badge.className = 'badge inactive';
      }
      document.getElementById('rules-box').textContent = data.rules;
      document.getElementById('logs-box').textContent = data.logs || 'No blocked packets logged yet. Run the External -> LAN test commands to generate live alerts.';
    } catch (e) { console.error(e); }
  }
  setInterval(refreshStatus, 2000);
  refreshStatus();
</script>
</body>
</html>
"""

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/api/status':
            ipt = subprocess.getoutput("sudo iptables -L PROJECT20_FW -n -v --line-numbers 2>/dev/null")
            has_chain = "Chain PROJECT20_FW" in ipt and ("DROP" in ipt or "REJECT" in ipt)
            logs = subprocess.getoutput("sudo grep -E 'P20-FW-BLOCK|UFW BLOCK' /var/log/syslog /var/log/kern.log /var/log/ufw.log 2>/dev/null | tail -n 12")
            rules_display = ipt if has_chain else "PROJECT20_FW chain not active (Baseline Unfiltered Mode).\nRun Step 4 commands to enforce zone policies."
            payload = json.dumps({"active": has_chain, "rules": rules_display, "logs": logs}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(payload)
        else:
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(HTML_PAGE.encode())

    def log_message(self, *args):
        return

if __name__ == "__main__":
    print("Project 20 Dashboard running at http://10.10.20.1:8080")
    HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
```

---

## 4. Running & Testing the Live Demo

### A. Start the Background Services
```bash
# Start restricted Internal LAN service on port 9090
python3 -m http.server 9090 --bind 10.10.10.1 >/dev/null 2>&1 &

# Start DMZ Web Dashboard on port 8080
sudo python3 ~/project20-firewall/app.py >/dev/null 2>&1 &
```
Open `http://10.10.20.1:8080` in your Kali browser (or `http://<YOUR_KALI_IP>:8080` from another device on the same network).

### B. Baseline Test (Firewall OFF)
```bash
sudo bash ~/project20-firewall/firewall.sh baseline
curl --interface 10.10.30.1 -I http://10.10.10.1:9090
```
*Expected Result:* Returns `HTTP/1.0 200 OK` (unprotected internal port is reachable).

### C. Enforced Policy Test (Firewall ON)
```bash
sudo bash ~/project20-firewall/firewall.sh enforce

# 1. Allowed traffic (External -> DMZ 8080)
curl --interface 10.10.30.1 -I http://10.10.20.1:8080

# 2. Blocked traffic (External -> Internal LAN 9090)
curl --interface 10.10.30.1 --connect-timeout 3 http://10.10.10.1:9090

# 3. Blocked SSH probe (External -> Internal LAN 22)
curl --interface 10.10.30.1 --connect-timeout 2 telnet://10.10.10.1:22
```
*Expected Result:* Port `8080` returns `200 OK`; ports `9090` and `22` time out and trigger live `P20-FW-BLOCK` logs on the dashboard.

### D. Cleanup After Demo
```bash
sudo bash ~/project20-firewall/firewall.sh baseline
pkill -f "http.server 9090"
sudo pkill -f "project20-firewall/app.py"
```