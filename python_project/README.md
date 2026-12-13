# Automated Network Configuration and Security Management System (NetGuard Enterprise)

An industry-oriented network automation, configuration integrity, firewall auditing, and security monitoring platform built with a zero-budget open-source stack for Windows 10/11 (8 GB RAM) and Linux environments.

## System Architecture

```
+-----------------------------------------------------------------------+
|                       Frontend Presentation Tier                      |
|  Bootstrap 5 / React Enterprise Console + Chart.js + SVG Topology Map |
+-----------------------------------+-----------------------------------+
                                    | HTTPS / REST API + CSRF + Bearer
+-----------------------------------v-----------------------------------+
|                     Backend Automation & Security Tier                |
|  Flask REST API / Express Gateway · RBAC · Scrypt Auth · AES Vault    |
+----------+--------------------+--------------------+------------------+
           |                    |                    |
+----------v----------+ +-------v--------+ +---------v------------------+
| Network Automation  | | Security Audit | | Network Traffic Monitoring |
| Ansible + Netmiko   | | SHA-256 Drift  | | Scapy / PCAP-CSV Analyzer  |
| Simulated SSH Lab   | | Firewall Audit | | Spike & Port-Scan Detector |
+----------+----------+ +-------+--------+ +---------+------------------+
           |                    |                    |
+----------v--------------------v--------------------v------------------+
|                      SQLite Persistence Layer                         |
| Users · Devices · Device_Configurations · Configuration_Backups ·     |
| Configuration_Changes · Firewall_Rules · Security_Alerts ·            |
| Network_Traffic · Audit_Logs · Network_Topologies                     |
+-----------------------------------------------------------------------+
```

## Folder Structure

```
python_project/
├── ansible/
│   ├── inventory/lab_hosts.ini
│   └── playbooks/deploy_config.yml
├── app/
│   ├── __init__.py
│   ├── models/database.py
│   ├── network_automation/device_manager.py
│   ├── network_monitoring/traffic_monitor.py
│   ├── routes/api.py
│   ├── security_analysis/
│   │   ├── crypto_utils.py
│   │   └── firewall_auditor.py
│   └── templates/
│       ├── base.html
│       ├── dashboard.html
│       └── login.html
├── config_templates/
│   ├── ssh_hardening.j2
│   └── vlan_trunk.j2
├── sample_data/
│   ├── sample_firewall_rules.json
│   ├── sample_traffic.csv
│   └── simulated_devices.json
├── tests/test_core.py
├── init_db.py
├── requirements.txt
└── run.py
```

## Windows 10/11 Installation & Execution Instructions

1. **Create & activate a lightweight Python virtual environment**:
   ```powershell
   cd python_project
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
2. **Initialize the SQLite database & seed simulated enterprise devices**:
   ```powershell
   $env:INITIAL_ADMIN_PASSWORD="YourStrongAdminPassword"
   python init_db.py
   ```
3. **Run the automated test suite**:
   ```powershell
   python -m unittest discover -s tests -v
   ```
4. **Launch the Flask web server**:
   ```powershell
   python run.py
   ```
   Open `http://127.0.0.1:5000` in your browser.

## End-to-End Demonstration Scenario (For Technical Interviews)

1. **Initial Setup & RBAC**: Claim the administrator account, inspect role-based permissions (`admin`, `operator`, `auditor`).
2. **Authorized Discovery**: Scan `10.10.0.0/24` with explicit authorization confirmation; verify `8.8.8.0/24` is blocked by the allowlist.
3. **Automated Provisioning**: Render the *SSHv2 & Management Hardening* template, validate policy compliance, and deploy via the simulated Ansible/Netmiko runner.
4. **Configuration Drift Detection**: Click *Simulate Unauthorized Drift* to inject Telnet/HTTP directives, watch the SHA-256 baseline mismatch trigger a `Critical` alert, inspect the side-by-side diff, and click *Revert to Baseline*.
5. **Firewall Auditing**: Run the security audit against `ngfw-edge-01` to flag legacy Telnet port `23`, duplicate HTTPS rules, and the missing default-deny rule.
6. **Traffic Anomaly Detection**: Trigger *Simulate Port Scan* and *Simulate Port 4444 C2* to observe automatic flow flagging and alert creation.
7. **Compliance Reporting**: Download the multi-section PDF Executive Audit Report and CSV datasets.

## Screenshot Generation Instructions

- Use Windows Snipping Tool (`Win + Shift + S`) or Playwright headless capture at `1440x900` across:
  1. Dashboard (KPI cards + Chart.js traffic & protocol graphs)
  2. Network Devices & Interactive SVG Topology Map
  3. Configuration Management + Ansible Playbook Log
  4. Change Detection Before/After Diff Inspector
  5. Firewall Auditing Findings Table
