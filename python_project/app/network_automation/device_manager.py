"""Network Automation, Authorized Discovery, and Simulated SSH/Ansible Engine."""
import ipaddress
import json
import os
from typing import Dict, List


AUTHORIZED_TEST_SUBNETS = {"10.10.0.0/24", "192.168.50.0/24", "172.16.20.0/24"}


def discover_authorized_devices(
    subnet_cidr: str,
    authorized_confirm: bool,
    allowlist: set = AUTHORIZED_TEST_SUBNETS,
    sample_file: str = None,
) -> Dict[str, object]:
    if not authorized_confirm:
        raise PermissionError("Explicit scan authorization confirmation is required.")
    ipaddress.ip_network(subnet_cidr, strict=False)
    if subnet_cidr not in allowlist:
        raise PermissionError(f"Subnet {subnet_cidr} is not in the authorized allowlist.")

    if sample_file and os.path.exists(sample_file):
        with open(sample_file, "r", encoding="utf-8") as fh:
            devices = json.load(fh)
    else:
        devices = [
            {
                "hostname": "core-rtr-01",
                "ip_address": "10.10.0.1",
                "mac_address": "00:1B:44:11:3A:B7",
                "device_type": "Router",
                "vendor": "Cisco IOS-XE",
                "os_version": "17.9.4a",
                "status": "online",
            },
            {
                "hostname": "ngfw-edge-01",
                "ip_address": "10.10.0.2",
                "mac_address": "00:1B:44:22:8C:10",
                "device_type": "Firewall",
                "vendor": "OPNsense",
                "os_version": "24.7",
                "status": "online",
            },
            {
                "hostname": "srv-log-02",
                "ip_address": "10.10.0.21",
                "mac_address": "00:1B:44:66:4E:09",
                "device_type": "Server",
                "vendor": "Debian Linux",
                "os_version": "12.6",
                "status": "offline",
            },
        ]

    net = ipaddress.ip_network(subnet_cidr, strict=False)
    matched = [d for d in devices if ipaddress.ip_address(d["ip_address"]) in net]
    unreachable = [d["hostname"] for d in matched if d.get("status") == "offline"]
    return {
        "subnet": subnet_cidr,
        "mode": "simulated-python",
        "discovered": matched,
        "unreachable": unreachable,
    }


def deploy_configuration_simulated(hostname: str, ip_address: str, config_text: str, confirmed: bool) -> Dict[str, object]:
    """Simulates Netmiko/Paramiko SSH + Ansible deployment when physical hardware is unavailable."""
    if not confirmed:
        raise PermissionError("Explicit confirmation required for network configuration deployment.")
    if not config_text.strip():
        raise ValueError("Candidate configuration cannot be empty.")

    play_log = [
        f"PLAY [Deploy Configuration to {hostname}]",
        f"TASK [Netmiko/Paramiko SSH Connect -> {ip_address}:22] ok",
        f"TASK [Push Candidate Configuration ({len(config_text.splitlines())} lines)] changed",
        "TASK [Verify Running Configuration Checksum] ok",
    ]
    return {"status": "deployed", "hostname": hostname, "mode": "simulated-ssh", "log": play_log}
