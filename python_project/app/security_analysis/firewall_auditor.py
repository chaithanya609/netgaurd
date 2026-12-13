"""Deterministic Firewall Policy Auditing Engine."""
from typing import Dict, List

RISKY_PORTS = {"21", "23", "135", "139", "445", "161", "3389", "4444", "31337", "5900"}
MGMT_PORTS = {"22", "80", "443", "8080", "8443", "161", "23"}


def audit_firewall_rules(rules: List[Dict[str, object]]) -> Dict[str, object]:
    """Audits a list of firewall rule dicts without modifying production policies."""
    findings: List[Dict[str, object]] = []
    seen_signatures: Dict[str, str] = {}
    active = sorted(
        [r for r in rules if r.get("enabled", 1) == 1],
        key=lambda x: int(x.get("rule_order", 100)),
    )

    for rule in active:
        name = str(rule.get("rule_name", "UNNAMED"))
        action = str(rule.get("action", "ALLOW")).upper()
        direction = str(rule.get("direction", "INBOUND")).upper()
        proto = str(rule.get("protocol", "TCP")).upper()
        src = str(rule.get("source_cidr", "")).strip()
        dst = str(rule.get("destination_cidr", "")).strip()
        port_str = str(rule.get("destination_port", "any")).strip().lower()
        ports = [p.strip() for p in port_str.split(",") if p.strip()]

        if action == "ALLOW" and src in {"0.0.0.0/0", "any"} and dst in {"0.0.0.0/0", "any"} and port_str in {"any", "*"}:
            findings.append({
                "rule_name": name,
                "category": "Overly Permissive Policy",
                "severity": "Critical",
                "issue": f"Rule {name} allows all {proto} traffic from {src} to {dst} on any port.",
                "recommendation": "Restrict source/destination CIDRs and explicit service ports.",
            })

        for p in ports:
            if action == "ALLOW" and p in RISKY_PORTS:
                sev = "Critical" if p in {"23", "4444", "31337"} else "High"
                findings.append({
                    "rule_name": name,
                    "category": "Unnecessary Open Port",
                    "severity": sev,
                    "issue": f"Rule {name} exposes risky port {p}/{proto} from {src}.",
                    "recommendation": f"Close port {p} or isolate behind VPN/management VLAN.",
                })
            if action == "ALLOW" and src in {"0.0.0.0/0", "any"} and p in MGMT_PORTS:
                findings.append({
                    "rule_name": name,
                    "category": "Insecure Management Access",
                    "severity": "High",
                    "issue": f"Management port {p} is publicly reachable from {src} in {name}.",
                    "recommendation": "Restrict administrative access to dedicated management subnet.",
                })

        sig = f"{direction}|{action}|{proto}|{src}|{dst}|{port_str}"
        if sig in seen_signatures:
            findings.append({
                "rule_name": name,
                "category": "Duplicate Firewall Rule",
                "severity": "Medium",
                "issue": f"Rule {name} duplicates {seen_signatures[sig]} ({sig}).",
                "recommendation": "Consolidate redundant ACL rules.",
            })
        else:
            seen_signatures[sig] = name

        if action == "ALLOW" and direction == "OUTBOUND" and port_str in {"any", "*"} and dst in {"0.0.0.0/0", "any"}:
            findings.append({
                "rule_name": name,
                "category": "Suspicious Access Policy",
                "severity": "Medium",
                "issue": f"Unrestricted outbound rule {name} allows all protocols/ports.",
                "recommendation": "Apply strict egress allowlisting.",
            })

    inbound = [r for r in active if str(r.get("direction", "")).upper() == "INBOUND"]
    has_default_deny = bool(
        inbound
        and str(inbound[-1].get("action", "")).upper() == "DENY"
        and str(inbound[-1].get("source_cidr", "")).strip() in {"0.0.0.0/0", "any"}
        and str(inbound[-1].get("destination_port", "")).strip().lower() in {"any", "*"}
    )
    if not has_default_deny:
        findings.append({
            "rule_name": "Ingress Chain Termination",
            "category": "Missing Default-Deny Policy",
            "severity": "High",
            "issue": "Inbound policy lacks a terminating explicit DENY ANY ANY rule.",
            "recommendation": "Append an explicit DENY INBOUND rule at the end of the chain.",
        })

    penalty = sum(22 if f["severity"] == "Critical" else 14 if f["severity"] == "High" else 7 for f in findings)
    return {"findings": findings, "compliance_score": max(0, min(100, 100 - penalty))}
