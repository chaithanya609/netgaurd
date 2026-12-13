"""Database initialization and realistic enterprise lab seeding script."""
import json
import os
from app import create_app
from app.models.database import (
    AuditLog,
    ConfigurationBackup,
    Device,
    DeviceConfiguration,
    FirewallRule,
    NetworkTopology,
    NetworkTraffic,
    SecurityAlert,
    User,
    db,
)
from app.network_monitoring.traffic_monitor import analyze_traffic_flows
from app.security_analysis.crypto_utils import hash_password_scrypt, sha256_text


def initialize_database():
    app = create_app()
    with app.app_context():
        db.create_all()
        if Device.query.count() == 0:
            admin_pass = os.environ.get("INITIAL_ADMIN_PASSWORD")
            if admin_pass:
                db.session.add(User(
                    username="admin",
                    email="admin@netguard.local",
                    password_hash=hash_password_scrypt(admin_pass),
                    role="admin",
                    full_name="System Administrator",
                ))
            core_rtr = Device(
                hostname="core-rtr-01",
                ip_address="10.10.0.1",
                mac_address="00:1B:44:11:3A:B7",
                device_type="Router",
                vendor="Cisco IOS-XE",
                os_version="17.9.4a",
                location="DC-Rack-A1",
                status="online",
            )
            edge_fw = Device(
                hostname="ngfw-edge-01",
                ip_address="10.10.0.2",
                mac_address="00:1B:44:22:8C:10",
                device_type="Firewall",
                vendor="OPNsense",
                os_version="24.7-CE",
                location="DC-Perimeter-A2",
                status="online",
            )
            db.session.add_all([core_rtr, edge_fw])
            db.session.flush()

            cfg_text = "hostname core-rtr-01\nip ssh version 2\nline vty 0 4\n transport input ssh\nend"
            cfg_hash = sha256_text(cfg_text)
            db.session.add(DeviceConfiguration(
                device_id=core_rtr.id,
                config_text=cfg_text,
                config_hash=cfg_hash,
                template_name="Baseline",
                version=1,
                is_baseline=True,
                deployed_by="init_db",
            ))
            db.session.add(ConfigurationBackup(
                device_id=core_rtr.id,
                backup_label="Golden Baseline Backup",
                config_text=cfg_text,
                config_hash=cfg_hash,
                backup_type="auto",
                created_by="init_db",
            ))
            db.session.add(FirewallRule(
                device_id=edge_fw.id,
                rule_order=10,
                rule_name="LEGACY_TELNET_ADMIN",
                action="ALLOW",
                direction="INBOUND",
                protocol="TCP",
                source_cidr="10.10.99.0/24",
                destination_cidr="10.10.0.1/32",
                destination_port="23",
            ))
            db.session.add(AuditLog(
                username="system",
                action="INIT_DB",
                target_resource="SQLite",
                details="Initialized SQLite schema and enterprise simulation devices.",
            ))
            db.session.commit()
        print("Database initialized successfully.")


if __name__ == "__main__":
    initialize_database()
