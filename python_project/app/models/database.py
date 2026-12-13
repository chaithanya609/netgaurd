"""SQLAlchemy Database Models for Automated Network Configuration and Security Management System."""
from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


def utcnow():
    return datetime.now(timezone.utc)


class User(db.Model):
    __tablename__ = "Users"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="operator")
    full_name = db.Column(db.String(120), nullable=False)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)
    last_login = db.Column(db.DateTime, nullable=True)


class Device(db.Model):
    __tablename__ = "Devices"
    id = db.Column(db.Integer, primary_key=True)
    hostname = db.Column(db.String(64), unique=True, nullable=False)
    ip_address = db.Column(db.String(45), unique=True, nullable=False)
    mac_address = db.Column(db.String(32), nullable=False)
    device_type = db.Column(db.String(32), nullable=False)
    vendor = db.Column(db.String(64), nullable=False)
    os_version = db.Column(db.String(64), nullable=False)
    location = db.Column(db.String(64), nullable=False)
    status = db.Column(db.String(16), default="online", nullable=False)
    authorized = db.Column(db.Boolean, default=True, nullable=False)
    last_seen = db.Column(db.DateTime, default=utcnow, nullable=False)


class DeviceConfiguration(db.Model):
    __tablename__ = "Device_Configurations"
    id = db.Column(db.Integer, primary_key=True)
    device_id = db.Column(db.Integer, db.ForeignKey("Devices.id", ondelete="CASCADE"), nullable=False)
    config_text = db.Column(db.Text, nullable=False)
    config_hash = db.Column(db.String(64), nullable=False)
    template_name = db.Column(db.String(64), nullable=False)
    version = db.Column(db.Integer, default=1, nullable=False)
    is_baseline = db.Column(db.Boolean, default=False, nullable=False)
    deployed_by = db.Column(db.String(64), nullable=False)
    deployed_at = db.Column(db.DateTime, default=utcnow, nullable=False)


class ConfigurationBackup(db.Model):
    __tablename__ = "Configuration_Backups"
    id = db.Column(db.Integer, primary_key=True)
    device_id = db.Column(db.Integer, db.ForeignKey("Devices.id", ondelete="CASCADE"), nullable=False)
    backup_label = db.Column(db.String(128), nullable=False)
    config_text = db.Column(db.Text, nullable=False)
    config_hash = db.Column(db.String(64), nullable=False)
    integrity_verified = db.Column(db.Boolean, default=True, nullable=False)
    backup_type = db.Column(db.String(24), default="manual", nullable=False)
    created_by = db.Column(db.String(64), nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)


class ConfigurationChange(db.Model):
    __tablename__ = "Configuration_Changes"
    id = db.Column(db.Integer, primary_key=True)
    device_id = db.Column(db.Integer, db.ForeignKey("Devices.id", ondelete="CASCADE"), nullable=False)
    previous_hash = db.Column(db.String(64), nullable=False)
    new_hash = db.Column(db.String(64), nullable=False)
    diff_summary = db.Column(db.String(256), nullable=False)
    is_authorized = db.Column(db.Boolean, default=False, nullable=False)
    severity = db.Column(db.String(16), default="High", nullable=False)
    detected_at = db.Column(db.DateTime, default=utcnow, nullable=False)
    resolved = db.Column(db.Boolean, default=False, nullable=False)


class FirewallRule(db.Model):
    __tablename__ = "Firewall_Rules"
    id = db.Column(db.Integer, primary_key=True)
    device_id = db.Column(db.Integer, db.ForeignKey("Devices.id", ondelete="CASCADE"), nullable=False)
    rule_order = db.Column(db.Integer, nullable=False)
    rule_name = db.Column(db.String(64), nullable=False)
    action = db.Column(db.String(16), nullable=False)
    direction = db.Column(db.String(16), nullable=False)
    protocol = db.Column(db.String(16), nullable=False)
    source_cidr = db.Column(db.String(64), nullable=False)
    destination_cidr = db.Column(db.String(64), nullable=False)
    destination_port = db.Column(db.String(32), nullable=False)
    enabled = db.Column(db.Boolean, default=True, nullable=False)
    audit_status = db.Column(db.String(24), default="Pending", nullable=False)


class SecurityAlert(db.Model):
    __tablename__ = "Security_Alerts"
    id = db.Column(db.Integer, primary_key=True)
    device_id = db.Column(db.Integer, db.ForeignKey("Devices.id", ondelete="SET NULL"), nullable=True)
    title = db.Column(db.String(160), nullable=False)
    description = db.Column(db.Text, nullable=False)
    category = db.Column(db.String(64), nullable=False)
    severity = db.Column(db.String(16), nullable=False)
    status = db.Column(db.String(24), default="Open", nullable=False)
    source_module = db.Column(db.String(64), nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)


class NetworkTraffic(db.Model):
    __tablename__ = "Network_Traffic"
    id = db.Column(db.Integer, primary_key=True)
    src_ip = db.Column(db.String(45), nullable=False)
    dst_ip = db.Column(db.String(45), nullable=False)
    src_port = db.Column(db.Integer, nullable=False)
    dst_port = db.Column(db.Integer, nullable=False)
    protocol = db.Column(db.String(16), nullable=False)
    packet_size = db.Column(db.Integer, nullable=False)
    packet_count = db.Column(db.Integer, default=1, nullable=False)
    flags = db.Column(db.String(32), default="ACK", nullable=False)
    anomaly_flag = db.Column(db.Boolean, default=False, nullable=False)
    anomaly_reason = db.Column(db.String(256), default="", nullable=False)
    captured_at = db.Column(db.DateTime, default=utcnow, nullable=False)


class AuditLog(db.Model):
    __tablename__ = "Audit_Logs"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), nullable=False)
    action = db.Column(db.String(64), nullable=False)
    target_resource = db.Column(db.String(128), nullable=False)
    details = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)


class NetworkTopology(db.Model):
    __tablename__ = "Network_Topologies"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), unique=True, nullable=False)
    subnet_cidr = db.Column(db.String(64), nullable=False)
    nodes_json = db.Column(db.Text, nullable=False)
    links_json = db.Column(db.Text, nullable=False)
    updated_at = db.Column(db.DateTime, default=utcnow, nullable=False)
