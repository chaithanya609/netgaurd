"""Flask REST API & UI Blueprints."""
import csv
import io
import secrets
from flask import Blueprint, Response, jsonify, redirect, render_template, request, session, url_for
from app.models.database import (
    AuditLog,
    ConfigurationBackup,
    ConfigurationChange,
    Device,
    DeviceConfiguration,
    FirewallRule,
    NetworkTraffic,
    SecurityAlert,
    User,
    db,
)
from app.network_automation.device_manager import deploy_configuration_simulated, discover_authorized_devices
from app.network_monitoring.traffic_monitor import analyze_traffic_flows
from app.security_analysis.crypto_utils import (
    compute_config_diff,
    hash_password_scrypt,
    require_roles,
    sha256_text,
    validate_config_policy,
    verify_password_scrypt,
)
from app.security_analysis.firewall_auditor import audit_firewall_rules

bp = Blueprint("main", __name__)


def ensure_csrf_token() -> str:
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(24)
    return session["csrf_token"]


@bp.route("/")
def index():
    if "user_id" not in session:
        return redirect(url_for("main.login_page"))
    devices = Device.query.all()
    alerts = SecurityAlert.query.order_by(SecurityAlert.id.desc()).limit(10).all()
    return render_template("dashboard.html", devices=devices, alerts=alerts, csrf_token=ensure_csrf_token())


@bp.route("/login", methods=["GET", "POST"])
def login_page():
    has_users = User.query.count() > 0
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not has_users:
            email = request.form.get("email", "").strip() or f"{username}@netguard.local"
            full_name = request.form.get("full_name", "").strip() or username
            if len(username) < 3 or len(password) < 8:
                return render_template("login.html", initialized=False, error="Username (3+ chars) and password (8+ chars) required.")
            admin_user = User(
                username=username,
                email=email,
                password_hash=hash_password_scrypt(password),
                role="admin",
                full_name=full_name,
            )
            db.session.add(admin_user)
            db.session.flush()
            session["user_id"] = admin_user.id
            session["username"] = admin_user.username
            session["role"] = admin_user.role
            ensure_csrf_token()
            db.session.add(AuditLog(username=admin_user.username, action="BOOTSTRAP_ADMIN", target_resource=admin_user.username, details="Initialized Flask administrator"))
            db.session.commit()
            return redirect(url_for("main.index"))

        user = User.query.filter_by(username=username).first()
        if user and verify_password_scrypt(password, user.password_hash):
            session["user_id"] = user.id
            session["username"] = user.username
            session["role"] = user.role
            ensure_csrf_token()
            db.session.add(AuditLog(username=user.username, action="LOGIN", target_resource=user.username, details="Flask session login"))
            db.session.commit()
            return redirect(url_for("main.index"))
        return render_template("login.html", initialized=True, error="Invalid credentials")
    return render_template("login.html", initialized=has_users, error=None)


@bp.route("/api/devices", methods=["GET"])
def api_devices():
    if "user_id" not in session:
        return jsonify({"error": "Authentication required"}), 401
    devices = Device.query.all()
    return jsonify([
        {
            "id": d.id,
            "hostname": d.hostname,
            "ip_address": d.ip_address,
            "device_type": d.device_type,
            "status": d.status,
            "last_seen": d.last_seen.isoformat(),
        }
        for d in devices
    ])


@bp.route("/api/discovery/scan", methods=["POST"])
@require_roles(["admin", "operator"])
def api_discovery_scan():
    data = request.get_json(silent=True) or {}
    subnet = str(data.get("subnet_cidr", "10.10.0.0/24"))
    confirmed = bool(data.get("authorized_confirm", False))
    try:
        result = discover_authorized_devices(subnet, confirmed)
        return jsonify(result)
    except PermissionError as exc:
        return jsonify({"error": str(exc)}), 403


@bp.route("/api/configs/deploy", methods=["POST"])
@require_roles(["admin", "operator"])
def api_deploy_config():
    data = request.get_json(silent=True) or {}
    device = Device.query.get_or_404(int(data.get("device_id", 0)))
    config_text = str(data.get("config_text", ""))
    validation = validate_config_policy(config_text)
    if not validation["valid"]:
        return jsonify({"error": "Policy validation failed", "validation": validation}), 422
    result = deploy_configuration_simulated(device.hostname, device.ip_address, config_text, bool(data.get("confirmed")))
    new_hash = sha256_text(config_text)
    db.session.add(DeviceConfiguration(
        device_id=device.id,
        config_text=config_text,
        config_hash=new_hash,
        template_name=str(data.get("template_name", "Custom")),
        deployed_by=session.get("username", "operator"),
    ))
    db.session.commit()
    return jsonify({**result, "new_hash": new_hash})


@bp.route("/api/firewall/audit/<int:device_id>", methods=["POST"])
def api_firewall_audit(device_id: int):
    if "user_id" not in session:
        return jsonify({"error": "Authentication required"}), 401
    rules = FirewallRule.query.filter_by(device_id=device_id).order_by(FirewallRule.rule_order).all()
    rule_dicts = [
        {
            "rule_order": r.rule_order,
            "rule_name": r.rule_name,
            "action": r.action,
            "direction": r.direction,
            "protocol": r.protocol,
            "source_cidr": r.source_cidr,
            "destination_cidr": r.destination_cidr,
            "destination_port": r.destination_port,
            "enabled": 1 if r.enabled else 0,
        }
        for r in rules
    ]
    return jsonify(audit_firewall_rules(rule_dicts))


@bp.route("/api/reports/devices.csv", methods=["GET"])
def api_export_devices_csv():
    if "user_id" not in session:
        return jsonify({"error": "Authentication required"}), 401
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID", "Hostname", "IP Address", "Type", "Vendor", "Status"])
    for d in Device.query.all():
        writer.writerow([d.id, d.hostname, d.ip_address, d.device_type, d.vendor, d.status])
    return Response(output.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=devices.csv"})
