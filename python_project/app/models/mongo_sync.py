"""Optional PyMongo sync helper to mirror all 10 SQLite tables into MongoDB Atlas or MongoDB Compass."""
import os
import sqlite3
from typing import Dict

COLLECTIONS = [
    "Users",
    "Devices",
    "Device_Configurations",
    "Configuration_Backups",
    "Configuration_Changes",
    "Firewall_Rules",
    "Security_Alerts",
    "Network_Traffic",
    "Audit_Logs",
    "Network_Topologies",
]


def sync_sqlite_to_mongodb(sqlite_path: str = "instance/netguard.db") -> Dict[str, int]:
    uri = os.environ.get("MONGODB_URI", "").strip()
    if not uri:
        raise RuntimeError("MONGODB_URI environment variable is not set.")

    from pymongo import MongoClient

    client = MongoClient(uri, serverSelectionTimeoutMS=5000)
    db = client.get_default_database(default="netguard")
    conn = sqlite3.connect(sqlite_path)
    conn.row_factory = sqlite3.Row
    counts: Dict[str, int] = {}

    try:
        for name in COLLECTIONS:
            rows = [dict(r) for r in conn.execute(f"SELECT * FROM {name}").fetchall()]
            col = db[name]
            for doc in rows:
                col.replace_one({"id": doc["id"]}, doc, upsert=True)
            counts[name] = len(rows)
        return counts
    finally:
        conn.close()
        client.close()
