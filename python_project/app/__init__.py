"""Flask Application Factory."""
import os
import secrets


def create_app(database_uri: str = None):
    from flask import Flask
    from app.models.database import db
    from app.routes.api import bp

    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
    app.config["SQLALCHEMY_DATABASE_URI"] = database_uri or os.environ.get("DATABASE_URL", "sqlite:///netguard.db")
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

    db.init_app(app)
    app.register_blueprint(bp)
    return app
