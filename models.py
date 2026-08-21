"""
models.py
Model database (SQLAlchemy): User, AnalysisHistory, IOCCache.

Prinsip privasi: file .eml mentah TIDAK PERNAH disimpan ke database.
Yang disimpan cuma hasil analisa (JSON) + metadata dasar.
"""

import json
from datetime import datetime, timedelta

from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash

db = SQLAlchemy()


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    histories = db.relationship("AnalysisHistory", backref="user", lazy=True)

    def set_password(self, password: str):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)


class AnalysisHistory(db.Model):
    __tablename__ = "analysis_history"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    filename = db.Column(db.String(255), nullable=False)
    analyzed_at = db.Column(db.DateTime, default=datetime.utcnow)
    risk_score = db.Column(db.Integer, default=0)
    verdict = db.Column(db.String(120), default="")
    # Hasil analisa lengkap (header, IOC, enrichment, yara, oletools) - TANPA raw file bytes.
    result_json = db.Column(db.Text, nullable=False)

    def get_result(self) -> dict:
        return json.loads(self.result_json)

    @staticmethod
    def set_result(data: dict) -> str:
        return json.dumps(data, default=str)


class IOCCache(db.Model):
    """
    Cache hasil query IOC ke API eksternal (VirusTotal, AbuseIPDB, dst)
    supaya IOC yang sama tidak query berulang kali -> hemat quota API.
    """
    __tablename__ = "ioc_cache"
    __table_args__ = (
        db.UniqueConstraint("source", "ioc_type", "ioc_value", name="uq_ioc_cache"),
    )

    id = db.Column(db.Integer, primary_key=True)
    source = db.Column(db.String(50), nullable=False)      # 'virustotal' | 'abuseipdb' | 'urlhaus' | 'emailrep'
    ioc_type = db.Column(db.String(20), nullable=False)     # 'url' | 'ip' | 'domain' | 'email' | 'hash'
    ioc_value = db.Column(db.String(500), nullable=False)
    result_json = db.Column(db.Text, nullable=False)
    cached_at = db.Column(db.DateTime, default=datetime.utcnow)

    def is_expired(self, ttl_hours: int) -> bool:
        return datetime.utcnow() > self.cached_at + timedelta(hours=ttl_hours)

    def get_result(self) -> dict:
        return json.loads(self.result_json)
