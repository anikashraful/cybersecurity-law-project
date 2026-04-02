# backend/database.py
"""
CyberShield — database.py
Data Access Object (DAO). All SQL lives here — no raw SQL in other files.
Uses SQLite via Python's sqlite3 stdlib module.
"""

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime
from typing import Optional

DB_PATH = os.path.join(os.path.dirname(__file__), "..", "database", "compliance.db")
SCHEMA_PATH = os.path.join(os.path.dirname(__file__), "..", "database", "schema.sql")
SEED_PATH   = os.path.join(os.path.dirname(__file__), "..", "database", "seed_data.sql")


# ── Connection Manager ─────────────────────────────────────────

@contextmanager
def get_connection():
    """Yield a SQLite connection with row_factory set."""
    # Ensure database directory exists
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# ── Database Service ───────────────────────────────────────────

class DatabaseService:

    @staticmethod
    def init_db():
        """Initialize schema and optionally seed data."""
        print(f"[DB] Initializing database at {DB_PATH}")
        os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)

        with get_connection() as conn:
            # ── Run schema ──
            try:
                if os.path.isfile(SCHEMA_PATH):
                    print(f"[DB] Loading schema from {SCHEMA_PATH}")
                    with open(SCHEMA_PATH, "r") as f:
                        conn.executescript(f.read())
                else:
                    print("[DB] No schema.sql found, using inline schema")
                    conn.executescript(INLINE_SCHEMA)
                print("[DB] Schema created successfully")
            except Exception as e:
                print(f"[DB] Error creating schema: {e}")
                raise

            # ── Seed data if needed ──
            try:
                # Check if law_requirements table exists
                cursor = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='law_requirements'"
                )
                table_exists = cursor.fetchone() is not None
                
                if not table_exists:
                    print("[DB] law_requirements table not found, creating it")
                    conn.execute("""
                        CREATE TABLE IF NOT EXISTS law_requirements (
                            id          INTEGER PRIMARY KEY AUTOINCREMENT,
                            law_name    TEXT NOT NULL,
                            category    TEXT NOT NULL,
                            requirement TEXT NOT NULL,
                            description TEXT
                        )
                    """)
                
                # Check if there's any data
                cursor = conn.execute("SELECT COUNT(*) FROM law_requirements")
                row = cursor.fetchone()
                count = row[0] if row else 0
                
                print(f"[DB] law_requirements table has {count} rows")
                
                if count == 0:
                    if os.path.isfile(SEED_PATH):
                        print(f"[DB] Seeding from {SEED_PATH}")
                        with open(SEED_PATH, "r") as f:
                            conn.executescript(f.read())
                    else:
                        print("[DB] No seed_data.sql found, using inline seed")
                        _seed_inline(conn)
                    print("[DB] Seed data inserted successfully")
                else:
                    print("[DB] Database already has seed data, skipping")
                    
            except Exception as e:
                print(f"[DB] Error during seed check/insert: {e}")
                raise
        
        print("[DB] Database initialization complete.")

    # ── Users ──────────────────────────────────────────────────

    @staticmethod
    def create_user(first_name: str, last_name: str, company: str,
                    email: str, password_hash: str) -> int:
        with get_connection() as conn:
            cursor = conn.execute(
                """INSERT INTO users (first_name, last_name, company, email, password_hash, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (first_name, last_name, company, email, password_hash, _now())
            )
            return cursor.lastrowid

    @staticmethod
    def get_user_by_email(email: str) -> Optional[dict]:
        with get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE email = ?", (email,)
            ).fetchone()
            return dict(row) if row else None

    @staticmethod
    def get_user_by_id(user_id: int) -> Optional[dict]:
        with get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            return dict(row) if row else None

    @staticmethod
    def record_login(user_id: int):
        with get_connection() as conn:
            conn.execute(
                "UPDATE users SET last_login = ? WHERE id = ?",
                (_now(), user_id)
            )

    # ── Assessments ────────────────────────────────────────────

    @staticmethod
    def save_assessment(user_id: int, payload: dict, risk_profile: dict) -> int:
        with get_connection() as conn:
            cursor = conn.execute(
                """INSERT INTO assessments
                   (user_id, business_name, sector, company_size, regions,
                    handles_personal_data, data_subjects, notes,
                    answers_json, score, risk_level, risk_profile_json,
                    laws_covered, recommendations_json, created_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    user_id,
                    payload.get("business_name", ""),
                    payload.get("sector", ""),
                    payload.get("company_size", ""),
                    json.dumps(payload.get("regions", [])),
                    payload.get("handles_personal_data", ""),
                    payload.get("data_subjects", ""),
                    payload.get("notes", ""),
                    json.dumps(payload.get("answers", {})),
                    risk_profile["score"],
                    risk_profile["risk_level"],
                    json.dumps(risk_profile),
                    json.dumps(risk_profile.get("laws_covered", [])),
                    json.dumps(risk_profile.get("recommendations", [])),
                    _now()
                )
            )
            return cursor.lastrowid

    @staticmethod
    def get_assessment(assessment_id: int, user_id: int) -> Optional[dict]:
        with get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM assessments WHERE id = ? AND user_id = ?",
                (assessment_id, user_id)
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            # Deserialize JSON fields
            d["regions"]         = _load_json(d.get("regions", "[]"))
            d["answers"]         = _load_json(d.get("answers_json", "{}"))
            d["risk_profile"]    = _load_json(d.get("risk_profile_json", "{}"))
            d["laws_covered"]    = _load_json(d.get("laws_covered", "[]"))
            d["recommendations"] = _load_json(d.get("recommendations_json", "[]"))
            d["law_scores"]      = d["risk_profile"].get("law_scores", {})
            return d

    @staticmethod
    def get_assessments_for_user(user_id: int) -> list:
        with get_connection() as conn:
            rows = conn.execute(
                """SELECT id, business_name, sector, score, risk_level, laws_covered, created_at
                   FROM assessments WHERE user_id = ? ORDER BY created_at DESC""",
                (user_id,)
            ).fetchall()
            result = []
            for row in rows:
                d = dict(row)
                d["laws"] = _load_json(d.get("laws_covered", "[]"))
                result.append(d)
            return result

    # ── Incidents ──────────────────────────────────────────────

    @staticmethod
    def save_incident(user_id: int, payload: dict) -> int:
        with get_connection() as conn:
            cursor = conn.execute(
                """INSERT INTO incidents
                   (user_id, title, incident_type, incident_date, discovery_date,
                    severity, affected_count, description, data_types_json,
                    containment, applicable_laws_json, contact_name, contact_email,
                    notes, status, created_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    user_id,
                    payload.get("title", ""),
                    payload.get("incident_type", ""),
                    payload.get("incident_date", ""),
                    payload.get("discovery_date", ""),
                    payload.get("severity", ""),
                    payload.get("affected_count", 0),
                    payload.get("description", ""),
                    json.dumps(payload.get("data_types", [])),
                    payload.get("containment", ""),
                    json.dumps(payload.get("applicable_laws", [])),
                    payload.get("contact_name", ""),
                    payload.get("contact_email", ""),
                    payload.get("notes", ""),
                    "Open",
                    _now()
                )
            )
            return cursor.lastrowid

    @staticmethod
    def get_incidents_for_user(user_id: int) -> list:
        with get_connection() as conn:
            rows = conn.execute(
                """SELECT id, title, incident_type, incident_date, severity,
                          affected_count, status, created_at
                   FROM incidents WHERE user_id = ? ORDER BY created_at DESC""",
                (user_id,)
            ).fetchall()
            return [dict(row) for row in rows]
    
    @staticmethod
    def get_incident(incident_id: int, user_id: int) -> Optional[dict]:
        """Get a single incident by ID."""
        with get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM incidents WHERE id = ? AND user_id = ?",
                (incident_id, user_id)
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            # Deserialize JSON fields
            d["data_types"] = _load_json(d.get("data_types_json", "[]"))
            d["applicable_laws"] = _load_json(d.get("applicable_laws_json", "[]"))
            return d
    
    @staticmethod
    def update_incident_status(incident_id: int, user_id: int, status: str) -> bool:
        """Update incident status."""
        with get_connection() as conn:
            cursor = conn.execute(
                "UPDATE incidents SET status = ? WHERE id = ? AND user_id = ?",
                (status, incident_id, user_id)
            )
            return cursor.rowcount > 0

    # ── Dashboard ──────────────────────────────────────────────

    @staticmethod
    def get_dashboard_data(user_id: int) -> dict:
        assessments = DatabaseService.get_assessments_for_user(user_id)
        incidents   = DatabaseService.get_incidents_for_user(user_id)

        latest_score  = None
        law_scores    = {}
        critical_actions = 0

        if assessments:
            latest = DatabaseService.get_assessment(assessments[0]["id"], user_id)
            if latest:
                latest_score  = latest["score"]
                law_scores    = latest.get("law_scores", {})
                critical_actions = sum(
                    1 for r in latest.get("recommendations", [])
                    if r.get("priority") == "Critical"
                )

        open_incidents = sum(1 for i in incidents if i.get("status") == "Open")

        return {
            "total_assessments": len(assessments),
            "latest_score":      latest_score,
            "law_scores":        law_scores,
            "open_incidents":    open_incidents,
            "critical_actions":  critical_actions,
            "assessments":       assessments[:10],
            "incidents":         incidents[:10]
        }
    
    # ── Law Requirements (for reference) ────────────────────────
    
    @staticmethod
    def get_law_requirements(law_name: Optional[str] = None) -> list:
        """Get requirements for a specific law or all laws."""
        with get_connection() as conn:
            if law_name:
                rows = conn.execute(
                    "SELECT * FROM law_requirements WHERE law_name = ? ORDER BY category",
                    (law_name,)
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM law_requirements ORDER BY law_name, category"
                ).fetchall()
            return [dict(row) for row in rows]
    
    @staticmethod
    def get_requirement_categories(law_name: str) -> list:
        """Get distinct categories for a law."""
        with get_connection() as conn:
            rows = conn.execute(
                "SELECT DISTINCT category FROM law_requirements WHERE law_name = ?",
                (law_name,)
            ).fetchall()
            return [row["category"] for row in rows]


# ── Helpers ────────────────────────────────────────────────────

def _now() -> str:
    return datetime.utcnow().isoformat()

def _load_json(val):
    if isinstance(val, (dict, list)):
        return val
    try:
        return json.loads(val or "null") or {}
    except Exception:
        return {}


# ── Inline Schema (fallback if schema.sql missing) ─────────────

INLINE_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    first_name    TEXT    NOT NULL,
    last_name     TEXT    NOT NULL,
    company       TEXT    NOT NULL,
    email         TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,
    created_at    TEXT    NOT NULL,
    last_login    TEXT
);

CREATE TABLE IF NOT EXISTS assessments (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id              INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    business_name        TEXT,
    sector               TEXT,
    company_size         TEXT,
    regions              TEXT,
    handles_personal_data TEXT,
    data_subjects        TEXT,
    notes                TEXT,
    answers_json         TEXT,
    score                INTEGER,
    risk_level           TEXT,
    risk_profile_json    TEXT,
    laws_covered         TEXT,
    recommendations_json TEXT,
    created_at           TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_assessments_user_id ON assessments(user_id);
CREATE INDEX IF NOT EXISTS idx_assessments_created_at ON assessments(created_at);

CREATE TABLE IF NOT EXISTS incidents (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id              INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title                TEXT,
    incident_type        TEXT,
    incident_date        TEXT,
    discovery_date       TEXT,
    severity             TEXT,
    affected_count       INTEGER DEFAULT 0,
    description          TEXT,
    data_types_json      TEXT,
    containment          TEXT,
    applicable_laws_json TEXT,
    contact_name         TEXT,
    contact_email        TEXT,
    notes                TEXT,
    status               TEXT DEFAULT 'Open',
    created_at           TEXT NOT NULL,
    resolved_at          TEXT
);

CREATE INDEX IF NOT EXISTS idx_incidents_user_id ON incidents(user_id);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);

CREATE TABLE IF NOT EXISTS law_requirements (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    law_name    TEXT NOT NULL,
    category    TEXT NOT NULL,
    requirement TEXT NOT NULL,
    description TEXT
);

CREATE INDEX IF NOT EXISTS idx_law_requirements_law_name ON law_requirements(law_name);
"""


def _seed_inline(conn):
    """Insert basic law requirement data."""
    rows = [
        ("GDPR", "Consent", "Obtain explicit consent", "Consent must be freely given, specific, informed, and unambiguous. Pre-ticked boxes are prohibited."),
        ("GDPR", "Consent", "Easy withdrawal mechanism", "Data subjects must be able to withdraw consent as easily as they gave it."),
        ("GDPR", "Rights", "Honor data subject rights", "Right to access, erasure, portability, rectification, and restriction of processing. Respond within 30 days."),
        ("GDPR", "Breach", "72-hour breach notification", "Notify supervisory authority within 72 hours of becoming aware of a breach."),
        ("GDPR", "Breach", "Individual notification", "Notify affected individuals without undue delay when breach poses high risk to their rights."),
        ("GDPR", "Documentation", "Maintain Records of Processing", "Article 30 RoPA required for organizations with 250+ employees or high-risk processing."),
        ("GDPR", "DPO", "Designate Data Protection Officer", "Required for public authorities, large-scale monitoring, or processing special categories of data."),
        ("GDPR", "Transfers", "International data transfers", "Ensure adequate safeguards for data transfers outside EU (SCCs, BCRs, adequacy decisions)."),
        
        ("CCPA", "Transparency", "Privacy Policy disclosure", "Must disclose categories of personal information collected, sources, business purposes, and third-party sharing."),
        ("CCPA", "Rights", "Right to know", "Consumers can request access to specific pieces of personal information collected."),
        ("CCPA", "Rights", "Right to delete", "Consumers can request deletion of their personal information with exceptions."),
        ("CCPA", "Opt-Out", "Do Not Sell opt-out link", "Must provide clear 'Do Not Sell or Share My Personal Information' link on homepage."),
        ("CCPA", "Opt-Out", "Global privacy control", "Honor user-enabled GPC signals as valid opt-out requests."),
        ("CCPA", "Sensitive Data", "Sensitive personal information", "Additional restrictions and opt-out rights for sensitive data (SSN, geolocation, health data)."),
        
        ("HIPAA", "Administrative", "Security Management Process", "Conduct risk analysis, implement risk management, and maintain security policies."),
        ("HIPAA", "Administrative", "Workforce Training", "Train all workforce members on security policies and procedures annually."),
        ("HIPAA", "Administrative", "Access Management", "Implement policies for granting, modifying, and terminating access to PHI."),
        ("HIPAA", "Physical", "Facility Access Controls", "Control physical access to facilities containing PHI with policies and procedures."),
        ("HIPAA", "Physical", "Workstation Security", "Implement physical safeguards for workstations accessing PHI."),
        ("HIPAA", "Physical", "Device and Media Controls", "Proper disposal, reuse, and accountability of devices containing PHI."),
        ("HIPAA", "Technical", "Access Controls", "Implement unique user IDs, emergency access procedures, automatic logoff, and encryption."),
        ("HIPAA", "Technical", "Audit Controls", "Record and examine activity in information systems containing PHI."),
        ("HIPAA", "Technical", "Integrity Controls", "Implement mechanisms to prevent improper alteration or destruction of PHI."),
        ("HIPAA", "Technical", "Transmission Security", "Encrypt PHI when transmitted over open networks."),
        ("HIPAA", "Contracts", "Business Associate Agreements", "Execute BAAs with all vendors who access, store, or process PHI."),
        
        ("General Security", "Policies", "Information Security Policy", "Documented, reviewed annually, communicated to all staff."),
        ("General Security", "Encryption", "Data in Transit", "Use TLS 1.2+ for all data transmitted over networks."),
        ("General Security", "Encryption", "Data at Rest", "Encrypt sensitive data stored on servers, databases, and endpoints."),
        ("General Security", "Access Control", "Least Privilege", "Role-based access control with quarterly access reviews."),
        ("General Security", "Access Control", "Multi-Factor Authentication", "MFA required for all systems accessing personal data."),
        ("General Security", "Training", "Security Awareness", "Annual training with phishing simulations and policy acknowledgment."),
        ("General Security", "Backup", "Backup and Recovery", "Automated daily backups, tested quarterly, stored securely offline."),
        ("General Security", "Monitoring", "Vulnerability Management", "Quarterly vulnerability scans, annual penetration testing."),
        ("General Security", "Incident Response", "Incident Response Plan", "Documented IRP tested at least annually via tabletop exercises."),
        ("General Security", "Incident Response", "Breach Notification", "Process to notify affected individuals and regulators within required timeframes."),
    ]
    
    conn.executemany(
        "INSERT INTO law_requirements (law_name, category, requirement, description) VALUES (?,?,?,?)",
        rows
    )
    print(f"[DB] Inserted {len(rows)} law requirement records")