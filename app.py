# app.py - Fixed version with correct path handling

"""
CyberShield — app.py
Main HTTP server using Python's built-in http.server.
Routes all API requests to handler functions.
"""

import json
import os
import sys
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

# Add backend directory to path
sys.path.insert(0, os.path.dirname(__file__))

from auth import AuthService
from database import DatabaseService
from rules_engine import RulesEngine
from report_gen import ReportGenerator
from templates import NotificationTemplates

# ── Configuration ──────────────────────────────────────────────

HOST = "0.0.0.0"
PORT = 8080

# Get the absolute path to the project root
# app.py is in backend/ folder, so project root is one level up
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FRONTEND_DIR = os.path.join(PROJECT_ROOT, "frontend")
STATIC_DIR   = os.path.join(PROJECT_ROOT, "static")

# Print debug info
print(f"[Config] Project root: {PROJECT_ROOT}")
print(f"[Config] Frontend directory: {FRONTEND_DIR}")
print(f"[Config] Static directory: {STATIC_DIR}")
print(f"[Config] Frontend exists: {os.path.exists(FRONTEND_DIR)}")
print(f"[Config] Static exists: {os.path.exists(STATIC_DIR)}")

# ── MIME types for static files ────────────────────────────────

MIME_TYPES = {
    ".html": "text/html",
    ".css":  "text/css",
    ".js":   "application/javascript",
    ".json": "application/json",
    ".png":  "image/png",
    ".jpg":  "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif":  "image/gif",
    ".svg":  "image/svg+xml",
    ".ico":  "image/x-icon",
    ".pdf":  "application/pdf",
    ".txt":  "text/plain",
    ".woff": "font/woff",
    ".woff2": "font/woff2",
}


# ── Request Handler ────────────────────────────────────────────

class CyberShieldHandler(BaseHTTPRequestHandler):

    def log_message(self, fmt, *args):
        """Custom log format."""
        print(f"[{self.log_date_time_string()}] {fmt % args}")

    # ── Helpers ──────────────────────────────────────────────

    def send_json(self, data: dict, status: int = 200):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.end_headers()
        self.wfile.write(body)

    def send_file(self, filepath: str):
        """Send a file with proper MIME type."""
        if not os.path.isfile(filepath):
            self.send_404()
            return
            
        ext = os.path.splitext(filepath)[1].lower()
        mime = MIME_TYPES.get(ext, "application/octet-stream")
        try:
            with open(filepath, "rb") as f:
                content = f.read()
            self.send_response(200)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
        except Exception as e:
            print(f"[Error] Failed to send file {filepath}: {e}")
            self.send_404()

    def send_404(self):
        body = b"<h1>404 Not Found</h1><p>The requested resource was not found on this server.</p>"
        self.send_response(404)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_body(self) -> dict:
        length = int(self.headers.get("Content-Length", 0))
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return {}

    def get_auth_user(self):
        """Extract and validate Bearer token, return user dict or None."""
        auth_header = self.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return None
        token = auth_header[7:]
        return AuthService.validate_token(token)

    def require_auth(self):
        """Returns user or sends 401. Call at top of protected handlers."""
        user = self.get_auth_user()
        if not user:
            self.send_json({"success": False, "error": "Unauthorized"}, 401)
        return user

    # ── OPTIONS (CORS preflight) ──────────────────────────────

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.end_headers()

    # ── GET ───────────────────────────────────────────────────

    def do_GET(self):
        parsed = urlparse(self.path)
        path   = parsed.path.rstrip("/")
        
        print(f"[GET] Request for: {path}")

        # ── API Routes ──
        if path == "/api/health":
            self.send_json({"status": "ok", "version": "1.0.0"})
            return

        if path == "/api/dashboard":
            self.handle_dashboard_get()
            return

        if path.startswith("/api/assessment/") and path.endswith("/report"):
            aid = path.split("/")[3]
            self.handle_report_download(aid)
            return

        if path.startswith("/api/assessment/"):
            aid = path.split("/")[3]
            self.handle_assessment_get(aid)
            return

        # ── Static file serving ──
        # Handle root path
        if path == "" or path == "/":
            filepath = os.path.join(FRONTEND_DIR, "index.html")
            print(f"[GET] Serving root: {filepath}")
            self.send_file(filepath)
            return

        # Remove leading slash
        filename = path.lstrip("/")
        
        # Try frontend folder
        fpath = os.path.join(FRONTEND_DIR, filename)
        if os.path.isfile(fpath):
            print(f"[GET] Serving frontend: {fpath}")
            self.send_file(fpath)
            return

        # Try static folder
        spath = os.path.join(STATIC_DIR, filename)
        if os.path.isfile(spath):
            print(f"[GET] Serving static: {spath}")
            self.send_file(spath)
            return
        
        # Try with .html extension (for clean URLs)
        if not filename.endswith('.html') and '.' not in filename:
            html_path = os.path.join(FRONTEND_DIR, f"{filename}.html")
            if os.path.isfile(html_path):
                print(f"[GET] Serving HTML: {html_path}")
                self.send_file(html_path)
                return

        print(f"[GET] Not found: {path}")
        self.send_404()

    # ── POST ──────────────────────────────────────────────────

    def do_POST(self):
        parsed = urlparse(self.path)
        path   = parsed.path.rstrip("/")
        
        print(f"[POST] Request for: {path}")

        if path == "/api/auth/register":
            self.handle_register()
        elif path == "/api/auth/login":
            self.handle_login()
        elif path == "/api/auth/logout":
            self.handle_logout()
        elif path == "/api/assessment/submit":
            self.handle_assessment_submit()
        elif path == "/api/breach/submit":
            self.handle_breach_submit()
        else:
            self.send_json({"error": "Not found"}, 404)

    # ── Auth Handlers ─────────────────────────────────────────

    def handle_register(self):
        body = self.read_body()
        required = ["first_name", "last_name", "company", "email", "password"]
        for field in required:
            if not body.get(field, "").strip():
                self.send_json({"success": False, "error": f"Missing field: {field}"}, 400)
                return

        result = AuthService.register(
            first_name=body["first_name"].strip(),
            last_name=body["last_name"].strip(),
            company=body["company"].strip(),
            email=body["email"].strip().lower(),
            password=body["password"]
        )
        status = 201 if result["success"] else 400
        self.send_json(result, status)

    def handle_login(self):
        body = self.read_body()
        email    = body.get("email", "").strip().lower()
        password = body.get("password", "")
        if not email or not password:
            self.send_json({"success": False, "error": "Email and password required."}, 400)
            return
        result = AuthService.login(email, password)
        status = 200 if result["success"] else 401
        self.send_json(result, status)

    def handle_logout(self):
        user = self.get_auth_user()
        if user:
            AuthService.logout(user.get("token"))
        self.send_json({"success": True})

    # ── Dashboard Handler ─────────────────────────────────────

    def handle_dashboard_get(self):
        user = self.require_auth()
        if not user:
            return
        data = DatabaseService.get_dashboard_data(user["id"])
        self.send_json({"success": True, "data": data})

    # ── Assessment Handlers ───────────────────────────────────

    def handle_assessment_submit(self):
        user = self.require_auth()
        if not user:
            return
        body = self.read_body()

        if not body.get("business_name") or not body.get("answers"):
            self.send_json({"success": False, "error": "business_name and answers are required."}, 400)
            return

        # Run rules engine
        risk_profile = RulesEngine.evaluate(body["answers"], body)

        # Save to DB
        assessment_id = DatabaseService.save_assessment(
            user_id=user["id"],
            payload=body,
            risk_profile=risk_profile
        )

        self.send_json({
            "success": True,
            "assessment_id": assessment_id,
            "score": risk_profile["score"],
            "risk_level": risk_profile["risk_level"]
        })

    def handle_assessment_get(self, assessment_id: str):
        user = self.require_auth()
        if not user:
            return
        try:
            aid = int(assessment_id)
        except ValueError:
            self.send_json({"success": False, "error": "Invalid ID"}, 400)
            return

        assessment = DatabaseService.get_assessment(aid, user["id"])
        if not assessment:
            self.send_json({"success": False, "error": "Assessment not found."}, 404)
            return
        self.send_json({"success": True, "assessment": assessment})

    def handle_report_download(self, assessment_id: str):
        user = self.require_auth()
        if not user:
            return
        try:
            aid = int(assessment_id)
        except ValueError:
            self.send_json({"success": False, "error": "Invalid ID"}, 400)
            return

        assessment = DatabaseService.get_assessment(aid, user["id"])
        if not assessment:
            self.send_json({"success": False, "error": "Assessment not found."}, 404)
            return

        pdf_path = ReportGenerator.generate_pdf(assessment)
        if not pdf_path or not os.path.isfile(pdf_path):
            self.send_json({"success": False, "error": "PDF generation failed."}, 500)
            return

        with open(pdf_path, "rb") as f:
            pdf_bytes = f.read()
        filename = f"compliance-report-{aid}.pdf"
        self.send_response(200)
        self.send_header("Content-Type", "application/pdf")
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(len(pdf_bytes)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(pdf_bytes)

    # ── Breach Handler ────────────────────────────────────────

    def handle_breach_submit(self):
        user = self.require_auth()
        if not user:
            return
        body = self.read_body()

        required = ["title", "incident_type", "incident_date", "discovery_date", "severity", "description"]
        for field in required:
            if not body.get(field, ""):
                self.send_json({"success": False, "error": f"Missing field: {field}"}, 400)
                return

        # Save incident
        incident_id = DatabaseService.save_incident(user["id"], body)

        # Generate notification letters
        notifications = NotificationTemplates.generate_notifications(body, user)

        self.send_json({
            "success": True,
            "incident_id": incident_id,
            "notifications": notifications
        })


# ── Entry Point ────────────────────────────────────────────────

def main():
    # Verify directories exist
    if not os.path.exists(FRONTEND_DIR):
        print(f"[ERROR] Frontend directory not found: {FRONTEND_DIR}")
        print("[ERROR] Please make sure you're running the server from the correct location")
        print("[ERROR] Expected structure: project_root/backend/app.py and project_root/frontend/")
        return
    
    # Initialize database
    DatabaseService.init_db()

    print(f"""
╔═══════════════════════════════════════════╗
║   CyberShield Compliance System           ║
║   Server running at http://localhost:{PORT}  ║
║   Press Ctrl+C to stop                    ║
╚═══════════════════════════════════════════╝
    """)
    print(f"[Server] Serving frontend from: {FRONTEND_DIR}")
    print(f"[Server] Serving static from: {STATIC_DIR}")

    server = HTTPServer((HOST, PORT), CyberShieldHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[Server] Shutting down.")
        server.server_close()


if __name__ == "__main__":
    main()