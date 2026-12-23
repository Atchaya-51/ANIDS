
import os, io, json, csv, secrets, hashlib
from datetime import datetime, timedelta
from functools import wraps
from pathlib import Path

import numpy as np
import pandas as pd
from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.impute import SimpleImputer
from sklearn.metrics import precision_recall_fscore_support
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from threat_engine import assess_threat

BASE = Path(__file__).resolve().parent
UPLOAD_DIR = BASE / "uploads"
REPORT_DIR = BASE / "reports"
DB_PATH = BASE / "instance" / "anids.sqlite3"
for folder in (UPLOAD_DIR, REPORT_DIR, DB_PATH.parent):
    folder.mkdir(parents=True, exist_ok=True)

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", "change-this-secret-before-deployment")
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024
ALLOWED = {".csv", ".xlsx", ".json", ".pcap", ".pcapng"}
FEATURE_HINTS = ("duration", "bytes", "packets", "length", "count", "rate", "port",
                 "protocol", "flow", "flag", "ttl", "iat", "src", "dst", "forward", "backward")

def db():
    import sqlite3
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
          password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'analyst', created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, user_id INTEGER, filename TEXT,
          total_rows INTEGER, anomalies INTEGER, threshold REAL, created_at TEXT, summary TEXT);
        CREATE TABLE IF NOT EXISTS feedback(id INTEGER PRIMARY KEY, scan_id INTEGER, row_number INTEGER,
          analyst_label TEXT, note TEXT, created_at TEXT);
        CREATE TABLE IF NOT EXISTS model_versions(id INTEGER PRIMARY KEY, version TEXT, contamination REAL,
          feature_count INTEGER, created_at TEXT, notes TEXT);
        CREATE TABLE IF NOT EXISTS live_events(id INTEGER PRIMARY KEY, event_json TEXT, created_at TEXT);
        """)
        if not c.execute("SELECT id FROM users LIMIT 1").fetchone():
            c.execute("INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)",
                      ("admin", generate_password_hash("ChangeMe123!"), "admin", datetime.utcnow().isoformat()))

def login_required(fn):
    @wraps(fn)
    def wrapped(*a, **kw):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return fn(*a, **kw)
    return wrapped

def admin_required(fn):
    @wraps(fn)
    def wrapped(*a, **kw):
        if session.get("role") != "admin":
            flash("Admin permission required.", "error")
            return redirect(url_for("dashboard"))
        return fn(*a, **kw)
    return wrapped

def load_frame(path):
    ext = path.suffix.lower()
    if ext == ".csv":
        return pd.read_csv(path)
    if ext == ".xlsx":
        return pd.read_excel(path)
    if ext == ".json":
        try:
            return pd.read_json(path)
        except ValueError:
            with open(path, encoding="utf-8") as f:
                return pd.json_normalize(json.load(f))
    if ext in (".pcap", ".pcapng"):
        try:
            from scapy.utils import PcapReader
            from scapy.layers.inet import IP, TCP, UDP
            rows = []
            with PcapReader(str(path)) as reader:
                for packet in reader:
                    if IP not in packet:
                        continue
                    proto = "TCP" if TCP in packet else ("UDP" if UDP in packet else str(packet[IP].proto))
                    sport = int(packet.sport) if TCP in packet or UDP in packet else 0
                    dport = int(packet.dport) if TCP in packet or UDP in packet else 0
                    rows.append({"timestamp": float(packet.time), "src_ip": packet[IP].src,
                                 "dst_ip": packet[IP].dst, "protocol": proto,
                                 "src_port": sport, "dst_port": dport,
                                 "packet_length": int(len(packet)), "ttl": int(packet[IP].ttl)})
            if not rows:
                raise ValueError("No IPv4 flow metadata found in this capture.")
            return pd.DataFrame(rows)
        except ImportError:
            raise ValueError("PCAP support needs scapy. Install requirements.txt again.")
    raise ValueError("Unsupported file format.")

def feature_frame(df):
    # Use numeric columns and encode common categorical network fields.
    out = df.copy()
    for col in list(out.columns):
        if out[col].dtype == "object":
            low = col.lower()
            if any(h in low for h in ("protocol", "flag", "state")):
                out[col] = pd.factorize(out[col].fillna("unknown"))[0]
    numeric = out.select_dtypes(include=[np.number, "bool"]).copy()
    # Keep numeric fields that look relevant to network telemetry; fallback to all numeric.
    chosen = [c for c in numeric.columns if any(h in c.lower() for h in FEATURE_HINTS)]
    if chosen:
        numeric = numeric[chosen]
    numeric = numeric.replace([np.inf, -np.inf], np.nan)
    numeric = numeric.dropna(axis=1, how="all")
    if numeric.empty:
        raise ValueError("No usable numeric network features detected. Include columns such as duration, bytes, packets, ports, protocol, ttl or packet_length.")
    # Remove constant fields and cap feature count for stable local processing.
    numeric = numeric.loc[:, numeric.nunique(dropna=True) > 1]
    if numeric.empty:
        raise ValueError("All detected numeric features are constant; the dataset needs variation.")
    return numeric.iloc[:, :40]

def train_and_score(X, contamination=0.05):
    contamination = float(np.clip(contamination, 0.01, 0.25))
    model = Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        ("scaler", StandardScaler()),
        ("detector", IsolationForest(n_estimators=180, contamination=contamination,
                                     random_state=42, n_jobs=-1))
    ])
    model.fit(X)
    raw = model.named_steps["detector"].decision_function(model.named_steps["scaler"].transform(
        model.named_steps["imputer"].transform(X)))
    pred = model.predict(model.named_steps["scaler"].transform(
        model.named_steps["imputer"].transform(X)))
    # Convert decision function to intuitive 0-100 anomaly score.
    lo, hi = float(np.min(raw)), float(np.max(raw))
    scores = 100 * (1 - (raw - lo) / (hi - lo + 1e-9))
    result = pd.DataFrame({"anomaly_score": np.round(scores, 2),
                           "prediction": np.where(pred == -1, "Suspicious", "Normal")})
    return model, result

def safe_summary(df, result):
    suspicious = int((result.prediction == "Suspicious").sum())
    top = result.sort_values("anomaly_score", ascending=False).head(5)
    return {"rows": int(len(df)), "suspicious": suspicious,
            "normal": int(len(df)-suspicious),
            "rate": round(suspicious/max(1,len(df))*100, 1),
            "top_scores": [float(x) for x in top.anomaly_score.tolist()]}

@app.route("/")
def index():
    return redirect(url_for("dashboard") if session.get("user_id") else url_for("login"))

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username","").strip()
        password = request.form.get("password","")
        if len(username) < 3 or len(password) < 10:
            flash("Username needs 3+ characters and password needs 10+ characters.", "error")
        else:
            try:
                with db() as c:
                    c.execute("INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)",
                              (username, generate_password_hash(password), "analyst", datetime.utcnow().isoformat()))
                flash("Account created. You can sign in now.", "success")
                return redirect(url_for("login"))
            except Exception:
                flash("That username may already exist.", "error")
    return render_template("register.html")

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username","").strip()
        password = request.form.get("password","")
        with db() as c:
            user = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session.update(user_id=user["id"], username=user["username"], role=user["role"])
            return redirect(url_for("dashboard"))
        flash("Invalid username or password.", "error")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/dashboard")
@login_required
def dashboard():
    with db() as c:
        scans = c.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 8").fetchall()
        totals = c.execute("SELECT COUNT(*) n, COALESCE(SUM(total_rows),0) rows, COALESCE(SUM(anomalies),0) anomalies FROM scans").fetchone()
        feedback_count = c.execute("SELECT COUNT(*) n FROM feedback").fetchone()["n"]
        versions = c.execute("SELECT * FROM model_versions ORDER BY id DESC LIMIT 5").fetchall()
        live_count = c.execute("SELECT COUNT(*) n FROM live_events").fetchone()["n"]
    return render_template("dashboard.html", scans=scans, totals=totals, feedback_count=feedback_count,
                           versions=versions, live_count=live_count)

@app.route("/analyze", methods=["GET","POST"])
@login_required


def analyze():
    if request.method == "POST":
        f = request.files.get("dataset")

        if not f or not f.filename:
            flash("Choose a dataset file first.", "error")
            return redirect(url_for("analyze"))

        name = secure_filename(f.filename)
        ext = Path(name).suffix.lower()

        if ext not in ALLOWED:
            flash("Supported formats: CSV, XLSX, JSON, PCAP and PCAPNG.", "error")
            return redirect(url_for("analyze"))

        path = UPLOAD_DIR / (secrets.token_hex(8) + "_" + name)
        f.save(path)

        try:
            df = load_frame(path)

            if len(df) < 5:
                raise ValueError("Dataset must contain at least 5 records.")

            X = feature_frame(df)
            contamination = float(
                request.form.get("contamination", "0.05")
            )

            model, scored = train_and_score(X, contamination)

            merged = df.reset_index(drop=True).copy()
            merged["anomaly_score"] = scored.anomaly_score
            merged["prediction"] = scored.prediction

            # Calculate baseline only once
            baseline = X.median()

            # Set default risk information
            merged["risk_score"] = 0.0
            merged["risk_level"] = "Low"
            merged["threat_reason"] = (
                "No significant anomaly detected."
            )
            merged["recommended_solutions"] = pd.Series(
                [["Continue routine network monitoring."]
                 for _ in range(len(merged))],
                index=merged.index,
                dtype=object
            )

            # Assess suspicious records only
            suspicious_mask = (
                merged["prediction"] == "Suspicious"
            )

            if suspicious_mask.any():
                assessments = merged.loc[suspicious_mask].apply(
                    lambda row: pd.Series(
                        assess_threat(
                            row.to_dict(),
                            row["anomaly_score"],
                            baseline
                        )
                    ),
                    axis=1
                )

                merged.loc[suspicious_mask, "risk_score"] = (
                    assessments["risk_score"].to_numpy()
                )
                merged.loc[suspicious_mask, "risk_level"] = (
                    assessments["risk_level"].to_numpy()
                )
                merged.loc[suspicious_mask, "threat_reason"] = (
                    assessments["threat_reason"].to_numpy()
                )
                merged.loc[suspicious_mask, "recommended_solutions"] = (
                    assessments["recommended_solutions"].to_numpy(
                        dtype=object
                    )
                )

            # Risk summary
            summary = safe_summary(df, scored)

            summary["critical"] = int(
                (merged["risk_level"] == "Critical").sum()
            )
            summary["high"] = int(
                (merged["risk_level"] == "High").sum()
            )
            summary["medium"] = int(
                (merged["risk_level"] == "Medium").sum()
            )
            summary["low"] = int(
                (merged["risk_level"] == "Low").sum()
            )

            with db() as c:
                cur = c.execute(
                    "INSERT INTO scans(user_id,filename,total_rows,anomalies,threshold,created_at,summary) VALUES(?,?,?,?,?,?,?)",
                    (
                        session["user_id"],
                        name,
                        len(df),
                        summary["suspicious"],
                        contamination,
                        datetime.utcnow().isoformat(),
                        json.dumps(summary)
                    )
                )

                scan_id = cur.lastrowid

                version = c.execute(
                    "SELECT COUNT(*) n FROM model_versions"
                ).fetchone()["n"] + 1

                c.execute(
                    "INSERT INTO model_versions(version,contamination,feature_count,created_at,notes) VALUES(?,?,?,?,?)",
                    (
                        f"ANIDS-{version:03d}",
                        contamination,
                        len(X.columns),
                        datetime.utcnow().isoformat(),
                        "Isolation Forest trained on uploaded dataset"
                    )
                )

            outpath = REPORT_DIR / f"scan_{scan_id}.csv"
            merged.to_csv(outpath, index=False)

            med = X.median()
            spread = X.std().replace(0, 1).fillna(1)

            importance = (
                ((X - med).abs() / spread)
                .mean()
                .sort_values(ascending=False)
                .head(8)
            )

            explanation = [
                {
                    "feature": str(k),
                    "relative_deviation": round(float(v), 2)
                }
                for k, v in importance.items()
            ]

            session["last_scan"] = scan_id

            return render_template(
                "results.html",
                scan_id=scan_id,
                filename=name,
                summary=summary,
                explanation=explanation,
                rows=merged.head(30).to_dict("records"),
                columns=list(merged.columns),
                csv_url=url_for(
                    "download_csv",
                    scan_id=scan_id
                )
            )

        except Exception as e:
            flash(f"Could not analyze file: {e}", "error")
            return redirect(url_for("analyze"))

        finally:
            try:
                path.unlink(missing_ok=True)
            except Exception:
                pass

    return render_template("analyze.html")

@app.route("/download/<int:scan_id>")
@login_required
def download_csv(scan_id):
    path = REPORT_DIR / f"scan_{scan_id}.csv"
    if not path.exists():
        flash("Result file is no longer available.", "error")
        return redirect(url_for("dashboard"))
    return send_file(path, as_attachment=True, download_name=f"ANIDS_scan_{scan_id}.csv")

@app.route("/report/<int:scan_id>.pdf")
@login_required
def pdf_report(scan_id):
    with db() as c:
        scan = c.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not scan:
        return "Report not found", 404
    summary = json.loads(scan["summary"])
    path = REPORT_DIR / f"ANIDS_report_{scan_id}.pdf"
    p = canvas.Canvas(str(path), pagesize=A4)
    p.setTitle(f"ANIDS Scan Report {scan_id}")
    y = 800
    p.setFont("Helvetica-Bold", 18); p.drawString(48,y,"ANIDS | Network Analysis Report"); y-=36
    p.setFont("Helvetica",10)
    lines = [f"Scan ID: {scan_id}", f"Dataset: {scan['filename']}", f"Created: {scan['created_at']} UTC",
             f"Records analyzed: {summary['rows']}", f"Suspicious records: {summary['suspicious']}",
             f"Normal records: {summary['normal']}", f"Suspicious rate: {summary['rate']}%",
             "", "Method: Isolation Forest anomaly detection.",
             "Interpretation: An anomaly is a statistical outlier, not proof of malicious activity.",
             "Validate findings with authorized network context before taking action."]
    for line in lines:
        p.drawString(48,y,line); y-=20
    p.save()
    return send_file(path, as_attachment=True)

@app.route("/feedback", methods=["POST"])
@login_required
def feedback():
    with db() as c:
        c.execute("INSERT INTO feedback(scan_id,row_number,analyst_label,note,created_at) VALUES(?,?,?,?,?)",
                  (int(request.form["scan_id"]), int(request.form["row_number"]),
                   request.form["label"], request.form.get("note","")[:500], datetime.utcnow().isoformat()))
    flash("Analyst feedback saved. It is queued for review; it does not silently retrain the model.", "success")
    return redirect(url_for("dashboard"))

@app.route("/admin/users")
@login_required
@admin_required
def users():
    with db() as c:
        data = c.execute("SELECT id,username,role,created_at FROM users ORDER BY id").fetchall()
    return render_template("users.html", users=data)

@app.route("/admin/role", methods=["POST"])
@login_required
@admin_required
def change_role():
    uid = int(request.form["user_id"])
    role = request.form["role"]
    if role in ("admin","analyst") and uid != session["user_id"]:
        with db() as c: c.execute("UPDATE users SET role=? WHERE id=?", (role,uid))
    return redirect(url_for("users"))

@app.route("/api/live-event", methods=["POST"])
def live_event():
    # A local agent can post metadata only. Configure a long random shared token.
    token = os.getenv("ANIDS_AGENT_TOKEN", "")
    if not token or request.headers.get("X-ANIDS-TOKEN") != token:
        return jsonify(error="unauthorized"), 401
    payload = request.get_json(silent=True) or {}
    allowed = {k: payload.get(k) for k in ("timestamp","protocol","packet_length","src_port","dst_port","src_ip","dst_ip")}
    with db() as c:
        c.execute("INSERT INTO live_events(event_json,created_at) VALUES(?,?)",
                  (json.dumps(allowed), datetime.utcnow().isoformat()))
    return jsonify(status="accepted")

@app.route("/admin/live")
@login_required
def live():
    with db() as c:
        events = c.execute("SELECT * FROM live_events ORDER BY id DESC LIMIT 100").fetchall()
    return render_template("live.html", events=events)

@app.route("/health")
def health():
    return jsonify(status="ok", app="ANIDS")

@app.errorhandler(413)
def too_large(_):
    flash("File too large. Maximum upload size is 25 MB.", "error")
    return redirect(url_for("analyze"))

init_db()
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", 5000)), debug=os.getenv("FLASK_DEBUG") == "1")
