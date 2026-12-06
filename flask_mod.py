#Standard Tools: Time/Messages/Database/Web browser/File names
import datetime
import logging
import sqlite3
import webbrowser
from contextlib import closing
from pathlib import Path

#flask: Web Framework for pages/uploads/JSON/Page Redirects
from flask import Flask, abort, jsonify, redirect, request, send_from_directory

#make_server: A local server running the site
from werkzeug.serving import make_server

#Settings/Log Scanner
from config import ALLOWED_EXTENSIONS, BASE_DIR, DB_PATH, MAX_UPLOAD, PORT, UPLOAD_PATH
from log_analyzer import analyze_logs, init_db

#app: The site. Also the upload size limit
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD

#query: Runs one command, then closes the database and returns it in rows
def query(sql, args=()):
    with closing(sqlite3.connect(DB_PATH)) as conn, conn:
        conn.row_factory = sqlite3.Row
        return [dict(row) for row in conn.execute(sql, args)]

#init_db - A first run that creates any tables that are missing
with closing(sqlite3.connect(DB_PATH)) as conn, conn:
    init_db(conn)

#guard: A security guard who only answers this computer and rejects other requests
@app.before_request
def guard():
    if request.host.split(":")[0] not in ("localhost", "127.0.0.1"):
        abort(403)
    origin = request.headers.get("Origin")
    if request.method == "POST" and origin and origin != request.host_url.rstrip("/"):
        abort(403)

#harden: Browser rules, such as no caching/framing/use only our own scripts/styles
@app.after_request
def harden(response):
    response.headers.update({
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    })
    return response

#too_large: Size warning that shows a message for oversized uploads
@app.errorhandler(413)
def too_large(_error):
    return redirect("/?invalid=size")

#Page: File Sender that sends one web file
def page(name):
    return send_from_directory(BASE_DIR, name)

#Fixes the Upload/Legend/Style/Script Pages
for route, filename in (("/", "upload.html"), ("/legend", "legend.html"),
                        ("/style.css", "style.css"), ("/script.js", "script.js")):
    app.add_url_rule(route, filename, lambda filename=filename: page(filename))

#report: Scans a file first for Analysis and Results
@app.get("/analysis", defaults={"name": "analysis"})
@app.get("/results", defaults={"name": "results"})
def report(name):
    return page(f"{name}.html") if query("SELECT 1 FROM log_entries LIMIT 1") else redirect("/")

#upload_mtime: Change time for when the saved log was last modified
def upload_mtime():
    return UPLOAD_PATH.stat().st_mtime if UPLOAD_PATH.exists() else None

#SCANNED: Scan the version of the already analyzed file
app.config["SCANNED"] = upload_mtime()

#scan: Scans the saved log and remembers the version scanned
def scan(name):
    analyze_logs(UPLOAD_PATH, source_name=name)
    app.config["SCANNED"] = upload_mtime()

#upload: File receiver that checks the file type, then saves and scans
@app.post("/upload")
def upload():
    file = request.files.get("logfile")
    if not file or Path(file.filename).suffix.lower() not in ALLOWED_EXTENSIONS:
        return redirect("/?invalid=type")
    file.save(UPLOAD_PATH)
    scan(file.filename)
    return redirect("/analysis")

#api_summary: Total of Entry and Severity counts/Found threats/top 5 IPs
@app.get("/api/summary")
def api_summary():
    return jsonify(
        total=query("SELECT COUNT(*) n FROM log_entries")[0]["n"],
        levels=query("SELECT LOWER(level) name, COUNT(*) count FROM log_entries GROUP BY level"),
        threats=query("SELECT reason name, COUNT(*) count FROM log_entries "
                      "WHERE reason IS NOT NULL GROUP BY reason"),
        ips=query("SELECT client_ip name, COUNT(*) count FROM log_entries "
                  "WHERE client_ip IS NOT NULL GROUP BY client_ip ORDER BY count DESC LIMIT 5"))

#api_entries: Log Lines for every entry - newest line first - with a count per IP
@app.get("/api/entries")
def api_entries():
    return jsonify(query(
        "SELECT log_entries.*, (SELECT COUNT(*) FROM log_entries AS same_ip "
        "WHERE same_ip.client_ip = log_entries.client_ip) AS ip_count "
        "FROM log_entries ORDER BY id DESC"))

#api_refresh: Auto refresh that rescans only if the saved file changed
@app.post("/api/refresh")
def api_refresh():
    current = upload_mtime()
    changed = current is not None and current != app.config["SCANNED"]
    if changed:
        rows = query("SELECT source_file FROM log_entries LIMIT 1")
        scan(rows[0]["source_file"] if rows else UPLOAD_PATH.name)
    return jsonify(rescanned=changed, checked=datetime.datetime.now().isoformat())

#Main: Runs for this computer only and opens your browser
def main():
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    server = make_server("127.0.0.1", PORT, app, threaded=True)
    address = f"http://localhost:{PORT}"
    print(f"Running. If your browser did not open, go to {address}")
    print("Close this window to stop.", flush=True)
    webbrowser.open(address)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()

if __name__ == "__main__":
    main()
