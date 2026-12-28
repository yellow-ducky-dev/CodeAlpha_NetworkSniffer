import ipaddress, os, sqlite3, subprocess
from contextlib import closing
from flask import Flask, request, session, abort
from markupsafe import escape
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or os.urandom(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict",
                  SESSION_COOKIE_SECURE=True)
DUMMY = generate_password_hash("dummy-password")

def init_db():
    with closing(sqlite3.connect("users.db")) as c, c:
        c.execute("CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY, password TEXT)")

@app.post("/login")
def login():
    u, p = request.form.get("username", ""), request.form.get("password", "")
    with closing(sqlite3.connect("users.db")) as c:
        row = c.execute("SELECT password FROM users WHERE username = ?", (u,)).fetchone()
    valid = check_password_hash(row[0] if row else DUMMY, p)
    if not (row and valid):
        return "Invalid credentials", 401
    session.clear()
    session["user"] = u
    return "Welcome"

@app.get("/hello")
def hello():
    return f"<h1>Hello {escape(request.args.get('name', ''))}</h1>"

@app.get("/ping")
def ping():
    if "user" not in session:
        abort(401)
    try:
        host = str(ipaddress.ip_address(request.args.get("host", "")))
    except ValueError:
        abort(400)
    try:
        r = subprocess.run(["/bin/ping", "-c", "1", host], capture_output=True, text=True, timeout=5)
    except subprocess.TimeoutExpired:
        abort(504)
    return r.stdout, 200, {"Content-Type": "text/plain"}

if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1")
