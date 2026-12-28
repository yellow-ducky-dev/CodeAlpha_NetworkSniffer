# INTENTIONALLY VULNERABLE - audit target. Never deploy.
import sqlite3, hashlib, subprocess
from flask import Flask, request, render_template_string

app = Flask(__name__)
app.secret_key = "admin123"

def db():
    return sqlite3.connect("users.db")

@app.post("/login")
def login():
    u, p = request.form["username"], request.form["password"]
    h = hashlib.md5(p.encode()).hexdigest()
    row = db().execute(f"SELECT * FROM users WHERE username='{u}' AND password='{h}'").fetchone()
    return "Welcome" if row else ("Invalid", 401)

@app.get("/hello")
def hello():
    return render_template_string("<h1>Hello " + request.args.get("name", "") + "</h1>")

@app.get("/ping")
def ping():
    return subprocess.check_output("ping -c 1 " + request.args["host"], shell=True)

if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
