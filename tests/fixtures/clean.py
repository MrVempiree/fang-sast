# Clean Python sample -- NOTHING here should be flagged.

import hashlib
import os
import secrets
import sqlite3
import subprocess

import requests
import yaml

api_key = os.environ.get("API_KEY")
password = os.environ.get("DB_PASSWORD")

conn = sqlite3.connect("app.db")
cursor = conn.cursor()
user_id = input("id: ")
cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
cursor.execute("SELECT * FROM users WHERE name = %s", (user_id,))

data = yaml.safe_load(open("config.yaml"))
payload = __import__("json").loads(user_input)

digest = hashlib.sha256(b"data").hexdigest()
digest2 = hashlib.sha512(password.encode()).hexdigest()

subprocess.run(["ls", "-l", path], shell=False)
subprocess.run(["echo", "hello"])

resp = requests.get("https://api.example.com/health")
resp2 = requests.get("https://api.example.com/users", timeout=10)

token = secrets.token_hex(16)
code = secrets.choice("ABCDEFGH")

app.run(debug=False)
DEBUG = False

requests.get("https://example.com", verify=True)

SECRET_KEY = os.environ["SECRET_KEY"]

jwt.decode(token, key=PUBLIC_KEY, algorithms=["RS256"])

from flask import render_template
render_template("hello.html", name=name)
