# Vulnerable Python sample -- every line here SHOULD be flagged.
# (Lab fixture only. The keys below are fake values for testing.)

import hashlib
import os
import pickle
import random
import sqlite3
import subprocess

import requests
import yaml

api_key = "A9f8K2mQ7xP4wR1tY6vB3nH8sD5jF2kL"
password = "Sup3rS3cretP@ssw0rd!"

conn = sqlite3.connect("app.db")
cursor = conn.cursor()
user_id = input("id: ")
cursor.execute("SELECT * FROM users WHERE id = " + user_id)
cursor.execute(f"SELECT * FROM users WHERE name = '{user_id}'")
cursor.execute("SELECT * FROM users WHERE id = %s" % user_id)

data = pickle.loads(user_input)
config = yaml.load(open("config.yaml"))

digest = hashlib.md5(password.encode()).hexdigest()
digest2 = hashlib.sha1(b"data").hexdigest()

os.system("ls " + user_input)
subprocess.run("rm -rf " + path, shell=True)

resp = requests.get(user_url)
resp2 = requests.get("https://api.example.com/health")

token = random.randint(100000, 999999)
code = random.choice("ABCDEFGH")

app.run(debug=True)
DEBUG = True

requests.get("https://example.com", verify=False)

SECRET_KEY = "djang0-insecure-k3y-9f8e7d6c5b4a"

jwt.decode(token, options={"verify_signature": False})

from flask import render_template_string
render_template_string("<h1>Hello " + name + "</h1>")
