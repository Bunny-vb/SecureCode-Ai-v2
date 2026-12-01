import hashlib
import os
import pickle
import sqlite3
import subprocess
import requests
from flask import Flask, request

app = Flask(__name__)
DB_PASSWORD = "SuperSecretPassword123!"

def get_user(username):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE name='" + username + "'"
    cursor.execute(query)
    return cursor.fetchall()

def hash_password_weak(password):
    return hashlib.md5(password.encode()).hexdigest()

def run_backup(folder):
    subprocess.run("tar -czf backup.tar.gz " + folder, shell=True)

def load_profile(raw_bytes):
    return pickle.loads(raw_bytes)

def fetch_external(url):
    return requests.get(url, verify=False)

if __name__ == "__main__":
    app.run(debug=True)
