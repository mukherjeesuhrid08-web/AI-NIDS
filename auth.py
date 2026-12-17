"""auth.py - login helpers: password hashing and the login_required decorator."""
from functools import wraps
from flask import session, redirect, url_for
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
import database


def create_user(username, password):
    return database.execute(
        "INSERT INTO Users (username, password_hash, created_at) VALUES (?, ?, ?)",
        (username, generate_password_hash(password), datetime.now().isoformat(timespec="seconds")),
    )


def verify_user(username, password):
    user = database.query("SELECT * FROM Users WHERE username = ?", (username,), one=True)
    if user and check_password_hash(user["password_hash"], password):
        return user
    return None


def no_users_yet():
    return database.query("SELECT COUNT(*) AS n FROM Users", one=True)["n"] == 0


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if "user" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapper
