"""Helpers (planted errors: R4 circular import with db.py, R5 dead function)."""
from db import connect_db_v2


def greet_user(name):
    return f"Hello, {name}"


def dead_function():
    return "nobody calls me"


def use_db():
    return connect_db_v2()
