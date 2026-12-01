"""Database layer (planted errors: R4 circular import with helpers.py, R8 payments table)."""
from helpers import greet_user


def connect_db_v2():
    return "connected v2"


def connect_db_v1():
    return "connected v1 (old)"


def execute(sql):
    return sql


def query_users():
    greet_user("Ali")
    return execute("SELECT * FROM users")


def query_payments():
    return execute("SELECT * FROM payments WHERE user_id = 1")
