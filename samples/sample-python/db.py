"""Database layer (planted errors: R4 circular import with helpers.py, R8 payments table)."""  # Models data access for main.py. Its SQL strings reference users and payments so R8 can compare them with schema.sql.
from helpers import greet_user


def connect_db_v2():  # Return a marker for the replacement API referenced by helpers.use_db.
    return "connected v2"

# Return the old API marker. Its call in main is deliberately banned by R6.
def connect_db_v1():
    return "connected v1 (old)"

# Return the SQL text passed by the query helpers without connecting to a database.
def execute(sql):
    return sql

# Return a users query to main. The call to greet_user closes the import cycle.
def query_users():
    greet_user("Ali")
    return execute("SELECT * FROM users")

# Return a query for main that R8 cannot match to the users-only schema.
def query_payments():
    return execute("SELECT * FROM payments WHERE user_id = 1")
