"""Helpers (planted errors: R4 circular import with db.py, R5 dead function)."""  # Defines greet_user, use_db and an unused helper. Its db import closes a cycle tested by R4.
from db import connect_db_v2


def greet_user(name):  # Return a greeting for one name. main supplies an extra argument for R2.
    return f"Hello, {name}"

# Return a constant with no project callers, providing the R5 test case.
def dead_function():
    return "nobody calls me"

# Return the replacement API marker to main and keep the db import live.
def use_db():
    return connect_db_v2()
