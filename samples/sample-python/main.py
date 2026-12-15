"""Sample Python project entry point (planted errors: R1, R2, R6, R7, B5, B6, F401)."""  # Supplies deliberate call, config and control-flow errors for rules, plus an unused import for the Ruff fix demonstration.
import json
import os  # planted: unused import, Ruff-fixable (F401)

from clean import add, shout
from db import connect_db_v1, query_payments, query_users
from helpers import greet_user, use_db
from utils import classify_score

config = json.load(open("config.json"))

# Group planted call, key and division errors for the entry point. Analyze this function without executing it.
def main():
    user = greet_user("Sara", 30)  # R2: greet_user takes 1 argument, called with 2
    result = undefined_function()  # R1: defined nowhere in the project
    conn = connect_db_v1()  # R6: banned old function, use connect_db_v2
    score = classify_score(85)
    total = add(2, 3)
    print(shout("hi"))
    print(config["api_key"])
    print(config["missing_key"])  # R7: key not in config.json
    rows = query_payments()
    users = query_users()
    db_status = use_db()
    value = 10 / 0  # B6: division by zero
    print(early_return())
    return user, result, conn, score, total, rows, users, db_status, value

# Return before the print call so main can demonstrate an unreachable statement.
def early_return():
    return 42
    print("this line never runs")  # B5: unreachable code after return


if __name__ == "__main__":
    main()
