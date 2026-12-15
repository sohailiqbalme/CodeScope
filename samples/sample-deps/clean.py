"""Clean file: no planted errors. Its function is called from app.py."""  # Provides format_greeting to app.py as a clean control for dependency scans.

# Return a greeting for the name supplied by app.py. This control should stay free of findings.
def format_greeting(name):
    return f"Hello, {name}"
