# Marks the Python package so the CLI, API and tests can import the same analysis modules.
"""CodeScope package."""
from .models import Finding

__version__ = "0.1.0"
__all__ = ["Finding", "__version__"]
