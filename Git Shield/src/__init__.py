"""GitShield package.

Single source of truth for the product version. Everything else
(pyproject.toml, setup.py, the FastAPI app, helm appVersion, the k8s
manifests) must stay in sync with this value - the 2026-12-26 audit found
three conflicting versions (0.2.0 / 1.0.0 / 1.1.0) spread across ten
declarations.
"""

__version__ = "0.2.0"
