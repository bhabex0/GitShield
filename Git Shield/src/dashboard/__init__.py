"""Dashboard package."""
from .auth import Role, require_admin, require_analyst, require_viewer

__all__ = ["Role", "require_admin", "require_analyst", "require_viewer"]
