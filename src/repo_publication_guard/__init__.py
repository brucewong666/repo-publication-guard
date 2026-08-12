"""Public API for repo-publication-guard."""

from .scanner import Report, scan_repository

__all__ = ["Report", "scan_repository"]
__version__ = "0.1.0"
