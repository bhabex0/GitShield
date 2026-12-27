"""Backward-compatible entry point for the production GitShield CLI."""
from src.cli import build_parser, main

__all__ = ["build_parser", "main"]


if __name__ == "__main__":
    raise SystemExit(main())
