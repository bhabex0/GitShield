"""GitShield setup script."""
import re
from pathlib import Path

from setuptools import setup, find_packages


def _get_version() -> str:
    """Read the version from src/__init__.py (single source of truth)."""
    try:
        text = Path("src/__init__.py").read_text(encoding="utf-8")
        match = re.search(r'__version__\s*=\s*"([^"]+)"', text)
        if match:
            return match.group(1)
    except OSError:
        pass
    return "0.2.0"


with open("requirements.txt") as f:
    requirements = f.read().strip().splitlines()

setup(
    name="gitshield",
    version=_get_version(),
    description="GitShield - GitHub Data Leakage Monitoring Tool",
    long_description=open("README.md").read() if __import__("os").path.exists("README.md") else "",
    author="GitShield Team",
    author_email="security@company.example",
    url="https://github.com/bhabex0/GitShield",
    packages=find_packages(where=".", include=["src", "src.*", "sql", "sql.*"]),
    package_dir={"": "."},
    package_data={
        "src": ["config.example.yaml"],
        "src.dashboard": ["static/*", "templates/*"],
        "sql": ["schema.sql"],
    },
    include_package_data=True,
    python_requires=">=3.11",
    install_requires=requirements,
    entry_points={
        "console_scripts": [
            "gitshield=src.cli:main",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Information Technology",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3.11",
        "Topic :: Security",
    ],
)