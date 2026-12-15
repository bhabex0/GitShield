"""GitShield setup script."""
from setuptools import setup, find_packages

with open("requirements.txt") as f:
    requirements = f.read().strip().splitlines()

setup(
    name="gitshield",
    version="1.1.0",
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