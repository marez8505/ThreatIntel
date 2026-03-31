"""
ThreatIntel: Threat Intelligence Aggregator and IOC Enrichment Platform
Author: Edward Marez
License: MIT
"""

from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

with open("requirements.txt", "r", encoding="utf-8") as fh:
    requirements = [line.strip() for line in fh if line.strip() and not line.startswith("#")]

setup(
    name="threatintel",
    version="1.0.0",
    author="Edward Marez",
    author_email="edward.marez@example.com",
    description="Threat intelligence aggregator and IOC enrichment platform",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/edwardmarez/threatintel",
    packages=find_packages(),
    classifiers=[
        "Development Status :: 4 - Beta",
        "Environment :: Console",
        "Intended Audience :: Information Technology",
        "Intended Audience :: Developers",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Topic :: Security",
        "Topic :: Internet",
    ],
    python_requires=">=3.8",
    install_requires=requirements,
    entry_points={
        "console_scripts": [
            "threatintel=threatintel.main:main",
        ],
    },
    include_package_data=True,
    zip_safe=False,
)
