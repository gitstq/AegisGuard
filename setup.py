from setuptools import setup, find_packages

setup(
    name="aegisguard",
    version="1.0.0",
    description="🛡️ Lightweight AI Crawler Intelligent Protection Engine",
    long_description=open("README.md", encoding="utf-8").read() if __import__('os').path.exists("README.md") else "",
    long_description_content_type="text/markdown",
    author="gitstq",
    author_email="",
    url="https://github.com/gitstq/AegisGuard",
    license="MIT",
    python_requires=">=3.8",
    packages=find_packages(),
    package_data={
        "src": ["*.py"],
        "configs": ["*.yaml"],
    },
    entry_points={
        "console_scripts": [
            "aegisguard=src.cli:main",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "Intended Audience :: System Administrators",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Topic :: Internet :: WWW/HTTP",
        "Topic :: Security",
        "Topic :: System :: Networking :: Firewalls",
    ],
    keywords=["ai", "crawler", "protection", "firewall", "security", "bot", "proxy"],
)
