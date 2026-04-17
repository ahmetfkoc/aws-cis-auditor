from setuptools import setup, find_packages

setup(
    name="aws-cis-auditor",
    version="1.0.0",
    description="AWS CIS Benchmark Security Posture Audit Tool",
    author="Security Engineer",
    packages=find_packages(),
    install_requires=[
        "boto3>=1.34.0",
        "botocore>=1.34.0",
        "rich>=13.7.0",
        "click>=8.1.7",
        "jinja2>=3.1.3",
    ],
    entry_points={
        "console_scripts": [
            "aws-cis-audit=aws_auditor.cli:main",
        ],
    },
    python_requires=">=3.10",
)
