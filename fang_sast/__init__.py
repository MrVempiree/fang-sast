"""fang-sast — a zero-dependency static security scanner (SAST-lite).

Scans Python and JavaScript/TypeScript source trees for common security
flaws: hardcoded secrets, SQL injection, XSS sinks, unsafe
deserialization, weak crypto, command injection, SSRF-prone fetches,
insecure randomness and debug mode left on. Standard library only.
"""

__version__ = "0.1.0"
__author__ = "Lavish Gangwar"

from .scanner import Finding, ScanResult, scan_file, scan_path

__all__ = ["__version__", "Finding", "ScanResult", "scan_file", "scan_path"]
