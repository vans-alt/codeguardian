"""Default titles, OWASP mapping and fixes, used when no LLM is configured."""
from __future__ import annotations

CWE_INFO: dict[str, dict[str, str]] = {
    "CWE-89": {"owasp": "A03:2021 Injection",
               "fix": "Use parameterised queries, e.g. cursor.execute(\"SELECT ... WHERE name = ?\", (name,))."},
    "CWE-78": {"owasp": "A03:2021 Injection",
               "fix": "Pass arguments as a list with shell=False and validate the input against an allow-list."},
    "CWE-94": {"owasp": "A03:2021 Injection",
               "fix": "Never evaluate user-controlled text; use ast.literal_eval or an explicit parser."},
    "CWE-95": {"owasp": "A03:2021 Injection",
               "fix": "Never evaluate user-controlled text; use ast.literal_eval or an explicit parser."},
    "CWE-798": {"owasp": "A07:2021 Identification and Authentication Failures",
                "fix": "Remove the secret from source, rotate it, and load it from Azure Key Vault or an environment variable."},
    "CWE-259": {"owasp": "A07:2021 Identification and Authentication Failures",
                "fix": "Remove the password from source, rotate it, and load it from Azure Key Vault."},
    "CWE-502": {"owasp": "A08:2021 Software and Data Integrity Failures",
                "fix": "Do not deserialise untrusted data with pickle or yaml.Loader; use JSON or yaml.safe_load."},
    "CWE-327": {"owasp": "A02:2021 Cryptographic Failures",
                "fix": "Use a modern algorithm: hashlib.sha256 for integrity, bcrypt/argon2/scrypt for passwords."},
    "CWE-328": {"owasp": "A02:2021 Cryptographic Failures",
                "fix": "Use a modern algorithm: hashlib.sha256 for integrity, bcrypt/argon2/scrypt for passwords."},
    "CWE-295": {"owasp": "A02:2021 Cryptographic Failures",
                "fix": "Keep TLS certificate verification on (verify=True)."},
    "CWE-1104": {"owasp": "A06:2021 Vulnerable and Outdated Components",
                 "fix": "Upgrade the package to a fixed version and pin it."},
    "CWE-937": {"owasp": "A06:2021 Vulnerable and Outdated Components",
                "fix": "Upgrade the package to a fixed version and pin it."},
    "CWE-400": {"owasp": "", "fix": "Close the resource with a context manager (with ... as ...)."},
    "CWE-772": {"owasp": "", "fix": "Close the resource with a context manager (with ... as ...)."},
    "CWE-476": {"owasp": "", "fix": "Check for None before dereferencing, or use a default value."},
    "CWE-369": {"owasp": "", "fix": "Guard against an empty collection before dividing."},
    "CWE-193": {"owasp": "", "fix": "Check loop bounds; range(start, len(items)) already excludes the last index + 1."},
    "CWE-703": {"owasp": "", "fix": "Catch specific exceptions and log or re-raise them."},
    "CWE-22": {"owasp": "A01:2021 Broken Access Control",
               "fix": "Resolve the path and check that it stays inside the allowed base directory."},
    "CWE-79": {"owasp": "A03:2021 Injection",
               "fix": "Escape output with the template engine's autoescaping; never build HTML from raw input."},
}

CATEGORY_FIX = {
    "vulnerability": "Validate and sanitise untrusted input and follow the referenced secure-coding guidance.",
    "bug": "Fix the logic so the failure case is handled explicitly and add a unit test for it.",
    "error": "Fix the error so the code runs; add a test that covers this path.",
    "code_smell": "Refactor for readability: smaller functions, fewer parameters, remove unused code.",
}


def owasp_for(cwe: str | None) -> str | None:
    if cwe and cwe in CWE_INFO and CWE_INFO[cwe]["owasp"]:
        return CWE_INFO[cwe]["owasp"]
    return None


def fix_for(cwe: str | None, category: str) -> str:
    if cwe and cwe in CWE_INFO:
        return CWE_INFO[cwe]["fix"]
    return CATEGORY_FIX.get(category, CATEGORY_FIX["bug"])
