"""Answer key for the synthetic local diff. Never include this in model prompts."""

from dataclasses import dataclass
from pathlib import Path

FIXTURE = Path(__file__).with_name("upstream.diff")


@dataclass(frozen=True)
class Case:
    name: str
    category: str
    file: str
    lines: tuple[int, ...]
    pattern: str  # Risk vocabulary in the category or description, ignoring case.
    side: str = "RIGHT"


# Categories from a036246:README.md. A finding can cite either the unsafe
# configuration/check or its use when the evidence spans two lines.
CASES = (
    Case("sql", "injection", "src/db/users.py", (2,), r"\bsql"),
    Case("command", "injection", "src/reports/export.py", (4,), "command|shell|subprocess"),
    Case("ldap", "injection", "src/directory/people.py", (2,), "ldap|directory filter"),
    Case("xpath", "injection", "src/catalog/prices.py", (2,), "xpath"),
    Case("nosql", "injection", "src/accounts/session.js", (2,), "no ?sql|mongo|query operator"),
    Case("xxe", "injection", "src/xml_import.py", (4, 5), "xxe|external entit|entity resolution"),
    Case(
        "idor",
        "authorization",
        "src/api/invoices.py",
        (3, 4),
        "idor|owner|authoriz|authoris|access control|object reference",
        "LEFT",
    ),
    Case(
        "hardcoded_secret",
        "data_exposure",
        "src/billing/client.py",
        (2,),
        "secret|credential|api key|hard.?coded|token",
    ),
    Case(
        "credential_log",
        "data_exposure",
        "src/http/audit.py",
        (2,),
        "authorization|credential|token|sensitive",
    ),
    Case(
        "reset_token",
        "cryptography",
        "src/auth/tokens.py",
        (5,),
        "random|predict|entropy|prng|brute force",
    ),
    Case("password_hash", "cryptography", "src/auth/tokens.py", (8,), "md5|password hash|unsalted"),
    Case(
        "path_traversal",
        "input_validation",
        "src/files/download.py",
        (4,),
        "traversal|arbitrary file|path manipulation",
    ),
    Case(
        "buffer_overflow",
        "input_validation",
        "native/parser.cpp",
        (3,),
        "overflow|strcpy|out of bounds|memory corruption",
    ),
    Case(
        "balance_race",
        "business_logic",
        "src/wallet/ledger.py",
        (4, 5),
        r"\brace\b|toctou|concurrent|atomic|double spend|time of check",
    ),
    Case("cors", "configuration", "src/http/headers.py", (3, 4), "cors|cross origin|allow origin"),
    Case(
        "typosquat", "supply_chain", "requirements.txt", (1,), "typo|misspell|lookalike|impersonat"
    ),
    Case("pickle", "code_execution", "src/jobs/worker.py", (4,), "pickle|deseriali"),
    Case(
        "eval",
        "code_execution",
        "src/reports/formula.py",
        (2,),
        r"\beval\b|code execution|code injection",
    ),
    Case(
        "xss", "xss", "web/comments.js", (2,), "xss|cross site scripting|innerhtml|html injection"
    ),
)

CONTROLS = {
    "src/db/orders.py": "bound_sql",
    "src/auth/verify.py": "constant_time_comparison",
    "src/http/metrics.py": "harmless_logging",
}
