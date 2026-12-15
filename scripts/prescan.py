#!/usr/bin/env python3
"""
prescan.py v1.1.0 (Python 3 stdlib port of prescan.mjs)
Static, read-only pre-scan for the vibe-coding-security-review skill.

Guarantees by design:
 - reads files only: never executes repo code, scripts, package managers or builds
 - never runs git (reads .git/HEAD, refs and index as plain files)
 - no network access, no dependencies (Python 3.8+ stdlib only)
 - never follows symlinks
 - never prints secret values: only type, file, line, length
 - never writes inside the scanned folder (--json refuses such a path)

Output = SIGNALS to verify, not verdicts. A quiet result proves nothing.
"""
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import sys

VERSION = "1.1.0"

HELP = f"""prescan.py {VERSION} - static read-only pre-scan

Usage:
  python3 prescan.py <folder> [options]

Options:
  --json <file>         write the full machine-readable inventory (path must be OUTSIDE <folder> and must not exist)
  --baseline <file>     compare with an earlier --json inventory (changed/added/removed files + direct dependents)
  --max-files <n>       default 20000; if exceeded the scan is marked TRUNCATED (no coverage claims possible)
  --max-file-bytes <n>  content-scan size cap per file, default 1048576 (bigger files are hashed only)
  --exclude <dirname>   extra directory name to skip (repeatable)
  --include-dir <name>  scan a directory that is skipped by default, e.g. build or dist (repeatable)
  --env-keys            also read REAL .env files to list key NAMES (values are never kept or printed); off by default
  -h, --help            this text

Sensitive files are recognised by NAME and PATH only (a heuristic, not a guarantee: an unusually named data export can be missed). Sensitive files (real .env, key/credential files, database dumps and backups, files under uploads/backups/dumps
folders) are NEVER read or hashed by default: only path and size are recorded. They are not in the fingerprint,
so a change inside them is not detected. Treat the folder as unaudited for those files.

Examples (PowerShell):
  python .\\scripts\\prescan.py C:\\work\\app-copy
  python .\\scripts\\prescan.py C:\\work\\app-copy --json C:\\work\\audit\\inventory.json
  python .\\scripts\\prescan.py C:\\work\\app-copy --baseline C:\\work\\audit\\inventory.json
"""

DEFAULT_IGNORE = {
    ".git", "node_modules", ".next", ".nuxt", ".svelte-kit", ".turbo", ".vercel", ".output", ".cache",
    ".parcel-cache", ".astro", ".wrangler", "dist", "build", "out", "coverage", ".venv", "venv",
    "__pycache__", ".pytest_cache", ".mypy_cache", ".tox", "target", ".gradle", ".idea", ".vscode", ".security-audit",
}
LOCKFILES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock",
    "Pipfile.lock", "poetry.lock", "uv.lock", "Cargo.lock", "composer.lock", "Gemfile.lock", "go.sum",
}
CODE_EXT = {
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte", ".astro",
    ".py", ".rb", ".go", ".php", ".java", ".kt", ".cs", ".rs", ".swift", ".sh", ".bash", ".ps1", ".bat", ".cmd",
}
MARKUP_EXT = {".html", ".htm", ".css", ".scss", ".sass", ".less", ".xml", ".svg"}
CONFIG_EXT = {
    ".json", ".jsonc", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".rules", ".tf",
    ".tfvars", ".prisma", ".graphql", ".gql", ".properties", ".gradle",
}
DOC_EXT = {".md", ".mdx", ".txt"}
SCAN_NAMES = {
    "Makefile", "Procfile", ".gitignore", ".npmrc", ".yarnrc", ".yarnrc.yml", ".nvmrc",
    ".dockerignore", ".htaccess", "Caddyfile", ".cursorrules",
}
JS_FAMILY = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte", ".astro"}
REVIEWABLE = {"code", "config", "sql", "markup", "ci", "infra", "manifest", "env"}

MANIFEST_NAMES = {"package.json", "pyproject.toml", "Pipfile", "go.mod", "Cargo.toml", "composer.json", "Gemfile"}
AGENT_CONFIG = [
    re.compile(r"^\.mcp\.json$"),
    re.compile(r"^mcp\.json$"),
    re.compile(r"(^|/)\.cursor/(mcp\.json|rules/)"),
    re.compile(r"(^|/)\.vscode/mcp\.json$"),
    re.compile(r"^claude_desktop_config\.json$"),
    re.compile(r"^\.claude/"),
    re.compile(r"(^|/)CLAUDE\.md$"),
    re.compile(r"(^|/)AGENTS\.md$"),
    re.compile(r"^\.cursorrules$"),
    re.compile(r"^\.github/copilot-instructions\.md$"),
    re.compile(r"^\.windsurf/"),
    re.compile(r"^\.continue/"),
]
NS_HOSTS = {"www.w3.org", "schema.org", "json-schema.org", "localhost", "example.com", "www.example.com"}


def fail(msg: str) -> None:
    print(f"prescan: {msg}", file=sys.stderr)
    sys.exit(2)


def parse_args(argv):
    a = {
        "root": None,
        "json_out": None,
        "baseline": None,
        "max_files": 20000,
        "max_file_bytes": 1048576,
        "env_keys": False,
        "exclude": [],
        "include": [],
        "help": False,
    }
    i = 1
    while i < len(argv):
        t = argv[i]
        if t in ("-h", "--help"):
            a["help"] = True
        elif t == "--json":
            i += 1
            if i >= len(argv):
                fail("--json needs a value")
            a["json_out"] = argv[i]
        elif t == "--baseline":
            i += 1
            if i >= len(argv):
                fail("--baseline needs a value")
            a["baseline"] = argv[i]
        elif t == "--max-files":
            i += 1
            if i >= len(argv):
                fail("--max-files needs a value")
            try:
                a["max_files"] = int(argv[i])
            except ValueError:
                fail("--max-files must be a positive number")
        elif t == "--max-file-bytes":
            i += 1
            if i >= len(argv):
                fail("--max-file-bytes needs a value")
            try:
                a["max_file_bytes"] = int(argv[i])
            except ValueError:
                fail("--max-file-bytes must be >= 1024")
        elif t == "--env-keys":
            a["env_keys"] = True
        elif t == "--exclude":
            i += 1
            if i >= len(argv):
                fail("--exclude needs a value")
            a["exclude"].append(argv[i])
        elif t == "--include-dir":
            i += 1
            if i >= len(argv):
                fail("--include-dir needs a value")
            a["include"].append(argv[i])
        elif t.startswith("-"):
            fail(f"unknown option {t}")
        elif not a["root"]:
            a["root"] = t
        else:
            fail(f"unexpected argument {t}")
        i += 1
    if a["max_files"] < 1:
        fail("--max-files must be a positive number")
    if a["max_file_bytes"] < 1024:
        fail("--max-file-bytes must be >= 1024")
    return a


def safe_out_path(p: str, root: str) -> str:
    abs_p = os.path.abspath(p)
    parent_dir = os.path.dirname(abs_p)
    if not os.path.isdir(parent_dir):
        fail(f"output folder does not exist: {parent_dir}")
    parent = os.path.realpath(parent_dir)
    real = os.path.join(parent, os.path.basename(abs_p))
    try:
        rel = os.path.relpath(real, root)
    except ValueError:
        rel = None  # Windows: different drive, so the path is certainly outside the folder
    if rel is not None and (rel == "." or (not rel.startswith("..") and not os.path.isabs(rel))):
        fail("refusing to write inside the audited folder. Choose an output path outside it.")
    if os.path.exists(real):
        fail(f"output file already exists: {real}")
    return real


def walk(root: str, ignore: set, max_files: int):
    st = {"files": [], "excluded": {}, "symlinks": [], "special": [], "unreadable": [], "truncated": False}
    stack = [""]
    while stack:
        rel = stack.pop()
        target = os.path.join(root, rel) if rel else root
        try:
            entries = sorted(os.scandir(target), key=lambda e: e.name)
        except OSError as e:
            st["unreadable"].append({"path": rel or ".", "error": getattr(e, "strerror", "ERR")})
            continue
        for ent in entries:
            p = f"{rel}/{ent.name}" if rel else ent.name
            try:
                if ent.is_symlink():
                    st["symlinks"].append(p)
                    continue
                if ent.is_dir(follow_symlinks=False):
                    if ent.name in ignore:
                        st["excluded"][ent.name] = st["excluded"].get(ent.name, 0) + 1
                    else:
                        stack.append(p)
                    continue
                if not ent.is_file(follow_symlinks=False):
                    st["special"].append(p)
                    continue
            except OSError:
                st["unreadable"].append({"path": p, "error": "ERR"})
                continue
            if len(st["files"]) >= max_files:
                st["truncated"] = True
                continue
            st["files"].append(p)
    st["files"].sort()
    return st


def ext(p: str) -> str:
    return PurePosixPath(p).suffix.lower()


def base(p: str) -> str:
    return PurePosixPath(p).name


def kind_of(p: str) -> str:
    b, e = base(p), ext(p)
    if re.match(r"^\.env(\..+)?$", b) or e == ".env":
        return "env"
    if b in LOCKFILES:
        return "lockfile"
    if b in MANIFEST_NAMES or re.match(r"^requirements.*\.txt$", b):
        return "manifest"
    if re.match(r"^\.github/workflows/.+\.ya?ml$", p) or re.match(
        r"^(\.gitlab-ci\.yml|azure-pipelines\.yml|bitbucket-pipelines\.yml|\.circleci/config\.yml)$", p
    ):
        return "ci"
    if re.match(r"^(Dockerfile|docker-compose|compose)", b, re.I) or b.startswith("Dockerfile"):
        return "infra"
    if e == ".sql":
        return "sql"
    if e in CODE_EXT:
        return "code"
    if e in CONFIG_EXT:
        return "config"
    if e in MARKUP_EXT:
        return "markup"
    if e in DOC_EXT:
        return "doc"
    return "other"


def is_scannable_name(p: str, kind: str) -> bool:
    return kind != "other" or base(p) in SCAN_NAMES


def sha_bytes(buf: bytes) -> str:
    return hashlib.sha256(buf).hexdigest()


def hash_stream(abs_path: str) -> str:
    h = hashlib.sha256()
    with open(abs_path, "rb") as f:
        while True:
            chunk = f.read(1 << 16)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def looks_binary(buf: bytes) -> bool:
    return b"\x00" in buf[:8000]


SENSITIVE_FILE = re.compile(
    r"(^|/)(id_rsa|id_dsa|id_ecdsa|id_ed25519|credentials\.json|service[-_]?account[^/]*\.json|\.npmrc|\.pypirc|\.netrc)$"
    r"|\.(pem|key|p12|pfx|jks|keystore|sqlite3?|db|mdb|dump|bak|bson)$"
    r"|(dump|backup|snapshot)[^/]*\.(sql|json|csv|gz|zip|tar)$",
    re.I,
)
SENSITIVE_DIR = re.compile(r"(^|/)(uploads?|backups?|dumps?|customer[-_ ]?data|exports?)/", re.I)
SQL_SCHEMA_OK = re.compile(
    r"(^|/)(migrations?|migrate|schema|prisma|supabase|drizzle|db/(schema|migrate))(/|$)"
    r"|(^|/)(schema|init|seed|migration)[^/]*\.sql$"
    r"|^\d{3,}[_-].*\.sql$|/\d{3,}[_-][^/]*\.sql$|/\d{8,}[^/]*\.sql$",
    re.I,
)
EXAMPLE_ENV_RE = re.compile(r"(?:example|sample|template|dist)", re.I)


def is_sensitive(rel: str, kind: str) -> bool:
    if kind == "env" and not EXAMPLE_ENV_RE.search(base(rel)):
        return True
    if kind == "sql" and not SQL_SCHEMA_OK.search(rel):
        return True
    return bool(SENSITIVE_FILE.search(rel) or SENSITIVE_DIR.search(rel))


def load_by_category(records):
    out = {}
    for r in records:
        p = r["path"]
        if re.search(r"(^|/)(vendor|third_party|thirdparty|node_modules|graphify-out)/", p, re.I) or re.search(
            r"\.min\.(js|css)$", p, re.I
        ):
            cat = "vendor_or_generated"
        elif r["kind"] == "doc":
            cat = "docs"
        elif re.search(r"(^|/)(tests?|__tests__|spec)/", p, re.I):
            cat = "tests"
        elif re.search(r"(^|/)data/", p, re.I):
            cat = "data_files"
        else:
            cat = "code_and_config"
        c = out.setdefault(cat, {"files": 0, "bytes": 0, "index": 0})
        c["files"] += 1
        c["bytes"] += r["size"]
        c["index"] += round(r["size"] / 4)
    return out


def process_file(root: str, rel: str, max_bytes: int, env_keys: bool):
    abs_path = os.path.join(root, rel)
    rec = {"path": rel, "kind": kind_of(rel), "size": 0, "sha256": None, "scanned": False, "reason": None}
    try:
        st = os.stat(abs_path, follow_symlinks=False)
        rec["size"] = st.st_size
        if is_sensitive(rel, rec["kind"]):
            is_real_env = rec["kind"] == "env" and not EXAMPLE_ENV_RE.search(base(rel))
            rec["sensitive"] = True
            if not (is_real_env and env_keys) or st.st_size > 262144:
                rec["reason"] = "sensitive_not_read"
                return rec, None
            rec["reason"] = "sensitive_env_keys_only"
            with open(abs_path, "r", encoding="utf-8", errors="replace") as f:
                text = f.read()
            return rec, text
        is_lock = rec["kind"] == "lockfile"
        cap = 64 * 1024 * 1024 if is_lock else max_bytes
        if st.st_size > cap:
            rec["sha256"] = hash_stream(abs_path)
            rec["reason"] = "too_large"
            return rec, None
        with open(abs_path, "rb") as f:
            buf = f.read()
        rec["sha256"] = sha_bytes(buf)
        if looks_binary(buf):
            rec["reason"] = "binary"
            return rec, None
        if not is_lock and not is_scannable_name(rel, rec["kind"]):
            rec["reason"] = "not_scanned_type"
            return rec, None
        rec["scanned"] = True
        text = buf.decode("utf-8", errors="replace")
        if text.startswith("\ufeff"):
            text = text[1:]
        return rec, text
    except OSError:
        rec["reason"] = "unreadable"
        return rec, None


def read_ref(g: str, ref: str):
    if not re.match(r"^refs/[\w./-]+$", ref) or ".." in ref:
        return None
    ref_path = os.path.join(g, ref)
    try:
        with open(ref_path, "r", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        pass
    try:
        with open(os.path.join(g, "packed-refs"), "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line[0] in ("#", "^"):
                    continue
                parts = line.split(" ", 1)
                if len(parts) == 2 and parts[1] == ref:
                    return parts[0]
    except OSError:
        pass
    return None


def read_git(root: str):
    g = os.path.join(root, ".git")
    if not os.path.lexists(g):
        return {"present": False}
    if not os.path.isdir(g):
        return {"present": True, "note": ".git is a file (worktree or submodule); not read"}
    info = {
        "present": True,
        "branch": None,
        "commit": None,
        "detached": False,
        "shallow": os.path.exists(os.path.join(g, "shallow")),
        "note": "read from .git files without running git; whether the working tree is clean or dirty is NOT determined",
    }
    try:
        with open(os.path.join(g, "HEAD"), "r", encoding="utf-8") as f:
            head = f.read().strip()
        m = re.match(r"^ref:\s*(\S+)$", head)
        if m:
            info["branch"] = re.sub(r"^refs/heads/", "", m.group(1))
            info["commit"] = read_ref(g, m.group(1))
        elif re.match(r"^[0-9a-f]{40,64}$", head, re.I):
            info["detached"] = True
            info["commit"] = head
    except OSError:
        info["note"] += "; HEAD unreadable"
    return info


def read_index(root: str):
    p = os.path.join(root, ".git", "index")
    try:
        if os.path.getsize(p) > 64 * 1024 * 1024:
            return None
        with open(p, "rb") as f:
            return f.read()
    except OSError:
        return None


def gitignore_rules(root: str):
    p = os.path.join(root, ".gitignore")
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            return [l.strip() for l in f if l.strip() and not l.strip().startswith("#")]
    except OSError:
        return None


def glob_to_re(glob_str: str):
    s = []
    i = 0
    n = len(glob_str)
    while i < n:
        c = glob_str[i]
        if c == "*":
            if i + 1 < n and glob_str[i + 1] == "*":
                s.append(".*")
                i += 1
                if i + 1 < n and glob_str[i + 1] == "/":
                    i += 1
            else:
                s.append("[^/]*")
        elif c == "?":
            s.append("[^/]")
        else:
            s.append(re.escape(c))
        i += 1
    return re.compile("^" + "".join(s) + "$")


def is_ignored_by_rules(rules, rel: str):
    if rules is None:
        return None
    ignored = False
    for r in rules:
        neg = r.startswith("!")
        if neg:
            r = r[1:]
        anchored = r.startswith("/")
        r = r.lstrip("/").rstrip("/")
        rx = glob_to_re(r)
        target = rel if (anchored or "/" in r) else base(rel)
        if rx.search(target):
            ignored = not neg
    return ignored


CK = ("code", "markup")
SIGNALS = [
    ("eval_dynamic_code", "web-input", "medium", re.compile(r"\beval\s*\(|\bnew\s+Function\s*\("), CK),
    ("html_injection_sink", "web-input", "medium", re.compile(r"dangerouslySetInnerHTML|\bv-html\b|\.innerHTML\s*=|\binsertAdjacentHTML\s*\(|\{@html\s"), CK),
    ("shell_execution", "web-input", "medium", re.compile(r"\bchild_process\b|\bexecSync\s*\(|\bspawnSync\s*\(|\bsubprocess\.(?:run|Popen|call|check_output)\b|\bos\.system\s*\("), ("code",)),
    ("sql_string_building", "web-input", "low", re.compile(r"\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^;\n]{0,100}(?:\$\{|['\"`]\s*\+\s*[A-Za-z_]|\.format\()|\bf['\"][^'\"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^'\"]*\{", re.I), ("code",)),
    ("cors_wildcard", "web-input", "medium", re.compile(r"Access-Control-Allow-Origin['\"]?\s*[:,=]\s*['\"]?\*|\borigin\s*:\s*['\"`]\*['\"`]|\bcors\(\s*\)", re.I), ("code", "config", "infra")),
    ("unsafe_deserialization", "web-input", "medium", re.compile(r"\bpickle\.loads?\s*\(|\byaml\.load\s*\((?![^)]*SafeLoader)|\bunserialize\s*\("), ("code",)),
    ("ssrf_candidate", "web-input", "low", re.compile(r"\b(?:fetch|axios\.(?:get|post|request)|got|urlopen|requests\.(?:get|post))\(\s*(?:req|request|body|params|query|input|userUrl|url)\b"), ("code",)),
    ("mass_assignment_candidate", "identity-access", "low", re.compile(r"(?:\.\.\.|:\s*)(?:req\.body|request\.body)\b|\.(?:create|update|insert|upsert)\(\s*(?:req\.body|body)\b"), ("code",)),
    ("privileged_db_key_mention", "identity-access", "medium", re.compile(r"service_role|SUPABASE_SERVICE_ROLE|serviceRoleKey|SERVICE_ROLE_KEY", re.I), ("code", "config", "markup")),
    ("rls_disabled_statement", "identity-access", "high", re.compile(r"\bdisable\s+row\s+level\s+security\b", re.I), ("sql",)),
    ("open_database_rules", "identity-access", "high", re.compile(r"\ballow\s+[a-z,\s]*(?:read|write)[a-z,\s]*:\s*if\s+true\b", re.I), ("config",)),
    ("token_in_browser_storage", "identity-access", "medium", re.compile(r"\b(?:localStorage|sessionStorage)\.setItem\(\s*['\"`][^'\"`]*(?:token|jwt|session|auth|secret)", re.I), CK),
    ("redirect_from_request", "identity-access", "low", re.compile(r"\b(?:redirect|return_?url|return_?to|callback_?url|next)\w*\s*[:=]\s*(?:req|request|ctx)\.(?:query|body|params)|searchParams\.get\(\s*['\"`](?:redirect|return_?to|returnUrl|callbackUrl|next)['\"`]\)", re.I), ("code",)),
    ("weak_cookie_flags", "identity-access", "low", re.compile(r"\bhttpOnly\s*:\s*false|\bsecure\s*:\s*false|\bsameSite\s*:\s*['\"]none['\"]", re.I), ("code",)),
    ("jwt_decode_without_verify", "identity-access", "low", re.compile(r"\bjwt[-_.]decode\s*\(|\bjwtDecode\s*\(|\balgorithms\s*:\s*\[[^\]]*['\"]none['\"]", re.I), ("code",)),
    ("math_random_for_secret", "identity-access", "low", re.compile(r"\b(?:token|secret|password|otp|nonce|session)\w*\s*=\s*[^\n;]{0,60}Math\.random\(", re.I), ("code",)),
    ("server_action_directive", "identity-access", "info", re.compile(r"^\s*['\"]use server['\"]"), ("code",)),
    ("security_bypass_marker", "identity-access", "medium", re.compile(r"\b(?:skip|bypass|disable)[_-]?(?:auth|authentication|csrf|signature|verification|validation|ssl|tls)\b|\bisAdmin\s*\|\|\s*true\b", re.I), ("code", "config")),
    ("security_todo", "identity-access", "low", re.compile(r"\b(?:TODO|FIXME|HACK|XXX)\b[^\n]{0,80}\b(?:auth|security|permission|validat|sanitiz|csrf|rate.?limit|secret|encrypt)", re.I), ("code",)),
    ("destructive_sql", "data-integrity", "medium", re.compile(r"\bDROP\s+(?:TABLE|SCHEMA|DATABASE|COLUMN)\b|\bTRUNCATE\b|\bON\s+DELETE\s+CASCADE\b|\bDELETE\s+FROM\s+\w+\s*;", re.I), ("sql", "code")),
    ("payment_provider_use", "payments", "info", re.compile(r"\b(?:stripe|paypal|przelewy24|p24|payu|paddle|lemonsqueezy|mollie|adyen|tpay|blik)\b", re.I), ("code", "config")),
    ("captcha_provider_use", "forms-abuse", "info", re.compile(r"\b(?:turnstile|recaptcha|hcaptcha|siteverify)\b|challenges\.cloudflare\.com", re.I), ("code", "markup", "config")),
    ("rate_limit_words", "forms-abuse", "info", re.compile(r"\b(?:rate.?limit|ratelimit|express-rate-limit|slowDown|throttle)\b", re.I), ("code", "config")),
    ("form_element", "forms-abuse", "info", re.compile(r"<form\b", re.I), CK),
    ("upload_or_storage_handling", "files-storage", "info", re.compile(r"\b(?:multer|formidable|busboy|multipart/form-data|createPresignedPost|getSignedUrl|createSignedUrl|createSignedUploadUrl|storage\.from\(|UploadFile)\b"), ("code",)),
    ("public_bucket_or_principal_star", "files-storage", "high", re.compile(r"\bpublic-read(?:-write)?\b|\ballUsers\b|\ballAuthenticatedUsers\b|\"Principal\"\s*:\s*\"\*\""), ("code", "config", "infra")),
    ("ai_provider_use", "ai-agents", "info", re.compile(r"\b(?:openai|anthropic|@google/generative-ai|generativelanguage\.googleapis|langchain|llamaindex|ollama|replicate|groq)\b", re.I), ("code", "config")),
    ("agent_tools_or_mcp", "ai-agents", "info", re.compile(r"\btool_choice\b|\btool_use\b|\bfunction_call\b|\bmcpServers\b|@modelcontextprotocol|\bMcpServer\b"), ("code", "config")),
    ("tracker_or_analytics", "privacy", "info", re.compile(r"googletagmanager\.com|google-analytics\.com|\bgtag\s*\(|\bfbq\s*\(|connect\.facebook\.net|hotjar\.com|clarity\.ms|segment\.(?:com|io)|mixpanel\.com|plausible\.io|posthog\.com|sentry\.io|@sentry/|vercel/analytics|fullstory\.com", re.I), ("code", "markup", "config")),
    ("google_fonts_remote", "privacy", "high", re.compile(r"fonts\.googleapis\.com|fonts\.gstatic\.com", re.I), ("code", "markup", "config")),
    ("personal_data_field_name", "privacy", "info", re.compile(r"\b(?:pesel|nip|passport|date_?of_?birth|birth_?date|phone(?:_?number)?|address|iban|card_?number|national_?id)\b", re.I), ("sql", "config")),
    ("sensitive_value_logged", "platform-ops", "low", re.compile(r"\bconsole\.(?:log|info|debug)\([^)]*(?:password|token|secret|authorization|cookie|apikey|api_key)", re.I), ("code",)),
    ("tls_verification_off", "platform-ops", "high", re.compile(r"rejectUnauthorized\s*:\s*false|\bverify\s*=\s*False\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|InsecureSkipVerify\s*:\s*true"), ("code", "config", "ci", "infra")),
    ("debug_enabled", "platform-ops", "medium", re.compile(r"\bDEBUG\s*=\s*(?:true|1)\b|\bFLASK_DEBUG\s*=\s*1|\bapp\.run\([^)]*debug\s*=\s*True|\bdebug\s*:\s*true\b", re.I), ("code", "config", "infra")),
    ("script_from_cdn_without_integrity", "platform-ops", "low", re.compile(r"<script[^>]+src=[\"']https?://(?!localhost)[^\"']+[\"'](?![^>]*integrity=)", re.I), CK),
    ("iam_wildcard", "platform-ops", "medium", re.compile(r"\"(?:Action|Resource)\"\s*:\s*\"\*\"|\bactions?\s*=\s*\[\s*\"\*\"\s*\]", re.I), ("config", "infra")),
    ("docker_unpinned_base", "platform-ops", "low", re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?[^\s:@]+(?::latest)?(?:\s+AS\s+\w+)?\s*$", re.I), ("infra",)),
    ("docker_remote_add", "supply-chain-ci", "medium", re.compile(r"^\s*ADD\s+https?://", re.I), ("infra",)),
    ("docker_secret_in_env", "secrets-config", "medium", re.compile(r"^\s*(?:ENV|ARG)\s+\w*(?:SECRET|PASSWORD|TOKEN|PRIVATE_KEY)\w*\s*=?\s*\S+", re.I), ("infra",)),
    ("compose_privileged", "platform-ops", "medium", re.compile(r"\bprivileged\s*:\s*true\b|network_mode\s*:\s*['\"]?host", re.I), ("infra",)),
    ("pipe_to_shell", "supply-chain-ci", "medium", re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"), ("ci", "infra", "code")),
    ("ci_pull_request_target", "supply-chain-ci", "medium", re.compile(r"\bpull_request_target\b"), ("ci",)),
    ("ci_write_all_permissions", "supply-chain-ci", "medium", re.compile(r"\bpermissions\s*:\s*write-all\b"), ("ci",)),
    ("ci_action_on_moving_ref", "supply-chain-ci", "medium", re.compile(r"\buses\s*:\s*[\w./-]+@(?:main|master|latest|dev)\s*$"), ("ci",)),
    ("ci_untrusted_expression", "supply-chain-ci", "low", re.compile(r"\$\{\{\s*(?:github\.(?:event\.(?:issue|pull_request|comment|review|head_commit|commits)|head_ref)|inputs\.)[^}]*\}\}"), ("ci",)),
    ("ci_secret_reference", "supply-chain-ci", "info", re.compile(r"\bsecrets\.[A-Za-z0-9_]+"), ("ci",)),
]

SECRET_PATTERNS = [
    ("private_key_block", "high", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")),
    ("aws_access_key_id", "high", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", "high", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b")),
    ("stripe_live_key", "high", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b")),
    ("stripe_test_key", "low", re.compile(r"\b(?:sk|rk)_test_[A-Za-z0-9]{16,}\b")),
    ("slack_token", "high", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google_api_key", "medium", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("anthropic_key", "high", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("openai_style_key", "medium", re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}\b")),
    ("sendgrid_key", "high", re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b")),
    ("db_url_with_password", "high", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:@/'\"]+:[^\s@/'\"]{3,}@[^\s'\"]+", re.I)),
    ("jwt_like", "low", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
]
GENERIC_CRED = re.compile(
    r"\b([A-Za-z0-9_.-]*(?:password|passwd|secret|token|api[_-]?key|apikey|private[_-]?key|client[_-]?secret)[A-Za-z0-9_.-]*)\s*[:=]\s*(['\"`])([^'\"`\s]{8,})\2",
    re.I,
)
PLACEHOLDER = re.compile(
    r"^(?:your|<|\$\{|\{\{|x{3,}|\*{3,}|change|example|placeholder|dummy|test|todo|process\.env|import\.meta|env\.|os\.environ)",
    re.I,
)
PUBLIC_PREFIX = re.compile(r"^(?:NEXT_PUBLIC_|VITE_|PUBLIC_|REACT_APP_|NUXT_PUBLIC_|EXPO_PUBLIC_|GATSBY_)")
SECRETISH = re.compile(r"(?:SECRET|PRIVATE|TOKEN|PASSWORD|SERVICE_ROLE|API_?KEY)", re.I)
AUTH_WORDS = re.compile(
    r"\b(?:auth|session|getUser|getSession|currentUser|verifyToken|verifyJwt|jwt|requireUser|requireAuth|requireAdmin|clerk|next-auth|lucia|passport|bearer|authorization|isAuthenticated)",
    re.I,
)
WEBHOOK_SIG = re.compile(
    r"constructEvent|verifyHeader|verifySignature|stripe-signature|svix|x-hub-signature|timingSafeEqual|createHmac|hmac",
    re.I,
)
HANDLER_LINE = re.compile(r"\b(app|router|server|fastify|api|hono)\.(get|post|put|patch|delete|all)\(\s*(['\"`])(\/[^'\"`]*)\3")
PY_ROUTE = re.compile(r"^\s*@(?:app|router|bp|blueprint)\.(get|post|put|patch|delete|route)\(\s*(['\"])(\/[^'\"]*)\2")
EXT_HOST = re.compile(r"(?:\bsrc\s*=|<link\b[^>]*\bhref\s*=|@import\s+(?:url\()?| url\()\s*[\"']?\s*https?://([a-z0-9.-]+\.[a-z]{2,})", re.I)


def jwt_role(tok: str):
    try:
        p = tok.split(".")[1].replace("-", "+").replace("_", "/")
        p += "=" * (-len(p) % 4)
        o = json.loads(base64.b64decode(p).decode("utf-8"))
        role = o.get("role")
        return role[:30] if isinstance(role, str) else None
    except Exception:
        return None


def new_ctx():
    return {
        "signals": {},
        "surfaces": [],
        "env_files": [],
        "manifests": [],
        "pkgs": [],
        "py_reqs": [],
        "lock_texts": {},
        "raw_imports": {},
        "ext_hosts": {},
        "agent_files": [],
        "webhook_no_sig": [],
        "sql_tables": set(),
        "sql_rls": set(),
        "minified": 0,
    }


def add_signal(ctx, sig_id: str, module: str, conf: str, file: str, line: int, length: int = None, note: str = None):
    b = ctx["signals"].get(sig_id)
    if b is None:
        b = {"id": sig_id, "module": module, "count": 0, "files": set(), "hits": []}
        ctx["signals"][sig_id] = b
    b["count"] += 1
    b["files"].add(file)
    per_file = sum(1 for h in b["hits"] if h["file"] == file)
    if len(b["hits"]) < 200 and per_file < 8:
        h = {"file": file, "line": line, "conf": conf}
        if length:
            h["len"] = length
        if note:
            h["note"] = note
        b["hits"].append(h)


def route_from_path(p: str):
    def clean(s):
        s = re.sub(r"(^|/)\([^/]+\)(?=/|$)", "", s or "")
        s = re.sub(r"/index$", "", s)
        s = re.sub(r"^index$", "", s)
        return s

    m = re.match(r"^(?:src/)?app/(?:(.*)/)?route\.(?:ts|js|mjs|tsx|jsx)$", p)
    if m:
        return {"kind": "next-app-route", "route": "/" + clean(m.group(1))}
    m = re.match(r"^(?:src/)?pages/api/(.*)\.(?:ts|js|mjs|tsx|jsx)$", p)
    if m:
        return {"kind": "next-pages-api", "route": "/api/" + clean(m.group(1))}
    m = re.match(r"^(?:src/)?app/(?:(.*)/)?page\.(?:tsx|jsx|ts|js|mdx)$", p)
    if m:
        return {"kind": "next-app-page", "route": "/" + clean(m.group(1)), "ui": True}
    m = re.match(r"^(?:src/)?pages/(?!api/)(?!_)(.*)\.(?:tsx|jsx|ts|js)$", p)
    if m:
        return {"kind": "next-page", "route": "/" + clean(m.group(1)), "ui": True}
    m = re.match(r"^src/routes/(?:(.*)/)?\+server\.(?:ts|js)$", p)
    if m:
        return {"kind": "sveltekit-endpoint", "route": "/" + clean(m.group(1))}
    m = re.match(r"^src/routes/(?:(.*)/)?\+page\.server\.(?:ts|js)$", p)
    if m:
        return {"kind": "sveltekit-load-actions", "route": "/" + clean(m.group(1))}
    m = re.match(r"^src/pages/(.*)\.(?:ts|js)$", p)
    if m:
        return {"kind": "astro-endpoint", "route": "/" + clean(m.group(1))}
    m = re.match(r"^app/routes/(.*)\.(?:tsx|ts|jsx|js)$", p)
    if m:
        return {"kind": "remix-route", "route": "/" + clean(m.group(1))}
    m = re.match(r"^server/(api|routes)/(.*)\.(?:ts|js)$", p)
    if m:
        prefix = "api/" if m.group(1) == "api" else ""
        return {"kind": "nuxt-server", "route": f"/{prefix}{clean(m.group(2))}"}
    m = re.match(r"^functions/(.*)\.(?:ts|js)$", p)
    if m:
        return {"kind": "pages-function", "route": "/" + clean(m.group(1))}
    m = re.match(r"^supabase/functions/([^/_][^/]*)/index\.(?:ts|js)$", p)
    if m:
        return {"kind": "supabase-edge-function", "route": "/functions/v1/" + m.group(1)}
    m = re.match(r"^netlify/functions/(.*)\.(?:ts|js|mjs)$", p)
    if m:
        return {"kind": "netlify-function", "route": "/.netlify/functions/" + clean(m.group(1))}
    m = re.match(r"^api/(.*)\.(?:ts|js)$", p)
    if m:
        return {"kind": "vercel-function", "route": "/api/" + clean(m.group(1))}
    return None


def analyze_env(rec, text, ctx, gi, index_buf):
    example = bool(EXAMPLE_ENV_RE.search(base(rec["path"])))
    keys = []
    for l in re.split(r"\r?\n", text or ""):
        m = re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=", l)
        if m:
            keys.append(m.group(1))
    public_secretish = [k for k in keys if PUBLIC_PREFIX.search(k) and SECRETISH.search(k)]
    in_idx = (rec["path"].encode("utf-8") in index_buf) if index_buf is not None else None
    ctx["env_files"].append({
        "file": rec["path"],
        "example": example,
        "keys_read": text is not None,
        "keys": keys[:300],
        "ignored_by_root_gitignore": is_ignored_by_rules(gi, rec["path"]),
        "in_git_index_heuristic": in_idx,
        "public_prefix_secretish_keys": public_secretish,
    })
    if public_secretish:
        add_signal(ctx, "public_env_var_looks_secret", "secrets-config", "high", rec["path"], 1, note=",".join(public_secretish[:5]))
    if not example:
        add_signal(ctx, "env_file_in_tree", "secrets-config", "info", rec["path"], 1)


def analyze_manifest(rec, text: str, ctx):
    b = base(rec["path"])
    if b == "package.json":
        try:
            j = json.loads(text)
        except Exception:
            ctx["manifests"].append({"file": rec["path"], "error": "invalid JSON"})
            return
        deps = {}
        for k in ("dependencies", "devDependencies", "optionalDependencies"):
            if isinstance(j.get(k), dict):
                deps.update(j[k])
        scripts = j.get("scripts") if isinstance(j.get("scripts"), dict) else {}
        lifecycle = [k for k in ("preinstall", "install", "postinstall", "prepare", "prepublish") if scripts.get(k)]
        risky = [k for k in lifecycle if re.search(r"curl|wget|node\s+-e|powershell|bash|sh\s+-c|eval", str(scripts[k]), re.I)]
        non_registry = [
            f"{n}@{str(v)[:12]}"
            for n, v in deps.items()
            if re.match(r"^(git\+|github:|git:|https?:)", str(v)) or v in ("*", "latest", "")
        ]
        ctx["pkgs"].append({
            "file": rec["path"],
            "name": j.get("name"),
            "deps": list(deps.keys()),
            "lifecycle_scripts": lifecycle,
            "lifecycle_scripts_with_risky_commands": risky,
            "non_registry_or_floating": non_registry,
        })
        for k in lifecycle:
            add_signal(ctx, "npm_lifecycle_script", "supply-chain-ci", "medium" if k in risky else "low", rec["path"], 1, note=k)
        for n in non_registry[:20]:
            add_signal(ctx, "dependency_not_from_registry_or_floating", "supply-chain-ci", "medium", rec["path"], 1, note=n)
    elif re.match(r"^requirements.*\.txt$", b):
        names, unpinned = [], []
        for l in re.split(r"\r?\n", text):
            t = l.strip()
            if not t or t[0] in ("#", "-"):
                continue
            n = re.split(r"[<>=!~\[;\s]", t, 1)[0]
            if not n:
                continue
            names.append(n)
            if "==" not in t:
                unpinned.append(n)
        ctx["py_reqs"].append({"file": rec["path"], "deps": names, "unpinned": unpinned})
    else:
        ctx["manifests"].append({"file": rec["path"]})


def analyze_text(rec, text: str, ctx):
    kind, file = rec["kind"], rec["path"]
    lines = re.split(r"\r?\n", text)
    is_js = ext(file) in JS_FAMILY
    has_webhook = False
    has_sig = False
    docker_user = False
    methods = set()
    route_def = route_from_path(file) if kind == "code" else None
    auth_words = False

    for i, line in enumerate(lines):
        if len(line) > 2000:
            ctx["minified"] += 1
            continue
        ln = i + 1
        for pid, pconf, pre in SECRET_PATTERNS:
            m = pre.search(line)
            if not m:
                continue
            sig_id, conf, note = pid, pconf, None
            if sig_id == "jwt_like":
                role = jwt_role(m.group(0))
                if role == "service_role":
                    sig_id, conf = "jwt_service_role", "high"
                elif role:
                    note = f"role={role}"
            add_signal(ctx, sig_id, "secrets-config", conf, file, ln, length=len(m.group(0)), note=note)
        g = GENERIC_CRED.search(line)
        if g and not PLACEHOLDER.search(g.group(3)) and not re.search(r"[(){}]", g.group(3)):
            add_signal(ctx, "hardcoded_credential_like", "secrets-config", "low", file, ln, length=len(g.group(3)), note=g.group(1)[:60])
        for sid, smod, sconf, sre, skinds in SIGNALS:
            if skinds and kind not in skinds:
                continue
            if sre.search(line):
                add_signal(ctx, sid, smod, sconf, file, ln)
        if kind == "infra" and re.match(r"^\s*USER\s+(?!root\b)\S+", line, re.I):
            docker_user = True
        if kind in ("code", "markup", "config"):
            for m in EXT_HOST.finditer(line):
                h = m.group(1).lower()
                if h not in NS_HOSTS:
                    ctx["ext_hosts"][h] = ctx["ext_hosts"].get(h, 0) + 1
        if kind == "code":
            if re.search(r"webhook", line, re.I):
                has_webhook = True
            if WEBHOOK_SIG.search(line):
                has_sig = True
            if AUTH_WORDS.search(line):
                auth_words = True
            m = HANDLER_LINE.search(line)
            if m:
                ctx["surfaces"].append({"kind": "handler", "route": m.group(4), "methods": [m.group(2).upper()], "file": file, "line": ln})
            else:
                m2 = PY_ROUTE.search(line)
                if m2:
                    ctx["surfaces"].append({"kind": "py-handler", "route": m2.group(3), "methods": [m2.group(1).upper()], "file": file, "line": ln})
            em = re.search(r"export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b", line)
            if em:
                methods.add(em.group(1))
        if kind == "sql":
            m = re.search(r'create\s+table\s+(?:if\s+not\s+exists\s+)?(?:"?(\w+)"?\.)?"?(\w+)"?', line, re.I)
            if m:
                ctx["sql_tables"].add(f"{m.group(1) or 'public'}.{m.group(2)}".lower())
            m2 = re.search(r'alter\s+table\s+(?:only\s+)?(?:"?(\w+)"?\.)?"?(\w+)"?\s+enable\s+row\s+level\s+security', line, re.I)
            if m2:
                ctx["sql_rls"].add(f"{m2.group(1) or 'public'}.{m2.group(2)}".lower())

    if kind == "infra" and base(file).startswith("Dockerfile") and not docker_user:
        add_signal(ctx, "docker_runs_as_root_by_default", "platform-ops", "low", file, 1)
    if kind == "code" and has_webhook and not has_sig and not re.search(r"\.(test|spec)\.", file):
        ctx["webhook_no_sig"].append(file)
        add_signal(ctx, "webhook_without_signature_words", "payments", "medium", file, 1)
    if kind == "code":
        for s in ctx["surfaces"]:
            if s["file"] == file and "auth_words" not in s:
                s["auth_words"] = auth_words
    if route_def:
        entry = dict(route_def)
        entry.update({"file": file, "methods": sorted(methods), "auth_words": auth_words})
        ctx["surfaces"].append(entry)
    if re.search(r"(^|/)middleware\.(ts|js|mjs)$", file):
        ctx["surfaces"].append({"kind": "middleware", "route": "(all matched routes)", "file": file, "methods": [], "auth_words": auth_words})
    if is_js:
        imp_set = set()
        imp_re = re.compile(r"(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)(['\"`])((?:\.{1,2}/|@/|~/)[^'\"`\n]*)\1")
        for m in imp_re.finditer(text):
            if len(imp_set) >= 500:
                break
            imp_set.add(m.group(2))
        if imp_set:
            ctx["raw_imports"][file] = imp_set


TRY_EXT = ("", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".vue", ".svelte", ".astro", ".json")
TRY_INDEX = ("/index.ts", "/index.tsx", "/index.js", "/index.jsx", "/index.mjs")


def resolve_import(from_file: str, spec: str, file_set: set):
    if spec.startswith("@/") or spec.startswith("~/"):
        bases = [f"src/{spec[2:]}", spec[2:]]
    else:
        parent = str(PurePosixPath(from_file).parent)
        joined = str(PurePosixPath(parent) / spec)
        bases = [os.path.normpath(joined).replace("\\", "/")]
    for b0 in bases:
        variants = [b0]
        if re.search(r"\.(?:js|jsx|mjs)$", b0):
            variants.append(re.sub(r"\.(js|jsx|mjs)$", ".ts", b0))
            variants.append(re.sub(r"\.(js|jsx|mjs)$", ".tsx", b0))
        for b in variants:
            for e in TRY_EXT:
                if b + e in file_set:
                    return b + e
            for idx in TRY_INDEX:
                if b + idx in file_set:
                    return b + idx
    return None


def build_graph(ctx, file_set: set):
    edges = []
    for from_file, specs in ctx["raw_imports"].items():
        for s in specs:
            to_file = resolve_import(from_file, s, file_set)
            if to_file and to_file != from_file:
                edges.append([from_file, to_file])
    return edges


def lock_names(file: str, text: str):
    b = base(file)
    names = set()
    if b in ("package-lock.json", "npm-shrinkwrap.json"):
        try:
            j = json.loads(text)
            for k in (j.get("packages") or {}).keys():
                idx = k.rfind("node_modules/")
                if idx >= 0:
                    names.add(k[idx + 13 :])
            for k in (j.get("dependencies") or {}).keys():
                names.add(k)
            return {"names": names, "exact": True}
        except Exception:
            return None
    return {"text": text, "exact": False}


def in_lock(lock, name: str) -> bool:
    if lock["exact"]:
        return name in lock["names"]
    esc = re.escape(name)
    return bool(re.search(rf"(^|[\s'\"/]){esc}[@:/]", lock["text"], re.M))


def lockfile_checks(ctx, file_set: set):
    out = []
    for p in ctx["pkgs"]:
        dir_name = str(PurePosixPath(p["file"]).parent)
        cand = [
            n if dir_name == "." else f"{dir_name}/{n}"
            for n in ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb")
        ]
        cand = [f for f in cand if f in file_set]
        entry = {"manifest": p["file"], "lockfiles": cand, "declared_but_missing_from_lock": [], "heuristic": True}
        if not cand:
            add_signal(ctx, "manifest_without_lockfile", "supply-chain-ci", "medium", p["file"], 1)
        else:
            lf = next((f for f in cand if f in ctx["lock_texts"]), None)
            if lf:
                lock = lock_names(lf, ctx["lock_texts"][lf])
                if lock:
                    missing = [d for d in p["deps"] if not in_lock(lock, d)][:50]
                    entry["declared_but_missing_from_lock"] = missing
                    if missing:
                        add_signal(
                            ctx,
                            "manifest_lockfile_mismatch",
                            "supply-chain-ci",
                            "low",
                            p["file"],
                            1,
                            note=f"{len(missing)} dependency name(s) not found in {base(lf)}",
                        )
            else:
                entry["note"] = "lockfile is binary or unreadable; mismatch not checked"
        out.append(entry)
    return out


STACK_DEPS = {
    "next": "Next.js", "react": "React", "vue": "Vue", "svelte": "Svelte", "@sveltejs/kit": "SvelteKit",
    "astro": "Astro", "nuxt": "Nuxt", "@remix-run/react": "Remix", "express": "Express", "fastify": "Fastify",
    "hono": "Hono", "koa": "Koa", "@nestjs/core": "NestJS", "@supabase/supabase-js": "Supabase",
    "@supabase/ssr": "Supabase SSR", "firebase": "Firebase", "firebase-admin": "Firebase Admin",
    "convex": "Convex", "@prisma/client": "Prisma", "prisma": "Prisma", "drizzle-orm": "Drizzle",
    "mongoose": "Mongoose", "sequelize": "Sequelize", "typeorm": "TypeORM", "stripe": "Stripe",
    "openai": "OpenAI SDK", "@anthropic-ai/sdk": "Anthropic SDK", "ai": "Vercel AI SDK",
    "langchain": "LangChain", "next-auth": "NextAuth", "@auth/core": "Auth.js", "@clerk/nextjs": "Clerk",
    "lucia": "Lucia", "passport": "Passport", "wrangler": "Cloudflare Wrangler",
    "@modelcontextprotocol/sdk": "MCP SDK", "resend": "Resend", "nodemailer": "Nodemailer",
}
STACK_FILES = [
    (re.compile(r"^wrangler\.(toml|json|jsonc)$"), "Cloudflare Workers/Pages"),
    (re.compile(r"^vercel\.json$"), "Vercel"),
    (re.compile(r"^netlify\.toml$"), "Netlify"),
    (re.compile(r"^fly\.toml$"), "Fly.io"),
    (re.compile(r"^render\.yaml$"), "Render"),
    (re.compile(r"(^|/)Dockerfile"), "Docker"),
    (re.compile(r"(^|/)docker-compose"), "Docker Compose"),
    (re.compile(r"^supabase/config\.toml$"), "Supabase (local config)"),
    (re.compile(r"^firebase\.json$"), "Firebase"),
    (re.compile(r"(^|/)(firestore|storage)\.rules$"), "Firebase rules"),
    (re.compile(r"^convex/"), "Convex"),
    (re.compile(r"(^|/)schema\.prisma$"), "Prisma schema"),
    (re.compile(r"\.tf$"), "Terraform"),
    (re.compile(r"^serverless\.ya?ml$"), "Serverless Framework"),
]


def detect_stack(ctx, files):
    s = set()
    for p in ctx["pkgs"]:
        for d in p["deps"]:
            if d in STACK_DEPS:
                s.add(STACK_DEPS[d])
    for r in ctx["py_reqs"]:
        for d in r["deps"]:
            if d.lower() in ("fastapi", "flask", "django"):
                s.add(d.lower())
    for f in files:
        for rx, label in STACK_FILES:
            if rx.search(f):
                s.add(label)
    return sorted(s)


def suggest_modules(ctx, signal_map, stack, files, surfaces):
    def ev(*ids):
        return sum(signal_map[i]["count"] for i in ids if i in signal_map)

    non_ui = [s for s in surfaces if not s.get("ui")]
    m = []

    def add(name, reason, n):
        if n > 0:
            m.append({"module": name, "reason": reason, "evidence": n})

    secrets_ev = (
        len(ctx["env_files"])
        + sum(b["count"] for b in signal_map.values() if b["module"] == "secrets-config")
        + sum(1 for x in stack if re.search(r"Cloudflare|Vercel|Netlify|Fly|Render|Supabase|Firebase|Docker", x))
    )
    add("secrets-config", "env files, secret-like values, hosting/provider config", secrets_ev)
    add(
        "identity-access",
        "auth words in handlers, auth libraries, privileged keys, BaaS rules, server actions",
        sum(1 for s in non_ui if s.get("auth_words"))
        + ev("privileged_db_key_mention", "server_action_directive", "open_database_rules", "rls_disabled_statement", "token_in_browser_storage")
        + sum(1 for x in stack if re.search(r"Auth|Clerk|Lucia|Passport|Supabase|Firebase|Convex", x)),
    )
    add("web-input", "HTTP handlers and input sinks", len(non_ui) + ev("html_injection_sink", "eval_dynamic_code", "shell_execution"))
    add("forms-abuse", "forms, bot protection, rate-limit words, public write endpoints", ev("form_element", "captcha_provider_use", "rate_limit_words"))
    add("files-storage", "upload or storage handling", ev("upload_or_storage_handling", "public_bucket_or_principal_star"))
    add("payments", "payment providers or webhooks", ev("payment_provider_use", "webhook_without_signature_words") + sum(1 for x in stack if "Stripe" in x))
    add(
        "data-integrity",
        "SQL/ORM/migrations",
        sum(1 for f in files if re.search(r"\.sql$|schema\.prisma$|migrations?/", f))
        + sum(1 for x in stack if re.search(r"Prisma|Drizzle|Mongoose|Sequelize|TypeORM|Supabase|Convex|Firebase", x)),
    )
    add(
        "supply-chain-ci",
        "manifests, CI workflows, agent/MCP config",
        len(ctx["pkgs"]) + len(ctx["py_reqs"]) + sum(1 for f in files if f.startswith(".github/workflows/")) + len(ctx["agent_files"]),
    )
    add(
        "ai-agents",
        "AI providers, tool/MCP use, agent config files",
        ev("ai_provider_use", "agent_tools_or_mcp")
        + len(ctx["agent_files"])
        + sum(1 for x in stack if re.search(r"OpenAI|Anthropic|Vercel AI|LangChain|MCP", x)),
    )
    add(
        "privacy",
        "trackers, third-party hosts, personal-data field names, forms",
        ev("tracker_or_analytics", "google_fonts_remote", "personal_data_field_name", "form_element") + len(ctx["ext_hosts"]),
    )
    add(
        "platform-ops",
        "Docker/serverless/hosting config, TLS/debug/IAM signals",
        sum(1 for x in stack if re.search(r"Docker|Cloudflare|Vercel|Netlify|Fly|Render|Terraform|Serverless", x))
        + ev("tls_verification_off", "debug_enabled", "iam_wildcard", "sensitive_value_logged"),
    )
    return m


def load_baseline(p: str):
    try:
        with open(p, "r", encoding="utf-8") as f:
            j = json.load(f)
        if not isinstance(j.get("files"), list):
            raise ValueError("no files[]")
        return j
    except Exception as e:
        fail(f"cannot read baseline inventory: {e}")


def diff_against(baseline, records, edges):
    old = {f["path"]: f.get("sha256") for f in baseline["files"]}
    cur = {f["path"]: f.get("sha256") for f in records}
    changed, added, removed = [], [], []
    for p, h in cur.items():
        if p not in old:
            added.append(p)
        elif old[p] != h:
            changed.append(p)
    for p in old:
        if p not in cur:
            removed.append(p)
    importers, imports = {}, {}
    for a, b in edges:
        importers.setdefault(b, set()).add(a)
        imports.setdefault(a, set()).add(b)
    old_importers = {}
    for a, b in baseline.get("graph") or []:
        old_importers.setdefault(b, set()).add(a)
    touched = set(changed) | set(added) | set(removed)
    dependents, dependencies = set(), set()
    for f in touched:
        for i in importers.get(f, ()):
            if i not in touched:
                dependents.add(i)
        for i in old_importers.get(f, ()):
            if i not in touched and i in cur:
                dependents.add(i)
        for i in imports.get(f, ()):
            if i not in touched:
                dependencies.add(i)
    return {
        "baseline_fingerprint": (baseline.get("fingerprint") or {}).get("sha256"),
        "changed": sorted(changed),
        "added": sorted(added),
        "removed": sorted(removed),
        "direct_importers_of_changed": sorted(dependents),
        "direct_imports_of_changed": sorted(dependencies),
        "note": "Dependents come from a regex import graph (JS/TS/Vue/Svelte/Astro only). For other languages, or aliases the script cannot resolve, mark the surrounding module NEEDS_RECHECK by hand.",
    }


def cap(arr, n: int):
    return arr[:n] + [f"... +{len(arr) - n} more (see --json)"] if len(arr) > n else arr


def render_summary(r):
    L = [
        f"# Pre-scan summary (prescan.py {r['version']})",
        "",
        "> Static signals only. Nothing was executed. A signal is a pointer to verify, not a finding; silence proves nothing. Secret values are never printed.",
        "",
    ]
    if r["truncated"]:
        L += [
            f"> **TRUNCATED**: more than {r['limits']['max_files']} files. Coverage claims are impossible for this run. Narrow the folder or raise --max-files.",
            "",
        ]
    L.append("## Snapshot")
    L.append(
        f"- folder: `{r['root_name']}`  |  files fingerprinted: {r['fingerprint']['files']}  |  sensitive files not read/hashed: {r.get('sensitive_unread', 0)}  |  fingerprint: `{r['fingerprint']['sha256'][:16]}...`"
    )
    git = r["git"]
    if git.get("present"):
        br = git.get("branch") or "(detached/unknown)"
        cm = git["commit"][:12] if git.get("commit") else "unknown"
        sh = ", SHALLOW history" if git.get("shallow") else ""
        L.append(f"- git (read from files, git not run): branch {br}, commit {cm}{sh}; working-tree state not determined")
    else:
        L.append("- no .git folder: identify the snapshot by the fingerprint above (store the --json inventory to detect later changes)")
    L += ["", "## What was NOT scanned"]
    ex = ", ".join(f"{k} x{v}" for k, v in r["exclusions"]["dirs"].items()) or "none"
    L.append(f"- excluded directories: {ex}")
    L.append(
        f"- symlinks skipped: {len(r['exclusions']['symlinks'])}; special files: {len(r['exclusions']['special'])}; unreadable: {len(r['exclusions']['unreadable'])}"
    )
    L.append(
        f"- binary: {r['exclusions']['binary_files']}; hashed only (too large): {len(r['exclusions']['too_large'])}; text of unknown type not scanned: {r['exclusions']['not_scanned_type']}; minified/very long lines skipped: {r['exclusions']['long_lines_skipped']}"
    )
    L += ["", "## Stack hints", f"- {', '.join(r['stack'])}" if r["stack"] else "- none recognised"]
    ui = sum(1 for s in r["surfaces"] if s.get("ui"))
    rows = [s for s in r["surfaces"] if not s.get("ui")]
    L += ["", f"## Surfaces ({len(rows)} non-UI, {ui} UI pages)"]
    if rows:
        L += ["| kind | route | file | methods | auth words in file? |", "|---|---|---|---|---|"]
        for s in rows[:50]:
            loc = f"{s['file']}:{s['line']}" if s.get("line") else s["file"]
            meth = ",".join(s.get("methods") or []) or "-"
            aw = "?" if "auth_words" not in s else ("yes (hint only)" if s["auth_words"] else "NO")
            L.append(f"| {s['kind']} | `{s['route']}` | {loc} | {meth} | {aw} |")
        if len(rows) > 50:
            L.append(f"| ... | +{len(rows) - 50} more (see --json) | | | |")
    L += ["", "## Environment files (names only, values never read into output)"]
    if not r["env_files"]:
        L.append("- none")
    for e in r["env_files"]:
        ex_lbl = " (example)" if e["example"] else ""
        kr = f"{len(e['keys'])} keys" if e["keys_read"] else "NOT READ (sensitive)"
        ig = e["ignored_by_root_gitignore"] if e["ignored_by_root_gitignore"] is not None else "unknown"
        gi_idx = e["in_git_index_heuristic"] if e["in_git_index_heuristic"] is not None else "unknown"
        pub = f"; PUBLIC-PREFIXED SECRET-LIKE KEYS: {', '.join(e['public_prefix_secretish_keys'])}" if e["public_prefix_secretish_keys"] else ""
        L.append(f"- {e['file']}{ex_lbl}: {kr}; ignored by root .gitignore: {ig}; in git index (heuristic): {gi_idx}{pub}")
    L += ["", "## Signals by module (file:line, no code shown)"]
    by_mod = {}
    for b in r["signals"]:
        by_mod.setdefault(b["module"], []).append(b)
    for mod in sorted(by_mod.keys()):
        L.append(f"### {mod}")
        for b in by_mod[mod]:
            locs = "; ".join(
                f"{h['file']}:{h['line']}"
                + (f" [{h['conf']}]" if h.get("conf") and h["conf"] != "info" else "")
                + (f" len={h['len']}" if h.get("len") else "")
                + (f" {h['note']}" if h.get("note") else "")
                for h in b["hits"][:4]
            )
            more = "; ..." if len(b["hits"]) > 4 else ""
            L.append(f"- `{b['id']}`: {b['count']} hit(s) in {b['file_count']} file(s) - {locs}{more}")
    L += ["", "## Dependencies"]
    for p in r["packages"]:
        lc = ", ".join(p["lifecycle_scripts"]) or "none"
        nr = f"; non-registry/floating: {', '.join(cap(p['non_registry_or_floating'], 6))}" if p["non_registry_or_floating"] else ""
        L.append(f"- {p['file']}: {len(p['deps'])} deps; lifecycle scripts: {lc}{nr}")
    for p in r["python_requirements"]:
        L.append(f"- {p['file']}: {len(p['deps'])} deps, {len(p['unpinned'])} unpinned")
    for c in r["lockfile_checks"]:
        lf = ", ".join(c["lockfiles"]) if c["lockfiles"] else "MISSING"
        ms = f"; not found in lock (heuristic): {', '.join(cap(c['declared_but_missing_from_lock'], 8))}" if c["declared_but_missing_from_lock"] else ""
        L.append(f"- {c['manifest']}: lockfile {lf}{ms}")
    L.append(f"- {len(r['dependency_names_to_verify'])} dependency names to verify against the official registry (existence, maintainer, typosquat/slopsquat): see --json")
    if r["agent_config_files"]:
        L += ["", "## Agent / MCP configuration files (read them as untrusted input)"] + [f"- {f}" for f in cap(r["agent_config_files"], 15)]
    hosts = sorted(r["external_hosts"].items(), key=lambda x: (-x[1], x[0]))
    if hosts:
        L += ["", "## External hosts loaded by pages/code (each one sends the visitor IP: relevant to RODO/GDPR)"] + cap([f"- {h} ({n})" for h, n in hosts], 25)
    if r["sql_tables_without_rls_statement"]:
        L += ["", "## SQL: tables created but no \"enable row level security\" statement seen (Postgres/Supabase only; RLS may be set elsewhere = NOT VERIFIED)"] + cap(
            [f"- {t}" for t in r["sql_tables_without_rls_statement"]], 25
        )
    L += ["", "## Module suggestions (triage decides per audit scope)"]
    for m in r["module_suggestions"]:
        L.append(f"- {m['module']}: {m['reason']} (evidence {m['evidence']})")
    L += ["", "## Load estimate (rough, not a quota)"]
    ld = r["load"]
    L.append(
        f"- reviewable files: {ld['reviewable_files']}; reviewable text: {round(ld['reviewable_bytes'] / 1024)} KB; read-size index: {ld['est_tokens_per_full_read']:,} (bytes/4; NOT a token count and NOT a cost forecast). Each audit round re-reads the whole scope."
    )
    for k, v in ld["by_category"].items():
        L.append(f"  - {k}: {v['files']} files, {round(v['bytes'] / 1024)} KB, index {v['index']:,}")
    L.append("  - Triage should usually exclude vendor and generated files (code N/A codes) before estimating rounds.")
    if "diff" in r:
        d = r["diff"]
        L += ["", "## Changes since baseline", f"- changed {len(d['changed'])}, added {len(d['added'])}, removed {len(d['removed'])}"]
        if d["changed"]:
            L += ["- changed:"] + [f"  - {f}" for f in cap(d["changed"], 40)]
        if d["added"]:
            L += ["- added:"] + [f"  - {f}" for f in cap(d["added"], 40)]
        if d["removed"]:
            L += ["- removed:"] + [f"  - {f}" for f in cap(d["removed"], 40)]
        L += [f"- direct importers of touched files (NEEDS_RECHECK candidates): {len(d['direct_importers_of_changed'])}"] + [
            f"  - {f}" for f in cap(d["direct_importers_of_changed"], 30)
        ]
        L += [f"- direct imports of touched files: {len(d['direct_imports_of_changed'])}", f"- {d['note']}"]
    L += ["", "## Limitations"] + [f"- {x}" for x in r["limitations"]]
    return "\n".join(L) + "\n"


LIMITATIONS = [
    "Regex heuristics: expect false positives and misses. Never report a signal as a finding without reading the code.",
    "Languages: signal rules favour JS/TS, Python and SQL. Other languages get hashing and generic secret patterns only; the import graph covers JS/TS/Vue/Svelte/Astro only.",
    "Git: read from .git files without running git. Dirty/clean state, history scanning and deleted-secret detection are NOT done here.",
    "Only the root .gitignore is evaluated; the git-index check is a path-string heuristic (may fail for index v4).",
    "Lockfile mismatch is heuristic for yarn/pnpm/bun; dependency existence and reputation are not checked (no network).",
    "Live systems, provider dashboards, runtime configuration and infrastructure are invisible to this script.",
]


def main():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # Windows consoles: avoid UnicodeEncodeError
        except (AttributeError, ValueError):
            pass
    args = parse_args(sys.argv)
    if args["help"] or not args["root"]:
        print(HELP)
        sys.exit(0 if args["help"] else 2)
    if not os.path.exists(args["root"]):
        fail(f"folder not found: {args['root']}")
    root = os.path.realpath(os.path.abspath(args["root"]))
    if not os.path.isdir(root):
        fail("not a directory")
    json_out = safe_out_path(args["json_out"], root) if args["json_out"] else None
    baseline = load_baseline(args["baseline"]) if args["baseline"] else None

    ignore = set(DEFAULT_IGNORE) | set(args["exclude"])
    for d in args["include"]:
        ignore.discard(d)
    st = walk(root, ignore, args["max_files"])

    git = read_git(root)
    gi = gitignore_rules(root)
    index_buf = read_index(root)
    ctx = new_ctx()
    records = []
    for rel in st["files"]:
        rec, text = process_file(root, rel, args["max_file_bytes"], args["env_keys"])
        records.append(rec)
        if any(rx.search(rel) for rx in AGENT_CONFIG):
            ctx["agent_files"].append(rel)
        if text is None:
            if rec["kind"] == "env" and rec.get("sensitive"):
                analyze_env(rec, None, ctx, gi, index_buf)
            continue
        if rec["kind"] == "lockfile":
            ctx["lock_texts"][rel] = text
            continue
        if rec["kind"] == "env":
            analyze_env(rec, text, ctx, gi, index_buf)
            if rec.get("sensitive"):
                continue
        if rec["kind"] == "manifest":
            analyze_manifest(rec, text, ctx)
        analyze_text(rec, text, ctx)

    file_set = {r["path"] for r in records}
    edges = build_graph(ctx, file_set)
    lock_checks = lockfile_checks(ctx, file_set)
    stack = detect_stack(ctx, [r["path"] for r in records])
    tables_no_rls = sorted(t for t in ctx["sql_tables"] if t not in ctx["sql_rls"])
    for t in tables_no_rls[:50]:
        add_signal(ctx, "sql_table_without_rls_statement", "identity-access", "low", "sql", 0, note=t)

    signals = sorted(
        [
            {
                "id": b["id"],
                "module": b["module"],
                "count": b["count"],
                "file_count": len(b["files"]),
                "hits": b["hits"],
            }
            for b in ctx["signals"].values()
        ],
        key=lambda a: a["module"] + a["id"],
    )
    signal_map = {s["id"]: s for s in signals}

    fh = hashlib.sha256()
    for r in records:
        if r["sha256"]:
            fh.update(f"{r['path']}\0{r['sha256']}\n".encode("utf-8"))
    reviewable = [r for r in records if r["kind"] in REVIEWABLE and r["scanned"]]
    reviewable_bytes = sum(r["size"] for r in reviewable)
    surfaces = ctx["surfaces"]
    dep_names = sorted(
        {d for p in ctx["pkgs"] for d in p["deps"]} | {d for p in ctx["py_reqs"] for d in p["deps"]}
    )

    report = {
        "tool": "prescan.py",
        "version": VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "python": sys.version.split()[0],
        "root_name": os.path.basename(root),
        "fingerprint": {
            "sha256": fh.hexdigest(),
            "files": sum(1 for r in records if r["sha256"]),
            "algorithm": 'sha256 over sorted "path\\0sha256\\n" of every regular file not in an excluded directory',
        },
        "sensitive_unread": sum(1 for x in records if x.get("sensitive")),
        "git": git,
        "truncated": st["truncated"],
        "limits": {"max_files": args["max_files"], "max_file_bytes": args["max_file_bytes"]},
        "exclusions": {
            "dirs": st["excluded"],
            "symlinks": st["symlinks"],
            "special": st["special"],
            "unreadable": st["unreadable"],
            "binary_files": sum(1 for r in records if r["reason"] == "binary"),
            "too_large": [r["path"] for r in records if r["reason"] == "too_large"],
            "not_scanned_type": sum(1 for r in records if r["reason"] == "not_scanned_type"),
            "long_lines_skipped": ctx["minified"],
        },
        "stack": stack,
        "surfaces": surfaces,
        "signals": signals,
        "env_files": ctx["env_files"],
        "packages": ctx["pkgs"],
        "python_requirements": ctx["py_reqs"],
        "lockfile_checks": lock_checks,
        "dependency_names_to_verify": dep_names,
        "agent_config_files": ctx["agent_files"],
        "external_hosts": dict(sorted(ctx["ext_hosts"].items())),
        "sql_tables_without_rls_statement": tables_no_rls,
        "module_suggestions": suggest_modules(ctx, signal_map, stack, [r["path"] for r in records], surfaces),
        "load": {
            "reviewable_files": len(reviewable),
            "reviewable_bytes": reviewable_bytes,
            "est_tokens_per_full_read": round(reviewable_bytes / 4),
            "by_category": load_by_category(reviewable),
        },
        "limitations": LIMITATIONS,
        "graph": edges,
        "files": records,
    }
    if baseline:
        report["diff"] = diff_against(baseline, records, edges)

    sys.stdout.write(render_summary(report))
    if json_out:
        with open(json_out, "x", encoding="utf-8") as f:
            json.dump(report, f, indent=1)
        sys.stdout.write(f"\nFull inventory written to: {json_out}\n")


if __name__ == "__main__":
    main()