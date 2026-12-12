#!/usr/bin/env node
/**
 * prescan.mjs v1.1.0
 * Static, read-only pre-scan for the vibe-coding-security-review skill.
 *
 * Guarantees by design:
 *  - reads files only: never executes repo code, scripts, package managers or builds
 *  - never runs git (reads .git/HEAD, refs and index as plain files)
 *  - no network access, no dependencies (Node.js >= 18)
 *  - never follows symlinks
 *  - never prints secret values: only type, file, line, length
 *  - never writes inside the scanned folder (--json refuses such a path)
 *
 * Output = SIGNALS to verify, not verdicts. A quiet result proves nothing.
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const VERSION = '1.1.0';
const [NODE_MAJOR] = process.versions.node.split('.').map(Number);

const HELP = `prescan.mjs ${VERSION} - static read-only pre-scan

Usage:
  node prescan.mjs <folder> [options]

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
  node .\\scripts\\prescan.mjs C:\\work\\app-copy
  node .\\scripts\\prescan.mjs C:\\work\\app-copy --json C:\\work\\audit\\inventory.json
  node .\\scripts\\prescan.mjs C:\\work\\app-copy --baseline C:\\work\\audit\\inventory.json
`;

// ---------------------------------------------------------------- constants
const DEFAULT_IGNORE = new Set([
  '.git', 'node_modules', '.next', '.nuxt', '.svelte-kit', '.turbo', '.vercel', '.output', '.cache',
  '.parcel-cache', '.astro', '.wrangler', 'dist', 'build', 'out', 'coverage', '.venv', 'venv',
  '__pycache__', '.pytest_cache', '.mypy_cache', '.tox', 'target', '.gradle', '.idea', '.vscode', '.security-audit',
]);
const LOCKFILES = new Set([
  'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lockb', 'bun.lock',
  'Pipfile.lock', 'poetry.lock', 'uv.lock', 'Cargo.lock', 'composer.lock', 'Gemfile.lock', 'go.sum',
]);
const CODE_EXT = new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.mts', '.cts', '.vue', '.svelte', '.astro',
  '.py', '.rb', '.go', '.php', '.java', '.kt', '.cs', '.rs', '.swift', '.sh', '.bash', '.ps1', '.bat', '.cmd']);
const MARKUP_EXT = new Set(['.html', '.htm', '.css', '.scss', '.sass', '.less', '.xml', '.svg']);
const CONFIG_EXT = new Set(['.json', '.jsonc', '.yml', '.yaml', '.toml', '.ini', '.cfg', '.conf', '.rules', '.tf',
  '.tfvars', '.prisma', '.graphql', '.gql', '.properties', '.gradle']);
const DOC_EXT = new Set(['.md', '.mdx', '.txt']);
const SCAN_NAMES = new Set(['Makefile', 'Procfile', '.gitignore', '.npmrc', '.yarnrc', '.yarnrc.yml', '.nvmrc',
  '.dockerignore', '.htaccess', 'Caddyfile', '.cursorrules']);
const JS_FAMILY = new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.mts', '.cts', '.vue', '.svelte', '.astro']);
const REVIEWABLE = new Set(['code', 'config', 'sql', 'markup', 'ci', 'infra', 'manifest', 'env']);

const MANIFEST_NAMES = new Set(['package.json', 'pyproject.toml', 'Pipfile', 'go.mod', 'Cargo.toml', 'composer.json', 'Gemfile']);
const AGENT_CONFIG = [
  /^\.mcp\.json$/, /^mcp\.json$/, /(^|\/)\.cursor\/(mcp\.json|rules\/)/, /(^|\/)\.vscode\/mcp\.json$/,
  /^claude_desktop_config\.json$/, /^\.claude\//, /(^|\/)CLAUDE\.md$/, /(^|\/)AGENTS\.md$/, /^\.cursorrules$/,
  /^\.github\/copilot-instructions\.md$/, /^\.windsurf\//, /^\.continue\//,
];
const NS_HOSTS = new Set(['www.w3.org', 'schema.org', 'json-schema.org', 'localhost', 'example.com', 'www.example.com']);

// -------------------------------------------------------------------- args
function fail(msg) { console.error(`prescan: ${msg}`); process.exit(2); }

function parseArgs(argv) {
  const a = { root: null, jsonOut: null, baseline: null, maxFiles: 20000, maxFileBytes: 1048576, envKeys: false, exclude: [], include: [], help: false };
  const need = (i, name) => { if (i >= argv.length) fail(`${name} needs a value`); return argv[i]; };
  for (let i = 2; i < argv.length; i++) {
    const t = argv[i];
    if (t === '-h' || t === '--help') a.help = true;
    else if (t === '--json') a.jsonOut = need(++i, t);
    else if (t === '--baseline') a.baseline = need(++i, t);
    else if (t === '--max-files') a.maxFiles = Number(need(++i, t));
    else if (t === '--max-file-bytes') a.maxFileBytes = Number(need(++i, t));
    else if (t === '--env-keys') a.envKeys = true;
    else if (t === '--exclude') a.exclude.push(need(++i, t));
    else if (t === '--include-dir') a.include.push(need(++i, t));
    else if (t.startsWith('-')) fail(`unknown option ${t}`);
    else if (!a.root) a.root = t;
    else fail(`unexpected argument ${t}`);
  }
  if (!Number.isFinite(a.maxFiles) || a.maxFiles < 1) fail('--max-files must be a positive number');
  if (!Number.isFinite(a.maxFileBytes) || a.maxFileBytes < 1024) fail('--max-file-bytes must be >= 1024');
  return a;
}

function safeOutPath(p, root) {
  const abs = path.resolve(p);
  let parent;
  try { parent = fs.realpathSync(path.dirname(abs)); } catch { fail(`output folder does not exist: ${path.dirname(abs)}`); }
  const real = path.join(parent, path.basename(abs));
  const rel = path.relative(root, real);
  if (rel === '' || (rel.split(path.sep)[0] !== '..' && !path.isAbsolute(rel))) {
    fail('refusing to write inside the audited folder. Choose an output path outside it.');
  }
  if (fs.existsSync(real)) fail(`output file already exists: ${real}`);
  return real;
}

// -------------------------------------------------------------------- walk
function walk(root, ignore, maxFiles) {
  const st = { files: [], excluded: {}, symlinks: [], special: [], unreadable: [], truncated: false };
  const stack = [''];
  while (stack.length) {
    const rel = stack.pop();
    let entries;
    try { entries = fs.readdirSync(path.join(root, rel), { withFileTypes: true }); }
    catch (e) { st.unreadable.push({ path: rel || '.', error: e.code || 'ERR' }); continue; }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const ent of entries) {
      const p = rel ? `${rel}/${ent.name}` : ent.name;
      if (ent.isSymbolicLink()) { st.symlinks.push(p); continue; }
      if (ent.isDirectory()) {
        if (ignore.has(ent.name)) st.excluded[ent.name] = (st.excluded[ent.name] || 0) + 1;
        else stack.push(p);
        continue;
      }
      if (!ent.isFile()) { st.special.push(p); continue; }
      if (st.files.length >= maxFiles) { st.truncated = true; continue; }
      st.files.push(p);
    }
  }
  st.files.sort();
  return st;
}

// ---------------------------------------------------------------- classify
const ext = (p) => path.posix.extname(p).toLowerCase();
const base = (p) => path.posix.basename(p);

function kindOf(p) {
  const b = base(p), e = ext(p);
  if (/^\.env(\..+)?$/.test(b) || e === '.env') return 'env';
  if (LOCKFILES.has(b)) return 'lockfile';
  if (MANIFEST_NAMES.has(b) || /^requirements.*\.txt$/.test(b)) return 'manifest';
  if (/^\.github\/workflows\/.+\.ya?ml$/.test(p) || /^(\.gitlab-ci\.yml|azure-pipelines\.yml|bitbucket-pipelines\.yml|\.circleci\/config\.yml)$/.test(p)) return 'ci';
  if (/^(Dockerfile|docker-compose|compose)/i.test(b) || /^Dockerfile/.test(b)) return 'infra';
  if (e === '.sql') return 'sql';
  if (CODE_EXT.has(e)) return 'code';
  if (CONFIG_EXT.has(e)) return 'config';
  if (MARKUP_EXT.has(e)) return 'markup';
  if (DOC_EXT.has(e)) return 'doc';
  return 'other';
}
function isScannableName(p, kind) {
  return kind !== 'other' || SCAN_NAMES.has(base(p));
}

// ----------------------------------------------------------------- hashing
const sha = (buf) => crypto.createHash('sha256').update(buf).digest('hex');
function hashStream(abs) {
  const h = crypto.createHash('sha256');
  const fd = fs.openSync(abs, 'r');
  try {
    const chunk = Buffer.allocUnsafe(1 << 16);
    let n;
    while ((n = fs.readSync(fd, chunk, 0, chunk.length, null)) > 0) h.update(chunk.subarray(0, n));
  } finally { fs.closeSync(fd); }
  return h.digest('hex');
}
function looksBinary(buf) {
  const n = Math.min(buf.length, 8000);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
  return false;
}

const SENSITIVE_FILE = /(^|\/)(id_rsa|id_dsa|id_ecdsa|id_ed25519|credentials\.json|service[-_]?account[^/]*\.json|\.npmrc|\.pypirc|\.netrc)$|\.(pem|key|p12|pfx|jks|keystore|sqlite3?|db|mdb|dump|bak|bson)$|(dump|backup|snapshot)[^/]*\.(sql|json|csv|gz|zip|tar)$/i;
const SENSITIVE_DIR = /(^|\/)(uploads?|backups?|dumps?|customer[-_ ]?data|exports?)\//i;
const SQL_SCHEMA_OK = /(^|\/)(migrations?|migrate|schema|prisma|supabase|drizzle|db\/(schema|migrate))(\/|$)|(^|\/)(schema|init|seed|migration)[^/]*\.sql$|^\d{3,}[_-].*\.sql$|\/\d{3,}[_-][^/]*\.sql$|\/\d{8,}[^/]*\.sql$/i;
function isSensitive(rel, kind) {
  if (kind === 'env' && !/(?:example|sample|template|dist)/i.test(base(rel))) return true;
  // heuristic: a .sql file that does not look like schema/migration code may be a data export
  if (kind === 'sql' && !SQL_SCHEMA_OK.test(rel)) return true;
  return SENSITIVE_FILE.test(rel) || SENSITIVE_DIR.test(rel);
}

// load estimate split, so vendored or generated files do not hide the size of the real code
function loadByCategory(list) {
  const out = {};
  for (const r of list) {
    const p = r.path;
    const cat = /(^|\/)(vendor|third_party|thirdparty|node_modules|graphify-out)\//i.test(p) || /\.min\.(js|css)$/i.test(p) ? 'vendor_or_generated'
      : r.kind === 'doc' ? 'docs'
      : /(^|\/)(tests?|__tests__|spec)\//i.test(p) ? 'tests'
      : /(^|\/)data\//i.test(p) ? 'data_files'
      : 'code_and_config';
    const c = out[cat] || (out[cat] = { files: 0, bytes: 0, index: 0 });
    c.files++; c.bytes += r.size; c.index += Math.round(r.size / 4);
  }
  return out;
}

function processFile(root, rel, maxBytes, envKeys) {
  const abs = path.join(root, rel);
  const rec = { path: rel, kind: kindOf(rel), size: 0, sha256: null, scanned: false, reason: null };
  try {
    const st = fs.statSync(abs);
    rec.size = st.size;
    if (isSensitive(rel, rec.kind)) {
      const isRealEnv = rec.kind === 'env' && !/(?:example|sample|template|dist)/i.test(base(rel));
      rec.sensitive = true;
      if (!(isRealEnv && envKeys) || st.size > 262144) { rec.reason = 'sensitive_not_read'; return { rec }; }
      rec.reason = 'sensitive_env_keys_only';
      const text = fs.readFileSync(abs, 'utf8');   // key names extracted by analyzeEnv; not hashed, not scanned for values
      return { rec, text };
    }
    const isLock = rec.kind === 'lockfile';
    const cap = isLock ? 64 * 1024 * 1024 : maxBytes;
    if (st.size > cap) { rec.sha256 = hashStream(abs); rec.reason = 'too_large'; return { rec }; }
    const buf = fs.readFileSync(abs);
    rec.sha256 = sha(buf);
    if (looksBinary(buf)) { rec.reason = 'binary'; return { rec }; }
    if (!isLock && !isScannableName(rel, rec.kind)) { rec.reason = 'not_scanned_type'; return { rec }; }
    rec.scanned = true;
    let text = buf.toString('utf8');
    if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
    return { rec, text };
  } catch { rec.reason = 'unreadable'; return { rec }; }
}

// --------------------------------------------------------------------- git
function readRef(g, ref) {
  if (!/^refs\/[\w./-]+$/.test(ref) || ref.includes('..')) return null;
  try { return fs.readFileSync(path.join(g, ref), 'utf8').trim(); } catch { /* try packed */ }
  try {
    for (const l of fs.readFileSync(path.join(g, 'packed-refs'), 'utf8').split(/\r?\n/)) {
      if (!l || l[0] === '#' || l[0] === '^') continue;
      const [h, r] = l.split(' ');
      if (r === ref) return h;
    }
  } catch { /* none */ }
  return null;
}
function readGit(root) {
  const g = path.join(root, '.git');
  let st;
  try { st = fs.lstatSync(g); } catch { return { present: false }; }
  if (!st.isDirectory()) return { present: true, note: '.git is a file (worktree or submodule); not read' };
  const info = {
    present: true, branch: null, commit: null, detached: false,
    shallow: fs.existsSync(path.join(g, 'shallow')),
    note: 'read from .git files without running git; whether the working tree is clean or dirty is NOT determined',
  };
  try {
    const head = fs.readFileSync(path.join(g, 'HEAD'), 'utf8').trim();
    const m = head.match(/^ref:\s*(\S+)$/);
    if (m) { info.branch = m[1].replace(/^refs\/heads\//, ''); info.commit = readRef(g, m[1]); }
    else if (/^[0-9a-f]{40,64}$/i.test(head)) { info.detached = true; info.commit = head; }
  } catch { info.note += '; HEAD unreadable'; }
  return info;
}
function readIndex(root) {
  try {
    const p = path.join(root, '.git', 'index');
    if (fs.statSync(p).size > 64 * 1024 * 1024) return null;
    return fs.readFileSync(p);
  } catch { return null; }
}
function gitignoreRules(root) {
  try {
    return fs.readFileSync(path.join(root, '.gitignore'), 'utf8').split(/\r?\n/)
      .map((l) => l.trim()).filter((l) => l && l[0] !== '#');
  } catch { return null; }
}
function globToRe(glob) {
  let s = '';
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === '*') { if (glob[i + 1] === '*') { s += '.*'; i++; if (glob[i + 1] === '/') i++; } else s += '[^/]*'; }
    else if (c === '?') s += '[^/]';
    else s += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^${s}$`);
}
function isIgnoredByRules(rules, rel) {
  if (!rules) return null;
  let ignored = false;
  for (let r of rules) {
    const neg = r.startsWith('!');
    if (neg) r = r.slice(1);
    const anchored = r.startsWith('/');
    r = r.replace(/^\//, '').replace(/\/$/, '');
    const re = globToRe(r);
    const hit = anchored || r.includes('/') ? re.test(rel) : re.test(base(rel));
    if (hit) ignored = !neg;
  }
  return ignored;
}

// ----------------------------------------------------------------- signals
const SIG = (id, module, conf, re, kinds) => ({ id, module, conf, re, kinds });
const CK = ['code', 'markup'];
const SIGNALS = [
  SIG('eval_dynamic_code', 'web-input', 'medium', /\beval\s*\(|\bnew\s+Function\s*\(/, CK),
  SIG('html_injection_sink', 'web-input', 'medium', /dangerouslySetInnerHTML|\bv-html\b|\.innerHTML\s*=|\binsertAdjacentHTML\s*\(|\{@html\s/, CK),
  SIG('shell_execution', 'web-input', 'medium', /\bchild_process\b|\bexecSync\s*\(|\bspawnSync\s*\(|\bsubprocess\.(?:run|Popen|call|check_output)\b|\bos\.system\s*\(/, ['code']),
  SIG('sql_string_building', 'web-input', 'low', /\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^;\n]{0,100}(?:\$\{|['"`]\s*\+\s*[A-Za-z_]|\.format\()|\bf['"][^'"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^'"]*\{/i, ['code']),
  SIG('cors_wildcard', 'web-input', 'medium', /Access-Control-Allow-Origin['"]?\s*[:,=]\s*['"]?\*|\borigin\s*:\s*['"`]\*['"`]|\bcors\(\s*\)/i, ['code', 'config', 'infra']),
  SIG('unsafe_deserialization', 'web-input', 'medium', /\bpickle\.loads?\s*\(|\byaml\.load\s*\((?![^)]*SafeLoader)|\bunserialize\s*\(/, ['code']),
  SIG('ssrf_candidate', 'web-input', 'low', /\b(?:fetch|axios\.(?:get|post|request)|got|urlopen|requests\.(?:get|post))\(\s*(?:req|request|body|params|query|input|userUrl|url)\b/, ['code']),
  SIG('mass_assignment_candidate', 'identity-access', 'low', /(?:\.\.\.|:\s*)(?:req\.body|request\.body)\b|\.(?:create|update|insert|upsert)\(\s*(?:req\.body|body)\b/, ['code']),
  SIG('privileged_db_key_mention', 'identity-access', 'medium', /service_role|SUPABASE_SERVICE_ROLE|serviceRoleKey|SERVICE_ROLE_KEY/i, ['code', 'config', 'markup']),
  SIG('rls_disabled_statement', 'identity-access', 'high', /\bdisable\s+row\s+level\s+security\b/i, ['sql']),
  SIG('open_database_rules', 'identity-access', 'high', /\ballow\s+[a-z,\s]*(?:read|write)[a-z,\s]*:\s*if\s+true\b/i, ['config']),
  SIG('token_in_browser_storage', 'identity-access', 'medium', /\b(?:localStorage|sessionStorage)\.setItem\(\s*['"`][^'"`]*(?:token|jwt|session|auth|secret)/i, CK),
  SIG('redirect_from_request', 'identity-access', 'low', /\b(?:redirect|return_?url|return_?to|callback_?url|next)\w*\s*[:=]\s*(?:req|request|ctx)\.(?:query|body|params)|searchParams\.get\(\s*['"`](?:redirect|return_?to|returnUrl|callbackUrl|next)['"`]\)/i, ['code']),
  SIG('weak_cookie_flags', 'identity-access', 'low', /\bhttpOnly\s*:\s*false|\bsecure\s*:\s*false|\bsameSite\s*:\s*['"]none['"]/i, ['code']),
  SIG('jwt_decode_without_verify', 'identity-access', 'low', /\bjwt[-_.]decode\s*\(|\bjwtDecode\s*\(|\balgorithms\s*:\s*\[[^\]]*['"]none['"]/i, ['code']),
  SIG('math_random_for_secret', 'identity-access', 'low', /\b(?:token|secret|password|otp|nonce|session)\w*\s*=\s*[^\n;]{0,60}Math\.random\(/i, ['code']),
  SIG('server_action_directive', 'identity-access', 'info', /^\s*['"]use server['"]/, ['code']),
  SIG('security_bypass_marker', 'identity-access', 'medium', /\b(?:skip|bypass|disable)[_-]?(?:auth|authentication|csrf|signature|verification|validation|ssl|tls)\b|\bisAdmin\s*\|\|\s*true\b/i, ['code', 'config']),
  SIG('security_todo', 'identity-access', 'low', /\b(?:TODO|FIXME|HACK|XXX)\b[^\n]{0,80}\b(?:auth|security|permission|validat|sanitiz|csrf|rate.?limit|secret|encrypt)/i, ['code']),
  SIG('destructive_sql', 'data-integrity', 'medium', /\bDROP\s+(?:TABLE|SCHEMA|DATABASE|COLUMN)\b|\bTRUNCATE\b|\bON\s+DELETE\s+CASCADE\b|\bDELETE\s+FROM\s+\w+\s*;/i, ['sql', 'code']),
  SIG('payment_provider_use', 'payments', 'info', /\b(?:stripe|paypal|przelewy24|p24|payu|paddle|lemonsqueezy|mollie|adyen|tpay|blik)\b/i, ['code', 'config']),
  SIG('captcha_provider_use', 'forms-abuse', 'info', /\b(?:turnstile|recaptcha|hcaptcha|siteverify)\b|challenges\.cloudflare\.com/i, ['code', 'markup', 'config']),
  SIG('rate_limit_words', 'forms-abuse', 'info', /\b(?:rate.?limit|ratelimit|express-rate-limit|slowDown|throttle)\b/i, ['code', 'config']),
  SIG('form_element', 'forms-abuse', 'info', /<form\b/i, CK),
  SIG('upload_or_storage_handling', 'files-storage', 'info', /\b(?:multer|formidable|busboy|multipart\/form-data|createPresignedPost|getSignedUrl|createSignedUrl|createSignedUploadUrl|storage\.from\(|UploadFile)\b/, ['code']),
  SIG('public_bucket_or_principal_star', 'files-storage', 'high', /\bpublic-read(?:-write)?\b|\ballUsers\b|\ballAuthenticatedUsers\b|"Principal"\s*:\s*"\*"/, ['code', 'config', 'infra']),
  SIG('ai_provider_use', 'ai-agents', 'info', /\b(?:openai|anthropic|@google\/generative-ai|generativelanguage\.googleapis|langchain|llamaindex|ollama|replicate|groq)\b/i, ['code', 'config']),
  SIG('agent_tools_or_mcp', 'ai-agents', 'info', /\btool_choice\b|\btool_use\b|\bfunction_call\b|\bmcpServers\b|@modelcontextprotocol|\bMcpServer\b/, ['code', 'config']),
  SIG('tracker_or_analytics', 'privacy', 'info', /googletagmanager\.com|google-analytics\.com|\bgtag\s*\(|\bfbq\s*\(|connect\.facebook\.net|hotjar\.com|clarity\.ms|segment\.(?:com|io)|mixpanel\.com|plausible\.io|posthog\.com|sentry\.io|@sentry\/|vercel\/analytics|fullstory\.com/i, ['code', 'markup', 'config']),
  SIG('google_fonts_remote', 'privacy', 'high', /fonts\.googleapis\.com|fonts\.gstatic\.com/i, ['code', 'markup', 'config']),
  SIG('personal_data_field_name', 'privacy', 'info', /\b(?:pesel|nip|passport|date_?of_?birth|birth_?date|phone(?:_?number)?|address|iban|card_?number|national_?id)\b/i, ['sql', 'config']),
  SIG('sensitive_value_logged', 'platform-ops', 'low', /\bconsole\.(?:log|info|debug)\([^)]*(?:password|token|secret|authorization|cookie|apikey|api_key)/i, ['code']),
  SIG('tls_verification_off', 'platform-ops', 'high', /rejectUnauthorized\s*:\s*false|\bverify\s*=\s*False\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|InsecureSkipVerify\s*:\s*true/, ['code', 'config', 'ci', 'infra']),
  SIG('debug_enabled', 'platform-ops', 'medium', /\bDEBUG\s*=\s*(?:true|1)\b|\bFLASK_DEBUG\s*=\s*1|\bapp\.run\([^)]*debug\s*=\s*True|\bdebug\s*:\s*true\b/i, ['code', 'config', 'infra']),
  SIG('script_from_cdn_without_integrity', 'platform-ops', 'low', /<script[^>]+src=["']https?:\/\/(?!localhost)[^"']+["'](?![^>]*integrity=)/i, CK),
  SIG('iam_wildcard', 'platform-ops', 'medium', /"(?:Action|Resource)"\s*:\s*"\*"|\bactions?\s*=\s*\[\s*"\*"\s*\]/i, ['config', 'infra']),
  SIG('docker_unpinned_base', 'platform-ops', 'low', /^\s*FROM\s+(?:--platform=\S+\s+)?[^\s:@]+(?::latest)?(?:\s+AS\s+\w+)?\s*$/i, ['infra']),
  SIG('docker_remote_add', 'supply-chain-ci', 'medium', /^\s*ADD\s+https?:\/\//i, ['infra']),
  SIG('docker_secret_in_env', 'secrets-config', 'medium', /^\s*(?:ENV|ARG)\s+\w*(?:SECRET|PASSWORD|TOKEN|PRIVATE_KEY)\w*\s*=?\s*\S+/i, ['infra']),
  SIG('compose_privileged', 'platform-ops', 'medium', /\bprivileged\s*:\s*true\b|network_mode\s*:\s*['"]?host/, ['infra']),
  SIG('pipe_to_shell', 'supply-chain-ci', 'medium', /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b/, ['ci', 'infra', 'code']),
  SIG('ci_pull_request_target', 'supply-chain-ci', 'medium', /\bpull_request_target\b/, ['ci']),
  SIG('ci_write_all_permissions', 'supply-chain-ci', 'medium', /\bpermissions\s*:\s*write-all\b/, ['ci']),
  SIG('ci_action_on_moving_ref', 'supply-chain-ci', 'medium', /\buses\s*:\s*[\w.\/-]+@(?:main|master|latest|dev)\s*$/, ['ci']),
  SIG('ci_untrusted_expression', 'supply-chain-ci', 'low', /\$\{\{\s*(?:github\.(?:event\.(?:issue|pull_request|comment|review|head_commit|commits)|head_ref)|inputs\.)[^}]*\}\}/, ['ci']),
  SIG('ci_secret_reference', 'supply-chain-ci', 'info', /\bsecrets\.[A-Za-z0-9_]+/, ['ci']),
];

const SECRET_PATTERNS = [
  { id: 'private_key_block', conf: 'high', re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/ },
  { id: 'aws_access_key_id', conf: 'high', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { id: 'github_token', conf: 'high', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b/ },
  { id: 'stripe_live_key', conf: 'high', re: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/ },
  { id: 'stripe_test_key', conf: 'low', re: /\b(?:sk|rk)_test_[A-Za-z0-9]{16,}\b/ },
  { id: 'slack_token', conf: 'high', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { id: 'google_api_key', conf: 'medium', re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { id: 'anthropic_key', conf: 'high', re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/ },
  { id: 'openai_style_key', conf: 'medium', re: /\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}\b/ },
  { id: 'sendgrid_key', conf: 'high', re: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/ },
  { id: 'db_url_with_password', conf: 'high', re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^\s:@\/'"]+:[^\s@\/'"]{3,}@[^\s'"]+/i },
  { id: 'jwt_like', conf: 'low', re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
];
const GENERIC_CRED = /\b([A-Za-z0-9_.-]*(?:password|passwd|secret|token|api[_-]?key|apikey|private[_-]?key|client[_-]?secret)[A-Za-z0-9_.-]*)\s*[:=]\s*(['"`])([^'"`\s]{8,})\2/i;
const PLACEHOLDER = /^(?:your|<|\$\{|\{\{|x{3,}|\*{3,}|change|example|placeholder|dummy|test|todo|process\.env|import\.meta|env\.|os\.environ)/i;
const PUBLIC_PREFIX = /^(?:NEXT_PUBLIC_|VITE_|PUBLIC_|REACT_APP_|NUXT_PUBLIC_|EXPO_PUBLIC_|GATSBY_)/;
const SECRETISH = /(?:SECRET|PRIVATE|TOKEN|PASSWORD|SERVICE_ROLE|API_?KEY)/i;
const AUTH_WORDS = /\b(?:auth|session|getUser|getSession|currentUser|verifyToken|verifyJwt|jwt|requireUser|requireAuth|requireAdmin|clerk|next-auth|lucia|passport|bearer|authorization|isAuthenticated)/i;
const WEBHOOK_SIG = /constructEvent|verifyHeader|verifySignature|stripe-signature|svix|x-hub-signature|timingSafeEqual|createHmac|hmac/i;
const HANDLER_LINE = /\b(app|router|server|fastify|api|hono)\.(get|post|put|patch|delete|all)\(\s*(['"`])(\/[^'"`]*)\3/;
const PY_ROUTE = /^\s*@(?:app|router|bp|blueprint)\.(get|post|put|patch|delete|route)\(\s*(['"])(\/[^'"]*)\2/;
const EXT_HOST = /(?:\bsrc\s*=|<link\b[^>]*\bhref\s*=|@import\s+(?:url\()?|\burl\()\s*["']?\s*https?:\/\/([a-z0-9.-]+\.[a-z]{2,})/ig;

function jwtRole(tok) {
  try {
    const p = tok.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
    const o = JSON.parse(Buffer.from(p, 'base64').toString('utf8'));
    return typeof o.role === 'string' ? o.role.slice(0, 30) : null;
  } catch { return null; }
}

// -------------------------------------------------------------- collectors
function newCtx() {
  return {
    signals: new Map(), surfaces: [], envFiles: [], manifests: [], pkgs: [], pyReqs: [], lockTexts: new Map(),
    rawImports: new Map(), extHosts: new Map(), agentFiles: [], webhookNoSig: [], sqlTables: new Set(),
    sqlRls: new Set(), minified: 0,
  };
}
function addSignal(ctx, s) {
  let b = ctx.signals.get(s.id);
  if (!b) { b = { id: s.id, module: s.module, count: 0, files: new Set(), hits: [] }; ctx.signals.set(s.id, b); }
  b.count++; b.files.add(s.file);
  const perFile = b.hits.filter((h) => h.file === s.file).length;
  if (b.hits.length < 200 && perFile < 8) {
    const h = { file: s.file, line: s.line, conf: s.conf };
    if (s.len) h.len = s.len;
    if (s.note) h.note = s.note;
    b.hits.push(h);
  }
}

function routeFromPath(p) {
  const clean = (s) => (s || '').replace(/(^|\/)\([^/]+\)(?=\/|$)/g, '').replace(/\/index$/, '').replace(/^index$/, '');
  let m;
  if ((m = p.match(/^(?:src\/)?app\/(?:(.*)\/)?route\.(?:ts|js|mjs|tsx|jsx)$/))) return { kind: 'next-app-route', route: '/' + clean(m[1]) };
  if ((m = p.match(/^(?:src\/)?pages\/api\/(.*)\.(?:ts|js|mjs|tsx|jsx)$/))) return { kind: 'next-pages-api', route: '/api/' + clean(m[1]) };
  if ((m = p.match(/^(?:src\/)?app\/(?:(.*)\/)?page\.(?:tsx|jsx|ts|js|mdx)$/))) return { kind: 'next-app-page', route: '/' + clean(m[1]), ui: true };
  if ((m = p.match(/^(?:src\/)?pages\/(?!api\/)(?!_)(.*)\.(?:tsx|jsx|ts|js)$/))) return { kind: 'next-page', route: '/' + clean(m[1]), ui: true };
  if ((m = p.match(/^src\/routes\/(?:(.*)\/)?\+server\.(?:ts|js)$/))) return { kind: 'sveltekit-endpoint', route: '/' + clean(m[1]) };
  if ((m = p.match(/^src\/routes\/(?:(.*)\/)?\+page\.server\.(?:ts|js)$/))) return { kind: 'sveltekit-load-actions', route: '/' + clean(m[1]) };
  if ((m = p.match(/^src\/pages\/(.*)\.(?:ts|js)$/))) return { kind: 'astro-endpoint', route: '/' + clean(m[1]) };
  if ((m = p.match(/^app\/routes\/(.*)\.(?:tsx|ts|jsx|js)$/))) return { kind: 'remix-route', route: '/' + clean(m[1]) };
  if ((m = p.match(/^server\/(api|routes)\/(.*)\.(?:ts|js)$/))) return { kind: 'nuxt-server', route: `/${m[1] === 'api' ? 'api/' : ''}${clean(m[2])}` };
  if ((m = p.match(/^functions\/(.*)\.(?:ts|js)$/))) return { kind: 'pages-function', route: '/' + clean(m[1]) };
  if ((m = p.match(/^supabase\/functions\/([^/_][^/]*)\/index\.(?:ts|js)$/))) return { kind: 'supabase-edge-function', route: '/functions/v1/' + m[1] };
  if ((m = p.match(/^netlify\/functions\/(.*)\.(?:ts|js|mjs)$/))) return { kind: 'netlify-function', route: '/.netlify/functions/' + clean(m[1]) };
  if ((m = p.match(/^api\/(.*)\.(?:ts|js)$/))) return { kind: 'vercel-function', route: '/api/' + clean(m[1]) };
  return null;
}

function analyzeEnv(rec, text, ctx, gi, indexBuf) {
  const example = /(?:example|sample|template|dist)/i.test(base(rec.path));
  const keys = [];
  for (const l of (text || '').split(/\r?\n/)) {
    const m = l.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/);
    if (m) keys.push(m[1]);
  }
  const publicSecretish = keys.filter((k) => PUBLIC_PREFIX.test(k) && SECRETISH.test(k));
  ctx.envFiles.push({
    file: rec.path, example, keys_read: text !== null && text !== undefined, keys: keys.slice(0, 300),
    ignored_by_root_gitignore: isIgnoredByRules(gi, rec.path),
    in_git_index_heuristic: indexBuf ? indexBuf.includes(Buffer.from(rec.path)) : null,
    public_prefix_secretish_keys: publicSecretish,
  });
  if (publicSecretish.length) addSignal(ctx, { id: 'public_env_var_looks_secret', module: 'secrets-config', conf: 'high', file: rec.path, line: 1, note: publicSecretish.slice(0, 5).join(',') });
  if (!example) addSignal(ctx, { id: 'env_file_in_tree', module: 'secrets-config', conf: 'info', file: rec.path, line: 1 });
}

function analyzeManifest(rec, text, ctx) {
  const b = base(rec.path);
  if (b === 'package.json') {
    let j; try { j = JSON.parse(text); } catch { ctx.manifests.push({ file: rec.path, error: 'invalid JSON' }); return; }
    const deps = { ...(j.dependencies || {}), ...(j.devDependencies || {}), ...(j.optionalDependencies || {}) };
    const scripts = j.scripts || {};
    const lifecycle = ['preinstall', 'install', 'postinstall', 'prepare', 'prepublish'].filter((k) => scripts[k]);
    const risky = lifecycle.filter((k) => /curl|wget|node\s+-e|powershell|bash|sh\s+-c|eval/i.test(String(scripts[k])));
    const nonRegistry = Object.entries(deps).filter(([, v]) => /^(git\+|github:|git:|https?:)/.test(String(v)) || v === '*' || v === 'latest' || v === '')
      .map(([n, v]) => `${n}@${String(v).slice(0, 12)}`);
    ctx.pkgs.push({ file: rec.path, name: j.name || null, deps: Object.keys(deps), lifecycle_scripts: lifecycle, lifecycle_scripts_with_risky_commands: risky, non_registry_or_floating: nonRegistry });
    for (const k of lifecycle) addSignal(ctx, { id: 'npm_lifecycle_script', module: 'supply-chain-ci', conf: risky.includes(k) ? 'medium' : 'low', file: rec.path, line: 1, note: k });
    for (const n of nonRegistry.slice(0, 20)) addSignal(ctx, { id: 'dependency_not_from_registry_or_floating', module: 'supply-chain-ci', conf: 'medium', file: rec.path, line: 1, note: n });
  } else if (/^requirements.*\.txt$/.test(b)) {
    const names = [], unpinned = [];
    for (const l of text.split(/\r?\n/)) {
      const t = l.trim();
      if (!t || t[0] === '#' || t[0] === '-') continue;
      const n = t.split(/[<>=!~\[;\s]/)[0];
      if (!n) continue;
      names.push(n);
      if (!t.includes('==')) unpinned.push(n);
    }
    ctx.pyReqs.push({ file: rec.path, deps: names, unpinned });
  } else ctx.manifests.push({ file: rec.path });
}

function analyzeText(rec, text, ctx) {
  const kind = rec.kind, file = rec.path;
  const lines = text.split(/\r?\n/);
  const isJs = JS_FAMILY.has(ext(file));
  let hasWebhook = false, hasSig = false, dockerUser = false;
  const methods = new Set();
  let routeDef = (kind === 'code') ? routeFromPath(file) : null;
  let authWords = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.length > 2000) { ctx.minified++; continue; }
    const ln = i + 1;
    for (const p of SECRET_PATTERNS) {
      const m = p.re.exec(line);
      if (!m) continue;
      let id = p.id, conf = p.conf, note;
      if (id === 'jwt_like') {
        const role = jwtRole(m[0]);
        if (role === 'service_role') { id = 'jwt_service_role'; conf = 'high'; } else if (role) note = `role=${role}`;
      }
      addSignal(ctx, { id, module: 'secrets-config', conf, file, line: ln, len: m[0].length, note });
    }
    const g = GENERIC_CRED.exec(line);
    if (g && !PLACEHOLDER.test(g[3]) && !/[(){}]/.test(g[3])) {
      addSignal(ctx, { id: 'hardcoded_credential_like', module: 'secrets-config', conf: 'low', file, line: ln, len: g[3].length, note: g[1].slice(0, 60) });
    }
    for (const s of SIGNALS) {
      if (s.kinds && !s.kinds.includes(kind)) continue;
      if (s.re.test(line)) addSignal(ctx, { id: s.id, module: s.module, conf: s.conf, file, line: ln });
    }
    if (kind === 'infra' && /^\s*USER\s+(?!root\b)\S+/i.test(line)) dockerUser = true;
    if (kind === 'code' || kind === 'markup' || kind === 'config') {
      EXT_HOST.lastIndex = 0;
      let m;
      while ((m = EXT_HOST.exec(line))) {
        const h = m[1].toLowerCase();
        if (!NS_HOSTS.has(h)) ctx.extHosts.set(h, (ctx.extHosts.get(h) || 0) + 1);
      }
    }
    if (kind === 'code') {
      if (/webhook/i.test(line)) hasWebhook = true;
      if (WEBHOOK_SIG.test(line)) hasSig = true;
      if (AUTH_WORDS.test(line)) authWords = true;
      let m = line.match(HANDLER_LINE);
      if (m) ctx.surfaces.push({ kind: 'handler', route: m[4], methods: [m[2].toUpperCase()], file, line: ln });
      else if ((m = line.match(PY_ROUTE))) ctx.surfaces.push({ kind: 'py-handler', route: m[3], methods: [m[1].toUpperCase()], file, line: ln });
      const em = line.match(/export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b/);
      if (em) methods.add(em[1]);
    }
    if (kind === 'sql') {
      let m = line.match(/create\s+table\s+(?:if\s+not\s+exists\s+)?(?:"?(\w+)"?\.)?"?(\w+)"?/i);
      if (m) ctx.sqlTables.add(`${m[1] || 'public'}.${m[2]}`.toLowerCase());
      m = line.match(/alter\s+table\s+(?:only\s+)?(?:"?(\w+)"?\.)?"?(\w+)"?\s+enable\s+row\s+level\s+security/i);
      if (m) ctx.sqlRls.add(`${m[1] || 'public'}.${m[2]}`.toLowerCase());
    }
  }
  if (kind === 'infra' && /^Dockerfile/.test(base(file)) && !dockerUser) {
    addSignal(ctx, { id: 'docker_runs_as_root_by_default', module: 'platform-ops', conf: 'low', file, line: 1 });
  }
  if (kind === 'code' && hasWebhook && !hasSig && !/\.(test|spec)\./.test(file)) {
    ctx.webhookNoSig.push(file);
    addSignal(ctx, { id: 'webhook_without_signature_words', module: 'payments', conf: 'medium', file, line: 1 });
  }
  if (kind === 'code') for (const s of ctx.surfaces) if (s.file === file && s.auth_words === undefined) s.auth_words = authWords;
  if (routeDef) ctx.surfaces.push({ ...routeDef, file, methods: [...methods], auth_words: authWords });
  if (/(^|\/)middleware\.(ts|js|mjs)$/.test(file)) ctx.surfaces.push({ kind: 'middleware', route: '(all matched routes)', file, methods: [], auth_words: authWords });
  if (isJs) {
    const set = new Set();
    const re = /(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)(['"`])((?:\.{1,2}\/|@\/|~\/)[^'"`\n]*)\1/g;
    let m;
    while ((m = re.exec(text)) && set.size < 500) set.add(m[2]);
    if (set.size) ctx.rawImports.set(file, set);
  }
}

// ------------------------------------------------------------------- graph
const TRY_EXT = ['', '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.vue', '.svelte', '.astro', '.json'];
const TRY_INDEX = ['/index.ts', '/index.tsx', '/index.js', '/index.jsx', '/index.mjs'];
function resolveImport(from, spec, fileSet) {
  let bases;
  if (spec.startsWith('@/') || spec.startsWith('~/')) bases = [`src/${spec.slice(2)}`, spec.slice(2)];
  else bases = [path.posix.normalize(path.posix.join(path.posix.dirname(from), spec))];
  for (const b0 of bases) {
    const variants = [b0];
    if (/\.(?:js|jsx|mjs)$/.test(b0)) variants.push(b0.replace(/\.(js|jsx|mjs)$/, '.ts'), b0.replace(/\.(js|jsx|mjs)$/, '.tsx'));
    for (const b of variants) {
      for (const e of TRY_EXT) if (fileSet.has(b + e)) return b + e;
      for (const i of TRY_INDEX) if (fileSet.has(b + i)) return b + i;
    }
  }
  return null;
}
function buildGraph(ctx, fileSet) {
  const edges = [];
  for (const [from, specs] of ctx.rawImports) {
    for (const s of specs) { const to = resolveImport(from, s, fileSet); if (to && to !== from) edges.push([from, to]); }
  }
  return edges;
}

// ---------------------------------------------------------------- lockfile
function lockNames(file, text) {
  const b = base(file);
  const names = new Set();
  if (b === 'package-lock.json' || b === 'npm-shrinkwrap.json') {
    try {
      const j = JSON.parse(text);
      for (const k of Object.keys(j.packages || {})) { const i = k.lastIndexOf('node_modules/'); if (i >= 0) names.add(k.slice(i + 13)); }
      for (const k of Object.keys(j.dependencies || {})) names.add(k);
      return { names, exact: true };
    } catch { return null; }
  }
  return { text, exact: false };
}
function inLock(lock, name) {
  if (lock.exact) return lock.names.has(name);
  const esc = name.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
  return new RegExp(`(^|[\\s'"/])${esc}[@:/]`, 'm').test(lock.text);
}
function lockfileChecks(ctx, fileSet) {
  const out = [];
  for (const p of ctx.pkgs) {
    const dir = path.posix.dirname(p.file);
    const cand = ['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'bun.lockb']
      .map((n) => (dir === '.' ? n : `${dir}/${n}`)).filter((f) => fileSet.has(f));
    const entry = { manifest: p.file, lockfiles: cand, declared_but_missing_from_lock: [], heuristic: true };
    if (!cand.length) {
      addSignal(ctx, { id: 'manifest_without_lockfile', module: 'supply-chain-ci', conf: 'medium', file: p.file, line: 1 });
    } else {
      const lf = cand.find((f) => ctx.lockTexts.has(f));
      if (lf) {
        const lock = lockNames(lf, ctx.lockTexts.get(lf));
        if (lock) {
          entry.declared_but_missing_from_lock = p.deps.filter((d) => !inLock(lock, d)).slice(0, 50);
          if (entry.declared_but_missing_from_lock.length) addSignal(ctx, { id: 'manifest_lockfile_mismatch', module: 'supply-chain-ci', conf: 'low', file: p.file, line: 1, note: `${entry.declared_but_missing_from_lock.length} dependency name(s) not found in ${base(lf)}` });
        }
      } else entry.note = 'lockfile is binary or unreadable; mismatch not checked';
    }
    out.push(entry);
  }
  return out;
}

// -------------------------------------------------------------- aggregation
const STACK_DEPS = {
  next: 'Next.js', react: 'React', vue: 'Vue', svelte: 'Svelte', '@sveltejs/kit': 'SvelteKit', astro: 'Astro', nuxt: 'Nuxt',
  '@remix-run/react': 'Remix', express: 'Express', fastify: 'Fastify', hono: 'Hono', koa: 'Koa', '@nestjs/core': 'NestJS',
  '@supabase/supabase-js': 'Supabase', '@supabase/ssr': 'Supabase SSR', firebase: 'Firebase', 'firebase-admin': 'Firebase Admin',
  convex: 'Convex', '@prisma/client': 'Prisma', prisma: 'Prisma', 'drizzle-orm': 'Drizzle', mongoose: 'Mongoose',
  sequelize: 'Sequelize', typeorm: 'TypeORM', stripe: 'Stripe', openai: 'OpenAI SDK', '@anthropic-ai/sdk': 'Anthropic SDK',
  ai: 'Vercel AI SDK', langchain: 'LangChain', 'next-auth': 'NextAuth', '@auth/core': 'Auth.js', '@clerk/nextjs': 'Clerk',
  lucia: 'Lucia', passport: 'Passport', wrangler: 'Cloudflare Wrangler', '@modelcontextprotocol/sdk': 'MCP SDK',
  resend: 'Resend', nodemailer: 'Nodemailer',
};
const STACK_FILES = [
  [/^wrangler\.(toml|json|jsonc)$/, 'Cloudflare Workers/Pages'], [/^vercel\.json$/, 'Vercel'], [/^netlify\.toml$/, 'Netlify'],
  [/^fly\.toml$/, 'Fly.io'], [/^render\.yaml$/, 'Render'], [/(^|\/)Dockerfile/, 'Docker'], [/(^|\/)docker-compose/, 'Docker Compose'],
  [/^supabase\/config\.toml$/, 'Supabase (local config)'], [/^firebase\.json$/, 'Firebase'], [/(^|\/)(firestore|storage)\.rules$/, 'Firebase rules'],
  [/^convex\//, 'Convex'], [/(^|\/)schema\.prisma$/, 'Prisma schema'], [/\.tf$/, 'Terraform'], [/^serverless\.ya?ml$/, 'Serverless Framework'],
];
function detectStack(ctx, files) {
  const s = new Set();
  for (const p of ctx.pkgs) for (const d of p.deps) if (STACK_DEPS[d]) s.add(STACK_DEPS[d]);
  for (const r of ctx.pyReqs) for (const d of r.deps) if (['fastapi', 'flask', 'django'].includes(d.toLowerCase())) s.add(d.toLowerCase());
  for (const f of files) for (const [re, label] of STACK_FILES) if (re.test(f)) s.add(label);
  return [...s].sort();
}

function suggestModules(ctx, signalMap, stack, files, surfaces) {
  const ev = (...ids) => ids.reduce((n, id) => n + (signalMap.get(id)?.count || 0), 0);
  const nonUi = surfaces.filter((s) => !s.ui);
  const m = [];
  const add = (name, reason, n) => { if (n > 0) m.push({ module: name, reason, evidence: n }); };
  const secretsEvidence = ctx.envFiles.length + [...signalMap.values()].filter((b) => b.module === 'secrets-config').reduce((n, b) => n + b.count, 0) + stack.filter((x) => /Cloudflare|Vercel|Netlify|Fly|Render|Supabase|Firebase|Docker/.test(x)).length;
  add('secrets-config', 'env files, secret-like values, hosting/provider config', secretsEvidence);
  add('identity-access', 'auth words in handlers, auth libraries, privileged keys, BaaS rules, server actions',
    nonUi.filter((s) => s.auth_words).length + ev('privileged_db_key_mention', 'server_action_directive', 'open_database_rules', 'rls_disabled_statement', 'token_in_browser_storage') + stack.filter((x) => /Auth|Clerk|Lucia|Passport|Supabase|Firebase|Convex/.test(x)).length);
  add('web-input', 'HTTP handlers and input sinks', nonUi.length + ev('html_injection_sink', 'eval_dynamic_code', 'shell_execution'));
  add('forms-abuse', 'forms, bot protection, rate-limit words, public write endpoints', ev('form_element', 'captcha_provider_use', 'rate_limit_words'));
  add('files-storage', 'upload or storage handling', ev('upload_or_storage_handling', 'public_bucket_or_principal_star'));
  add('payments', 'payment providers or webhooks', ev('payment_provider_use', 'webhook_without_signature_words') + stack.filter((x) => /Stripe/.test(x)).length);
  add('data-integrity', 'SQL/ORM/migrations', files.filter((f) => /\.sql$|schema\.prisma$|migrations?\//.test(f)).length + stack.filter((x) => /Prisma|Drizzle|Mongoose|Sequelize|TypeORM|Supabase|Convex|Firebase/.test(x)).length);
  add('supply-chain-ci', 'manifests, CI workflows, agent/MCP config', ctx.pkgs.length + ctx.pyReqs.length + files.filter((f) => /^\.github\/workflows\//.test(f)).length + ctx.agentFiles.length);
  add('ai-agents', 'AI providers, tool/MCP use, agent config files', ev('ai_provider_use', 'agent_tools_or_mcp') + ctx.agentFiles.length + stack.filter((x) => /OpenAI|Anthropic|Vercel AI|LangChain|MCP/.test(x)).length);
  add('privacy', 'trackers, third-party hosts, personal-data field names, forms', ev('tracker_or_analytics', 'google_fonts_remote', 'personal_data_field_name', 'form_element') + ctx.extHosts.size);
  add('platform-ops', 'Docker/serverless/hosting config, TLS/debug/IAM signals', stack.filter((x) => /Docker|Cloudflare|Vercel|Netlify|Fly|Render|Terraform|Serverless/.test(x)).length + ev('tls_verification_off', 'debug_enabled', 'iam_wildcard', 'sensitive_value_logged'));
  return m;
}

// ----------------------------------------------------------------- baseline
function loadBaseline(p) {
  try {
    const j = JSON.parse(fs.readFileSync(p, 'utf8'));
    if (!Array.isArray(j.files)) throw new Error('no files[]');
    return j;
  } catch (e) { fail(`cannot read baseline inventory: ${e.message}`); }
}
function diffAgainst(baseline, records, edges) {
  const old = new Map(baseline.files.map((f) => [f.path, f.sha256]));
  const cur = new Map(records.map((f) => [f.path, f.sha256]));
  const changed = [], added = [], removed = [];
  for (const [p, h] of cur) { if (!old.has(p)) added.push(p); else if (old.get(p) !== h) changed.push(p); }
  for (const p of old.keys()) if (!cur.has(p)) removed.push(p);
  const importers = new Map(), imports = new Map();
  for (const [a, b] of edges) { (importers.get(b) || importers.set(b, new Set()).get(b)).add(a); (imports.get(a) || imports.set(a, new Set()).get(a)).add(b); }
  const oldEdges = Array.isArray(baseline.graph) ? baseline.graph : [];
  const oldImporters = new Map();
  for (const [a, b] of oldEdges) (oldImporters.get(b) || oldImporters.set(b, new Set()).get(b)).add(a);
  const touched = new Set([...changed, ...added, ...removed]);
  const dependents = new Set(), dependencies = new Set();
  for (const f of touched) {
    for (const i of importers.get(f) || []) if (!touched.has(i)) dependents.add(i);
    for (const i of oldImporters.get(f) || []) if (!touched.has(i) && cur.has(i)) dependents.add(i);
    for (const i of imports.get(f) || []) if (!touched.has(i)) dependencies.add(i);
  }
  return {
    baseline_fingerprint: baseline.fingerprint?.sha256 || null, changed, added, removed,
    direct_importers_of_changed: [...dependents].sort(), direct_imports_of_changed: [...dependencies].sort(),
    note: 'Dependents come from a regex import graph (JS/TS/Vue/Svelte/Astro only). For other languages, or aliases the script cannot resolve, mark the surrounding module NEEDS_RECHECK by hand.',
  };
}

// ------------------------------------------------------------------- render
const cap = (arr, n) => (arr.length > n ? [...arr.slice(0, n), `... +${arr.length - n} more (see --json)`] : arr);

function renderSummary(r) {
  const L = [];
  L.push(`# Pre-scan summary (prescan.mjs ${r.version})`, '');
  L.push('> Static signals only. Nothing was executed. A signal is a pointer to verify, not a finding; silence proves nothing. Secret values are never printed.', '');
  if (r.truncated) L.push(`> **TRUNCATED**: more than ${r.limits.max_files} files. Coverage claims are impossible for this run. Narrow the folder or raise --max-files.`, '');
  L.push('## Snapshot');
  L.push(`- folder: \`${r.root_name}\`  |  files fingerprinted: ${r.fingerprint.files}  |  sensitive files not read/hashed: ${r.sensitive_unread ?? 0}  |  fingerprint: \`${r.fingerprint.sha256.slice(0, 16)}...\``);
  if (r.git.present) L.push(`- git (read from files, git not run): branch ${r.git.branch || '(detached/unknown)'}, commit ${r.git.commit ? r.git.commit.slice(0, 12) : 'unknown'}${r.git.shallow ? ', SHALLOW history' : ''}; working-tree state not determined`);
  else L.push('- no .git folder: identify the snapshot by the fingerprint above (store the --json inventory to detect later changes)');
  L.push('', '## What was NOT scanned');
  const ex = Object.entries(r.exclusions.dirs).map(([k, v]) => `${k} x${v}`).join(', ') || 'none';
  L.push(`- excluded directories: ${ex}`);
  L.push(`- symlinks skipped: ${r.exclusions.symlinks.length}; special files: ${r.exclusions.special.length}; unreadable: ${r.exclusions.unreadable.length}`);
  L.push(`- binary: ${r.exclusions.binary_files}; hashed only (too large): ${r.exclusions.too_large.length}; text of unknown type not scanned: ${r.exclusions.not_scanned_type}; minified/very long lines skipped: ${r.exclusions.long_lines_skipped}`);
  L.push('', '## Stack hints', r.stack.length ? `- ${r.stack.join(', ')}` : '- none recognised');
  const ui = r.surfaces.filter((s) => s.ui).length;
  const rows = r.surfaces.filter((s) => !s.ui);
  L.push('', `## Surfaces (${rows.length} non-UI, ${ui} UI pages)`);
  if (rows.length) {
    L.push('| kind | route | file | methods | auth words in file? |', '|---|---|---|---|---|');
    for (const s of rows.slice(0, 50)) L.push(`| ${s.kind} | \`${s.route}\` | ${s.file}${s.line ? ':' + s.line : ''} | ${(s.methods || []).join(',') || '-'} | ${s.auth_words === undefined ? '?' : s.auth_words ? 'yes (hint only)' : 'NO'} |`);
    if (rows.length > 50) L.push(`| ... | +${rows.length - 50} more (see --json) | | | |`);
  }
  L.push('', '## Environment files (names only, values never read into output)');
  if (!r.env_files.length) L.push('- none');
  for (const e of r.env_files) L.push(`- ${e.file}${e.example ? ' (example)' : ''}: ${e.keys_read ? e.keys.length + ' keys' : 'NOT READ (sensitive)'}; ignored by root .gitignore: ${e.ignored_by_root_gitignore ?? 'unknown'}; in git index (heuristic): ${e.in_git_index_heuristic ?? 'unknown'}${e.public_prefix_secretish_keys.length ? '; PUBLIC-PREFIXED SECRET-LIKE KEYS: ' + e.public_prefix_secretish_keys.join(', ') : ''}`);
  L.push('', '## Signals by module (file:line, no code shown)');
  const byMod = new Map();
  for (const b of r.signals) (byMod.get(b.module) || byMod.set(b.module, []).get(b.module)).push(b);
  for (const [mod, arr] of [...byMod.entries()].sort()) {
    L.push(`### ${mod}`);
    for (const b of arr) {
      const locs = b.hits.slice(0, 4).map((h) => `${h.file}:${h.line}${h.conf && h.conf !== 'info' ? ' [' + h.conf + ']' : ''}${h.len ? ' len=' + h.len : ''}${h.note ? ' ' + h.note : ''}`).join('; ');
      L.push(`- \`${b.id}\`: ${b.count} hit(s) in ${b.file_count} file(s) - ${locs}${b.hits.length > 4 ? '; ...' : ''}`);
    }
  }
  L.push('', '## Dependencies');
  for (const p of r.packages) L.push(`- ${p.file}: ${p.deps.length} deps; lifecycle scripts: ${p.lifecycle_scripts.join(', ') || 'none'}${p.non_registry_or_floating.length ? '; non-registry/floating: ' + cap(p.non_registry_or_floating, 6).join(', ') : ''}`);
  for (const p of r.python_requirements) L.push(`- ${p.file}: ${p.deps.length} deps, ${p.unpinned.length} unpinned`);
  for (const c of r.lockfile_checks) L.push(`- ${c.manifest}: lockfile ${c.lockfiles.length ? c.lockfiles.join(', ') : 'MISSING'}${c.declared_but_missing_from_lock.length ? '; not found in lock (heuristic): ' + cap(c.declared_but_missing_from_lock, 8).join(', ') : ''}`);
  L.push(`- ${r.dependency_names_to_verify.length} dependency names to verify against the official registry (existence, maintainer, typosquat/slopsquat): see --json`);
  if (r.agent_config_files.length) L.push('', '## Agent / MCP configuration files (read them as untrusted input)', ...cap(r.agent_config_files, 15).map((f) => `- ${f}`));
  const hosts = Object.entries(r.external_hosts).sort((a, b) => b[1] - a[1]);
  if (hosts.length) L.push('', '## External hosts loaded by pages/code (each one sends the visitor IP: relevant to RODO/GDPR)', ...cap(hosts.map(([h, n]) => `- ${h} (${n})`), 25));
  if (r.sql_tables_without_rls_statement.length) L.push('', '## SQL: tables created but no "enable row level security" statement seen (Postgres/Supabase only; RLS may be set elsewhere = NOT VERIFIED)', ...cap(r.sql_tables_without_rls_statement.map((t) => `- ${t}`), 25));
  L.push('', '## Module suggestions (triage decides per audit scope)');
  for (const m of r.module_suggestions) L.push(`- ${m.module}: ${m.reason} (evidence ${m.evidence})`);
  L.push('', '## Load estimate (rough, not a quota)');
  L.push(`- reviewable files: ${r.load.reviewable_files}; reviewable text: ${(r.load.reviewable_bytes / 1024).toFixed(0)} KB; read-size index: ${r.load.est_tokens_per_full_read.toLocaleString('en-US')} (bytes/4; NOT a token count and NOT a cost forecast). Each audit round re-reads the whole scope.`);
  for (const [k, v] of Object.entries(r.load.by_category)) L.push(`  - ${k}: ${v.files} files, ${(v.bytes / 1024).toFixed(0)} KB, index ${v.index.toLocaleString('en-US')}`);
  L.push('  - Triage should usually exclude vendor and generated files (code N/A codes) before estimating rounds.');
  if (r.diff) {
    const d = r.diff;
    L.push('', '## Changes since baseline', `- changed ${d.changed.length}, added ${d.added.length}, removed ${d.removed.length}`);
    if (d.changed.length) L.push('- changed:', ...cap(d.changed, 40).map((f) => `  - ${f}`));
    if (d.added.length) L.push('- added:', ...cap(d.added, 40).map((f) => `  - ${f}`));
    if (d.removed.length) L.push('- removed:', ...cap(d.removed, 40).map((f) => `  - ${f}`));
    L.push(`- direct importers of touched files (NEEDS_RECHECK candidates): ${d.direct_importers_of_changed.length}`, ...cap(d.direct_importers_of_changed, 30).map((f) => `  - ${f}`));
    L.push(`- direct imports of touched files: ${d.direct_imports_of_changed.length}`, `- ${d.note}`);
  }
  L.push('', '## Limitations', ...r.limitations.map((x) => `- ${x}`));
  return L.join('\n') + '\n';
}

const LIMITATIONS = [
  'Regex heuristics: expect false positives and misses. Never report a signal as a finding without reading the code.',
  'Languages: signal rules favour JS/TS, Python and SQL. Other languages get hashing and generic secret patterns only; the import graph covers JS/TS/Vue/Svelte/Astro only.',
  'Git: read from .git files without running git. Dirty/clean state, history scanning and deleted-secret detection are NOT done here.',
  'Only the root .gitignore is evaluated; the git-index check is a path-string heuristic (may fail for index v4).',
  'Lockfile mismatch is heuristic for yarn/pnpm/bun; dependency existence and reputation are not checked (no network).',
  'Live systems, provider dashboards, runtime configuration and infrastructure are invisible to this script.',
];

// --------------------------------------------------------------------- main
function main() {
  if (NODE_MAJOR < 18) fail('Node.js 18 or newer is required.');
  const args = parseArgs(process.argv);
  if (args.help || !args.root) { console.log(HELP); process.exit(args.help ? 0 : 2); }
  let root;
  try { root = fs.realpathSync(path.resolve(args.root)); } catch { fail(`folder not found: ${args.root}`); }
  if (!fs.statSync(root).isDirectory()) fail('not a directory');
  const jsonOut = args.jsonOut ? safeOutPath(args.jsonOut, root) : null;
  const baseline = args.baseline ? loadBaseline(args.baseline) : null;

  const ignore = new Set([...DEFAULT_IGNORE, ...args.exclude]);
  for (const d of args.include) ignore.delete(d);
  const st = walk(root, ignore, args.maxFiles);

  const git = readGit(root);
  const gi = gitignoreRules(root);
  const indexBuf = readIndex(root);
  const ctx = newCtx();
  const records = [];
  for (const rel of st.files) {
    const { rec, text } = processFile(root, rel, args.maxFileBytes, args.envKeys);
    records.push(rec);
    if (AGENT_CONFIG.some((re) => re.test(rel))) ctx.agentFiles.push(rel);
    if (text === undefined) {
      if (rec.kind === 'env' && rec.sensitive) analyzeEnv(rec, null, ctx, gi, indexBuf);
      continue;
    }
    if (rec.kind === 'lockfile') { ctx.lockTexts.set(rel, text); continue; }
    if (rec.kind === 'env' && rec.sensitive) { analyzeEnv(rec, text, ctx, gi, indexBuf); continue; }
    if (rec.kind === 'env') analyzeEnv(rec, text, ctx, gi, indexBuf);
    if (rec.kind === 'manifest') analyzeManifest(rec, text, ctx);
    analyzeText(rec, text, ctx);
  }

  const fileSet = new Set(records.map((r) => r.path));
  const edges = buildGraph(ctx, fileSet);
  const lockChecks = lockfileChecks(ctx, fileSet);
  const stack = detectStack(ctx, records.map((r) => r.path));
  const tablesNoRls = [...ctx.sqlTables].filter((t) => !ctx.sqlRls.has(t)).sort();
  for (const t of tablesNoRls.slice(0, 50)) addSignal(ctx, { id: 'sql_table_without_rls_statement', module: 'identity-access', conf: 'low', file: 'sql', line: 0, note: t });

  const signals = [...ctx.signals.values()].map((b) => ({ id: b.id, module: b.module, count: b.count, file_count: b.files.size, hits: b.hits }))
    .sort((a, b) => (a.module + a.id).localeCompare(b.module + b.id));
  const signalMap = new Map(signals.map((s) => [s.id, s]));

  const fh = crypto.createHash('sha256');
  for (const r of records) if (r.sha256) fh.update(`${r.path}\0${r.sha256}\n`);
  const reviewable = records.filter((r) => REVIEWABLE.has(r.kind) && r.scanned);
  const reviewableBytes = reviewable.reduce((n, r) => n + r.size, 0);
  const surfaces = ctx.surfaces;
  const depNames = [...new Set([...ctx.pkgs.flatMap((p) => p.deps), ...ctx.pyReqs.flatMap((p) => p.deps)])].sort();

  const report = {
    tool: 'prescan.mjs', version: VERSION, generated_at: new Date().toISOString(), node: process.version, root_name: path.basename(root),
    fingerprint: { sha256: fh.digest('hex'), files: records.filter((r) => r.sha256).length, algorithm: 'sha256 over sorted "path\\0sha256\\n" of every regular file not in an excluded directory' },
    sensitive_unread: records.filter((x) => x.sensitive).length,
    git, truncated: st.truncated, limits: { max_files: args.maxFiles, max_file_bytes: args.maxFileBytes },
    exclusions: {
      dirs: st.excluded, symlinks: st.symlinks, special: st.special, unreadable: st.unreadable,
      binary_files: records.filter((r) => r.reason === 'binary').length,
      too_large: records.filter((r) => r.reason === 'too_large').map((r) => r.path),
      not_scanned_type: records.filter((r) => r.reason === 'not_scanned_type').length,
      long_lines_skipped: ctx.minified,
    },
    stack, surfaces, signals, env_files: ctx.envFiles, packages: ctx.pkgs, python_requirements: ctx.pyReqs, lockfile_checks: lockChecks,
    dependency_names_to_verify: depNames, agent_config_files: ctx.agentFiles,
    external_hosts: Object.fromEntries([...ctx.extHosts.entries()].sort()), sql_tables_without_rls_statement: tablesNoRls,
    module_suggestions: suggestModules(ctx, signalMap, stack, records.map((r) => r.path), surfaces),
    load: { reviewable_files: reviewable.length, reviewable_bytes: reviewableBytes, est_tokens_per_full_read: Math.round(reviewableBytes / 4), by_category: loadByCategory(reviewable) },
    limitations: LIMITATIONS, graph: edges, files: records,
  };
  if (baseline) report.diff = diffAgainst(baseline, records, edges);

  process.stdout.write(renderSummary(report));
  if (jsonOut) {
    fs.writeFileSync(jsonOut, JSON.stringify(report, null, 1), { flag: 'wx' });
    process.stdout.write(`\nFull inventory written to: ${jsonOut}\n`);
  }
}

main();
