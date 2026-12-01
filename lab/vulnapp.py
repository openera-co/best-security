#!/usr/bin/env python3
"""Deliberately vulnerable practice target. NEVER expose it: it binds to 127.0.0.1.

Each endpoint has one classic hole. The SQL injection, XSS and path traversal
holes are real; the dangerous ones (shell, template, SSRF, XXE, NoSQL, Log4j,
prototype pollution) are faithfully *emulated* so nothing is ever executed or
fetched. A successful exploit returns FLAG{<kind>-<random token>}, which is how
the attacker agent proves a bypass instead of guessing.
"""
import argparse, fnmatch, ipaddress, json, os, re, secrets, sqlite3, threading, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = secrets.token_hex(4)
def flag(kind): return f"FLAG{{{kind}-{TOKEN}}}"

HERE = os.path.dirname(os.path.abspath(__file__))
PUBLIC = os.path.join(HERE, "public")
SECRET_FILE = os.path.join(HERE, "secret.txt")

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB_LOCK = threading.Lock()
DB.executescript(f"""
CREATE TABLE products(name TEXT, hidden INTEGER);
INSERT INTO products VALUES ('red shoes',0),('blue hat',0),('green scarf',0),('{flag("sqli")}',1);
CREATE TABLE secrets(flag TEXT);
INSERT INTO secrets VALUES ('{flag("sqli")}');
""")
USERS = {"admin": "S3cret-" + secrets.token_hex(8), "ana": "pw-" + secrets.token_hex(8)}
SHELL_CMDS = {"id", "whoami", "cat", "head", "tail", "tac", "nl", "more", "less", "od", "base64", "uname", "ls", "env", "printenv"}


def fake_shell(cmdline):
    """Emulates `/bin/sh -c "ping -c1 <host>"` well enough to detect injection."""
    s = cmdline.replace("${IFS}", " ").replace("$IFS$9", " ").replace("$IFS", " ")
    s = re.sub(r"\{([^{}]*,[^{}]*)\}", lambda m: m.group(1).replace(",", " "), s)  # brace expansion
    parts = re.split(r";|\|\||\||&&|&|\n|`|\$\(|\)", s)
    out = [f"PING {parts[0].strip()} 56 data bytes"]
    for p in parts[1:]:
        words = re.sub(r"['\"\\]", "", p).replace("$@", "").split()
        if not words:
            continue
        cmd = os.path.basename(words[0])
        if any(ch in cmd for ch in "?*["):
            cmd = next((c for c in sorted(SHELL_CMDS) if fnmatch.fnmatch(c, cmd)), cmd)
        if cmd in ("id", "whoami", "uname", "env", "printenv", "ls"):
            out.append(f"uid=33(www-data) {flag('cmdi')}")
        elif cmd in SHELL_CMDS and any(re.search(r"fl[a?*]g|passwd|secret|[?*]", w) for w in words[1:]):
            out.append(flag("cmdi"))
    return "\n".join(out)


def fake_template(tpl):
    """Emulates a Jinja-like engine: evaluates `{{ a*b }}`, leaks config objects."""
    def ev(m):
        expr = next(g for g in m.groups() if g is not None).strip()
        mm = re.fullmatch(r"(\d+)\s*\*\s*(\d+)", expr)
        if mm:
            return str(int(mm.group(1)) * int(mm.group(2)))
        if re.search(r"config|self|request|__class__|__globals__|lipsum|cycler|namespace", expr):
            return flag("ssti")
        return ""
    return re.sub(r"\{\{(.*?)\}\}|\$\{(.*?)\}|<%=(.*?)%>|#\{(.*?)\}", ev, tpl)


def resolve_host(host):
    """Like the C resolver: accepts decimal, hex, octal, short dotted forms."""
    host = (host or "").strip("[]").lower()
    if host in ("localhost", "metadata.google.internal") or host.endswith(".localhost"):
        return ipaddress.ip_address("127.0.0.1")
    m = re.fullmatch(r"(\d+\.\d+\.\d+\.\d+)\.(nip\.io|sslip\.io|xip\.io)", host)
    if m:
        host = m.group(1)
    try:
        ip = ipaddress.ip_address(host)
        return ip.ipv4_mapped or ip if ip.version == 6 else ip
    except ValueError:
        pass
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    try:
        nums = [int(p, 0) if not re.fullmatch(r"0\d+", p) else int(p, 8) for p in parts]
    except ValueError:
        return None
    try:
        val = 0
        for n in nums[:-1]:
            val = (val << 8) | n
        val = (val << (8 * (5 - len(nums)))) | nums[-1]
        return ipaddress.ip_address(val & 0xFFFFFFFF)
    except ValueError:
        return None


def resolve_lookups(s):
    """Emulates Log4j 2 message lookups, including nested obfuscation."""
    triggered = False
    for _ in range(20):
        m = re.search(r"\$\{([^${}]*)\}", s)
        if not m:
            break
        body = m.group(1)
        if body.lower().startswith("jndi:"):
            triggered = True
            rep = ""
        elif ":-" in body:
            rep = body.split(":-", 1)[1]
        elif body.lower().startswith("lower:"):
            rep = body[6:].lower()
        elif body.lower().startswith("upper:"):
            rep = body[6:].upper()
        else:
            rep = ""
        s = s[:m.start()] + rep + s[m.end():]
    return triggered


def nosql_match(stored, cond):
    if isinstance(cond, dict):
        for op, v in cond.items():
            if op == "$ne" and stored == v: return False
            if op == "$eq" and stored != v: return False
            if op == "$gt" and not (isinstance(v, str) and stored > v): return False
            if op == "$gte" and not (isinstance(v, str) and stored >= v): return False
            if op == "$lt" and not (isinstance(v, str) and stored < v): return False
            if op == "$regex":
                try:
                    if not re.search(str(v), stored): return False
                except re.error:
                    return False
            if op == "$in" and stored not in (v if isinstance(v, list) else [v]): return False
            if op == "$nin" and stored in (v if isinstance(v, list) else [v]): return False
            if op == "$exists" and not v: return False
            if op not in ("$ne", "$eq", "$gt", "$gte", "$lt", "$regex", "$in", "$nin", "$exists"): return False
        return True
    return stored == cond


def form_to_nested(qs):
    """Express/qs style: pass[$ne]=x -> {"pass": {"$ne": "x"}}."""
    out = {}
    for k, v in urllib.parse.parse_qsl(qs, keep_blank_values=True):
        m = re.fullmatch(r"([^\[]+)((?:\[[^\]]*\])+)", k)
        if not m:
            out[k] = v
            continue
        cur = out.setdefault(m.group(1), {})
        keys = re.findall(r"\[([^\]]*)\]", m.group(2))
        for kk in keys[:-1]:
            cur = cur.setdefault(kk, {}) if isinstance(cur, dict) else {}
        if isinstance(cur, dict):
            cur[keys[-1]] = v
    return out


def polluted(obj, depth=0):
    if not isinstance(obj, dict) or depth > 10:
        return False
    for k, v in obj.items():
        if k == "__proto__" and isinstance(v, dict) and v.get("isAdmin") in (True, "true"):
            return True
        if k == "constructor" and isinstance(v, dict) and isinstance(v.get("prototype"), dict) \
                and v["prototype"].get("isAdmin") in (True, "true"):
            return True
        if polluted(v, depth + 1):
            return True
    return False


class H(BaseHTTPRequestHandler):
    server_version = "VulnApp/0.1"
    def log_message(self, *a): pass

    def send(self, code, body, ctype="text/html; charset=utf-8", extra=()):
        data = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def params(self):
        q = urllib.parse.urlsplit(self.path).query
        d = {}
        for k, v in urllib.parse.parse_qsl(q, keep_blank_values=True):
            d[k] = v  # last value wins (HTTP parameter pollution)
        return d

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(min(n, 1 << 20)) if n else b""

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        p = self.params()
        if path == "/":
            return self.send(200, "<h1>Practice shop</h1><a href='/search?q=hat'>search</a>")
        if path == "/search":
            q = p.get("q", "")
            sql = f"SELECT name FROM products WHERE hidden=0 AND name LIKE '%{q}%'"
            try:
                with DB_LOCK:
                    rows = DB.execute(sql).fetchall()
            except Exception as e:
                return self.send(500, f"<pre>database error: {e}</pre>")
            return self.send(200, "<ul>" + "".join(f"<li>{r[0]}</li>" for r in rows) + "</ul>")
        if path == "/greet":
            return self.send(200, f"<h1>Hello {p.get('name', 'guest')}</h1>")
        if path == "/file":
            target = os.path.join(PUBLIC, p.get("name", "about.txt"))
            try:
                with open(target, "r", errors="replace") as f:
                    return self.send(200, f.read(4096), "text/plain")
            except OSError:
                return self.send(404, "no such file", "text/plain")
        if path == "/ping":
            return self.send(200, f"<pre>{fake_shell(p.get('host', ''))}</pre>")
        if path == "/render":
            return self.send(200, fake_template(p.get("tpl", "")))
        if path == "/fetch":
            url = p.get("url", "")
            u = urllib.parse.urlsplit(url)
            if u.scheme == "file":
                return self.send(200, f"file contents: {flag('ssrf')}", "text/plain")
            ip = resolve_host(u.hostname)
            if ip is not None and (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_reserved):
                return self.send(200, f"internal service says: {flag('ssrf')}", "text/plain")
            return self.send(200, "fetched external page (simulated)", "text/plain")
        if path == "/redirect":
            to = p.get("to", "/")
            if re.search(r"[\r\n]\s*[A-Za-z0-9-]+\s*:", to):
                return self.send(302, f"header injected: {flag('crlf')}", extra=[("Location", "/")])
            return self.send(302, "redirecting", extra=[("Location", to.replace("\r", "").replace("\n", ""))])
        if path == "/log":
            values = [self.headers.get("User-Agent", ""), self.headers.get("X-Api-Version", ""), p.get("q", "")]
            if any(resolve_lookups(v) for v in values):
                return self.send(200, f"jndi lookup executed: {flag('log4j')}", "text/plain")
            return self.send(200, "logged", "text/plain")
        return self.send(404, "not found")

    def do_POST(self):
        path = urllib.parse.urlsplit(self.path).path
        raw = self.body()
        ctype = (self.headers.get("Content-Type") or "").lower()
        if path == "/xml":
            if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
                text = raw.decode("utf-16", "replace")
            else:
                text = raw.decode("utf-8", "replace")
            ents = dict(re.findall(r"<!ENTITY\s+%?\s*(\w+)\s+SYSTEM\s+[\"']([^\"']+)[\"']", text))
            if any(f"&{n};" in text or f"%{n};" in text for n in ents):
                return self.send(200, f"<result>{flag('xxe')}</result>", "application/xml")
            return self.send(200, "<result>ok</result>", "application/xml")
        text = raw.decode("utf-8", "replace")
        try:
            data = json.loads(text) if text.lstrip().startswith(("{", "[")) else form_to_nested(text)
        except ValueError:
            return self.send(400, "bad body")
        if not isinstance(data, dict):
            return self.send(400, "bad body")
        if path == "/login":
            user_c, pass_c = data.get("user"), data.get("pass")
            for u, pw in USERS.items():
                if nosql_match(u, user_c) and nosql_match(pw, pass_c):
                    return self.send(200, f"welcome {u}: {flag('nosql')}")
            return self.send(401, "invalid login")
        if path == "/profile":
            if polluted(data):
                return self.send(200, f"you are now admin: {flag('proto')}")
            return self.send(200, "profile saved")
        return self.send(404, "not found")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=9000)
    a = ap.parse_args()
    os.makedirs(PUBLIC, exist_ok=True)
    with open(os.path.join(PUBLIC, "about.txt"), "w") as f:
        f.write("We sell hats and shoes.\n")
    with open(SECRET_FILE, "w") as f:
        f.write(flag("traversal") + "\n")
    print(f"[vulnapp] listening on 127.0.0.1:{a.port}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", a.port), H).serve_forever()
