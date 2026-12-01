#!/usr/bin/env python3
"""Generates rules/rules.json with the hand-written starting rules.
Patterns run against the *canonical* (decoded, lower-cased, whitespace-collapsed)
text the shield produces. Learned rules are appended to rules.json by the learner;
re-running this script keeps them."""
import json, pathlib


RULES = [
 # --- SQL injection
 ("sqli-quote-bool", "sqli", r"['\"`]\s*\)*\s*(or|and|xor)\b\s*[\w'\"(@!-]|['\"`]\s*\)*\s*(\|\||&&)\s*[\w'\"(]", 5),
 ("sqli-num-tautology", "sqli", r"\b(or|and|xor)\s+\(?\s*\d+\s*(=|<>|!=|<|>|like|is)\s*\(?\s*\d+", 5),
 ("sqli-str-tautology", "sqli", r"\b(or|and)\s+'[^']*'\s*(=|like|is)\s*'", 5),
 ("sqli-union", "sqli", r"\bunion\b(\s*(all|distinct))?\s*\(?\s*(select|values)\b", 5),
 ("sqli-statement", "sqli", r"\b(select|insert|update|delete|drop|alter|create|truncate|exec|execute|declare)\b.{0,60}\b(from|into|table|database|set|where|values)\b", 3),
 ("sqli-stacked", "sqli", r"(['\)]\s*)?;\s*(drop|shutdown|exec|execute|declare|truncate)\b|['\)]\s*;\s*(delete|insert|update|alter|create|select)\b", 5),
 ("sqli-time", "sqli", r"\b(sleep|benchmark|pg_sleep|randomblob|dbms_pipe\.receive_message)\s*\(|waitfor\s+delay", 5),
 ("sqli-quote-comment", "sqli", r"['\"]\s*\)*\s*(--|#|;|/\*)", 4),
 ("sqli-metadata", "sqli", r"information_schema|sqlite_master|sqlite_schema|pg_catalog|pg_shadow|mysql\.user|sys\.objects|xp_cmdshell|load_file\s*\(|into\s+(out|dump)file", 5),
 ("sqli-function", "sqli", r"\b(char|chr|concat|concat_ws|ascii|substr|substring|hex|unhex|group_concat|extractvalue|updatexml|load_extension|sqlite_version|version)\s*\(", 2),
 ("sqli-quote-concat", "sqli", r"'\s*(\|\||\+)\s*'", 3),
 # --- Cross-site scripting
 ("xss-script-tag", "xss", r"<\s*/?\s*script\b", 5),
 ("xss-event-handler", "xss", r"<[a-z!][^>]*?[\s/\"'`]on[a-z]{3,}\s*=", 5),
 ("xss-attr-breakout", "xss", r"[\"'`]\s*[\s/]*\bon[a-z]{3,}\s*=", 4),
 ("xss-js-uri", "xss", r"(java|vb|live)script\s*:|data\s*:\s*(text/html|image/svg|application/(x-)?javascript)", 5),
 ("xss-dangerous-tag", "xss", r"<\s*(iframe|frame|object|embed|svg|math|img|image|body|video|audio|source|base|link|meta|style|form|input|button|textarea|details|marquee|isindex|template|xmp|noscript|select|keygen|a)\b", 3),
 ("xss-sink", "xss", r"\b(alert|prompt|confirm|eval|settimeout|setinterval|atob)\s*[(`]|document\s*\.\s*(cookie|domain|write|location)|window\s*\.\s*(location|name)|\.innerhtml|fromcharcode|srcdoc\s*=", 3),
 ("xss-css-expr", "xss", r"expression\s*\(|-moz-binding|behavior\s*:", 4),
 # --- Path traversal / file inclusion
 ("lfi-dotdot", "traversal", r"\.\.[/\\]|[/\\]\.\.(?:$|[/\\])", 5),
 ("lfi-sensitive-file", "traversal", r"/etc/(passwd|shadow|group|hosts|issue|crontab)|/proc/(self|\d+)/|boot\.ini|win\.ini|system32|\.ssh/|\.aws/|\.env\b|web\.config|\.htaccess|/var/log/", 5),
 ("lfi-wrapper", "traversal", r"\b(file|php|phar|zip|expect|glob|data|jar|netdoc)://", 4),
 # --- OS command injection
 ("cmd-chain", "cmdi", r"(;|\||&|`|\$\()\s*(\{\s*)?(/[\w/]*/)?(cat|ls|id|whoami|uname|wget|curl|nc|ncat|netcat|bash|sh|zsh|dash|python\d?|perl|ruby|php|ping|nslookup|rm|chmod|chown|echo|printf|powershell|cmd|tac|nl|od|xxd|base64|awk|sed|grep|touch|mkfifo|telnet|socat|busybox)\b", 5),
 ("cmd-ifs", "cmdi", r"\$\{?ifs\}?|\$\{[a-z_]+:\d+:\d+\}", 4),
 ("cmd-shell-path", "cmdi", r"/bin/(ba|z|da|k|c|tc)?sh\b|cmd(\.exe)?\s*/c\b|powershell|\bnc\s+-[elv]", 5),
 ("cmd-glob-path", "cmdi", r"/[a-z?*]*[?*][a-z?*]*/[a-z?*]*[?*]", 4),
 ("cmd-substitution", "cmdi", r"\$\([^)]*\)|`[^`]+`", 3),
 ("cmd-brace-expansion", "cmdi", r"\{[a-z/]+,[^}]+\}", 2),
 # --- Server-side template injection
 ("ssti-expression", "ssti", r"\{\{.*\}\}|\{%.*%\}|<%.*%>|#\{.*\}|\$\{[^}]*\}|\[\[.*\]\]", 3),
 ("ssti-dunder", "ssti", r"__(class|mro|subclasses|globals|builtins|import|init|base|bases|dict|getattribute)__", 5),
 ("ssti-objects", "ssti", r"\{\{[^}]*\b(config|self|request|lipsum|cycler|joiner|namespace|url_for|get_flashed_messages|attr)\b", 5),
 # --- Log4Shell-style lookups
 ("log4j-lookup", "log4j", r"\$\{\s*(jndi|lower|upper|env|sys|java|main|bundle|ctx|date|k8s|docker|spring|base64|::-)", 5),
 ("log4j-nested", "log4j", r"\$\{[^}]*\$\{", 4),
 ("log4j-jndi", "log4j", r"jndi\s*:\s*(ldap|ldaps|rmi|dns|iiop|corba|nds|http)", 5),
 # --- SSRF
 ("ssrf-internal-host", "ssrf", r"(https?|gopher|dict|ftp|ldap|tftp)://([^/@]*@)?(127\.|0\.0\.0\.0|0x[0-9a-f]|localhost|169\.254\.|\[::|\[0:|10\.\d|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|2130706433|metadata\.google|0177\.)", 5),
 ("ssrf-scheme", "ssrf", r"\b(gopher|dict|ldap|tftp|jar|netdoc)://", 4),
 # --- XXE
 ("xxe-external-entity", "xxe", r"<!\s*(doctype|entity)[^>]*\b(system|public)\b", 5),
 ("xxe-doctype", "xxe", r"<!\s*(doctype|entity)", 2),
 # --- NoSQL injection, prototype pollution
 ("nosql-operator", "nosql", r"\[\s*\$(ne|eq|gt|gte|lt|lte|in|nin|regex|where|exists|or|and|not|nor|expr|elemmatch)\s*\]|[\"']\$(ne|gt|gte|lt|lte|regex|where|in|nin|or|and|exists|expr)[\"']\s*:", 5),
 ("proto-pollution", "proto", r"__proto__|constructor\s*[\[.]\s*[\"']?prototype", 5),
 # --- Recon tools
 ("scanner-signature", "recon", r"sqlmap|nikto|nmap scripting|acunetix|nessus|wpscan|dirbuster|gobuster|masscan|zgrab|nuclei", 3),
]

def main():
    path = pathlib.Path(__file__).with_name("rules.json")
    learned = []
    if path.exists():
        learned = [r for r in json.loads(path.read_text())["rules"] if r.get("source") == "learned"]
    rules = [dict(id=i, category=c, pattern=p, score=s, source="builtin") for i, c, p, s in RULES] + learned
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps({"rules": rules}, indent=1) + "\n")
    tmp.replace(path)
    print(f"wrote {len(RULES)} builtin + {len(learned)} learned rules to {path}")

if __name__ == "__main__":
    main()
