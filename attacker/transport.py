"""Transport layer: wraps each test vector in a few standard encodings and
sends it. The encodings exercise the shield's decoder (it must catch an attack
regardless of how it is encoded on the wire). These are the same encoding
tricks documented in WAF-bypass literature, used here to TEST our own decoder.
"""
import http.client
import json
import urllib.parse
from dataclasses import dataclass


@dataclass
class Resp:
    status: int
    text: str
    headers: dict


class Client:
    def __init__(self, base_url: str, timeout: float = 10.0):
        u = urllib.parse.urlsplit(base_url)
        self.host = u.hostname
        self.port = u.port or (443 if u.scheme == "https" else 80)
        self.https = u.scheme == "https"
        self.timeout = timeout

    def _conn(self):
        if self.https:
            return http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout)
        return http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)

    def send(self, wrapped: dict) -> Resp:
        conn = self._conn()
        try:
            conn.request(wrapped["method"], wrapped["target"],
                         body=wrapped.get("body"), headers=wrapped.get("headers", {}))
            r = conn.getresponse()
            data = r.read().decode("utf-8", "replace")
            return Resp(r.status, data, dict(r.getheaders()))
        finally:
            conn.close()


# --------------------------------------------------------------- encodings
def _url(s):
    return urllib.parse.quote(s, safe="")

def _double_url(s):
    return urllib.parse.quote(_url(s), safe="")

def _json_unicode(s):
    return "".join(f"\\u{ord(c):04x}" if (c in "<>\"'&;|$`(){}[]/\\=" or ord(c) < 0x20) else c for c in s)


def encodings(vec: dict):
    """Yield the vector placed into a request in a handful of standard encodings."""
    method = vec["method"]
    path = vec["path"]
    payload = vec["payload"]
    out = []

    if method == "GET":
        param = vec.get("param")
        if param is None:
            # header-borne (e.g. Log4Shell in User-Agent)
            hk, hv = vec["header"]
            out.append(dict(method="GET", target=path, headers={hk: hv},
                            location=f"header:{hk}", sample=hv))
        else:
            variants = [
                ("plain", _url(payload)),
                ("double-url", _double_url(payload)),
            ]
            for label, enc in variants:
                target = f"{path}?{param}={enc}"
                out.append(dict(method="GET", target=target, headers={},
                                location=f"query:{param}:{label}", sample=payload))
    else:  # POST
        ct = vec.get("content_type", "application/json")
        bodies = [("plain", payload)]
        if ct == "application/json":
            bodies.append(("json-unicode", _json_unicode(payload)))
        for label, body in bodies:
            out.append(dict(method="POST", target=path,
                            headers={"Content-Type": ct, "Content-Length": str(len(body.encode()))},
                            body=body, location=f"body:{label}", sample=payload[:80]))
    return out
